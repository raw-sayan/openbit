package io.openbit.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.math.ec.rfc7748.X25519
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class RoomBundle(
  val version: String,
  val fingerprint: String,
  val aesKeyBytes: ByteArray,
  val presenceKeyBytes: ByteArray,
  val tagKeyBytes: ByteArray,
  val ratchetKeyBytes: ByteArray,
  val epoch: Int = 0,
  val gateVerifier: String? = null,
  val kdfVersion: Int = 3,
  val kdfSalt: String? = null,
) {
  fun wipe() {
    Arrays.fill(aesKeyBytes, 0)
    Arrays.fill(presenceKeyBytes, 0)
    Arrays.fill(tagKeyBytes, 0)
    Arrays.fill(ratchetKeyBytes, 0)
  }
}

data class IdentityKeys(
  val pub: String,
  val pubFp: String,
  val privateKey: PrivateKey,
  val publicKey: PublicKey,
  val encPub: String = "",
  val encPrivBytes: ByteArray = ByteArray(0),
) {
  fun wipe() {
    Arrays.fill(encPrivBytes, 0)
  }
}

data class V4Invite(
  val version: Int = 4,
  val secretHex: String,
  val saltHex: String,
  val inviteUri: String,
)

data class EciesWrap(
  val epk: String,
  val iv: String,
  val ct: String,
)

data class SealedBox(
  val ciphertext: String,
  val iv: String,
)

data class PowResult(
  val nonce: Int,
  val hash: String,
)

data class MediaChunkBox(
  val iv: String,
  val ct: String,
  val cipherSha256: String,
)

data class X25519Keypair(
  val pubB64: String,
  val pubBytes: ByteArray,
  val privBytes: ByteArray,
) {
  fun wipe() {
    Arrays.fill(privBytes, 0)
  }
}

data class GateCredentials(
  val gateId: String,
  val verifier: String,
  val bundle: RoomBundle,
  val kdfVersion: Int = 3,
  val kdfSalt: String? = null,
)

data class EnvelopeVerificationResult(
  val valid: Boolean,
  val derivedPubFp: String? = null,
  val version: Int = 0,
  val reason: String? = null,
  val blockId: String? = null,
  val encPub: String? = null,
  val parentHashes: List<String> = emptyList(),
  val ts: Long? = null,
  val expiresAtMs: Long? = null,
)

object CryptoEngine {
  private val random = SecureRandom()
  private val jsonCompact = Json {
    encodeDefaults = true
    ignoreUnknownKeys = true
    explicitNulls = true
  }

  private val CIPHER_BUCKETS = intArrayOf(1024, 4096, 14400)
  const val MEDIA_CHUNK_BYTES = 9_216
  const val MAX_MEDIA_CHUNK_BYTES = 16_384
  const val MAX_MEDIA_IMAGE_BYTES = 262_144
  const val MAX_MEDIA_VOICE_BYTES = 184_320
  const val MAX_MEDIA_CHUNKS = 64

  val DIAL_WORDS = listOf(
    "amber", "anchor", "apex", "argon", "atlas", "aura", "azure", "beacon",
    "binary", "blade", "blaze", "bolt", "breeze", "bronze", "byte", "cairn",
    "carbon", "cipher", "circuit", "citadel", "cobalt", "codec", "comet", "copper",
    "coral", "core", "cosmos", "crest", "crimson", "crypt", "delta", "drift",
    "drone", "dynamo", "echo", "eclipse", "ember", "enigma", "epoch", "ether",
    "falcon", "fiber", "flame", "flare", "flash", "flint", "flux", "forge",
    "frost", "fusion", "galaxy", "gamma", "gate", "ghost", "glacier", "globe",
    "glyph", "grid", "halo", "harbor", "haven", "helix", "horizon", "hyper",
  )

  private val SYLLABLES = listOf(
    "ka", "zo", "ri", "vex", "nul", "dro", "mek", "sil", "tav", "qui", "orb", "lyn",
  )

  private val secp256r1Spec: ECParameterSpec by lazy {
    val params = AlgorithmParameters.getInstance("EC")
    params.init(ECGenParameterSpec("secp256r1"))
    params.getParameterSpec(ECParameterSpec::class.java)
  }

  fun normalizePhrase(phrase: String): String =
    phrase.trim().lowercase().replace(Regex("\\s+"), " ")

  fun validateRoomPasscode(raw: String): String {
    val clean = raw.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")
    require(clean.length in 8..64) { "Room passcode must be 8-64 characters (case-sensitive)" }
    require(clean.toSet().size >= 2) { "Room passcode cannot consist of a single repeated character" }
    return clean
  }

  private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")
  private val HEX32_RE = Regex("^[0-9a-fA-F]{32}$")

  fun generateKdfSaltHex(): String = randomHex(16)

  fun generateHighEntropyRoomSecret(): String = randomHex(32)

  fun fromHex(hex: String): ByteArray {
    require(hex.length % 2 == 0 && Regex("^[0-9a-fA-F]*$").matches(hex)) { "Invalid hex string" }
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
      out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
  }

  fun deriveArgon2id(
    password: String,
    saltBytes: ByteArray,
    memoryKb: Int = 32768,
    iterations: Int = 2,
    parallelism: Int = 1,
    dkLen: Int = 32,
  ): ByteArray {
    val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
      .withVersion(Argon2Parameters.ARGON2_VERSION_13)
      .withMemoryAsKB(memoryKb)
      .withIterations(iterations)
      .withParallelism(parallelism)
      .withSalt(saltBytes)
      .build()
    val gen = Argon2BytesGenerator()
    gen.init(params)
    val out = ByteArray(dkLen)
    val pwBytes = password.toByteArray(Charsets.UTF_8)
    try {
      gen.generateBytes(pwBytes, out, 0, out.size)
    } finally {
      Arrays.fill(pwBytes, 0)
    }
    return out
  }

  fun computeGateId(phrase: String): String {
    val normalized = normalizePhrase(phrase)
    val salt = sha256Bytes("openbit:gate:v2:salt:$normalized")
    val bits = pbkdf2Sha256("openbit:gate:v2:$normalized", salt, 100_000)
    return toHex(bits)
  }

  fun computeGateCredentials(
    phrase: String,
    passcode: String,
    version: String = "v3",
    kdfSalt: String = "",
  ): GateCredentials {
    val cleanPass = validateRoomPasscode(passcode)
    val normalized = normalizePhrase(phrase)
    val gateId = computeGateId(normalized)
    val effectiveSalt = if (version == "v4") {
      if (HEX32_RE.matches(kdfSalt)) kdfSalt.lowercase() else generateKdfSaltHex()
    } else {
      ""
    }
    val bundle = deriveRoomBundle(normalized, pin = cleanPass, version = version, saltHex = effectiveSalt)
    val verifier = bundle.gateVerifier ?: sha256Hex("bitchain:gate:verify:$normalized:${bundle.fingerprint}")
    return GateCredentials(
      gateId = gateId,
      verifier = verifier,
      bundle = bundle,
      kdfVersion = if (version == "v4") 4 else 3,
      kdfSalt = effectiveSalt.ifEmpty { null },
    )
  }

  fun mineGatePow(
    op: String,
    targetId: String,
    tsSec: Long = System.currentTimeMillis() / 1000L,
    difficulty: Int = 4,
  ): Pair<Long, Long> {
    val cleanTarget = targetId.lowercase()
    val prefix = "0".repeat(difficulty)
    val digest = MessageDigest.getInstance("SHA-256")
    val baseNonce = random.nextInt(0x3fffffff).toLong()
    val head = "openbit:pow:v1|$op|$cleanTarget|$tsSec|"
    for (i in 0 until 5_000_000) {
      val nonce = baseNonce + i.toLong()
      val input = "$head$nonce".toByteArray(Charsets.UTF_8)
      digest.reset()
      val hash = toHex(digest.digest(input))
      if (hash.startsWith(prefix)) {
        return tsSec to nonce
      }
    }
    throw IllegalStateException("Failed to mine gate proof-of-work")
  }

  fun normalizeDialDigits(raw: String): String =
    raw.replace(Regex("[^0-9*#]"), "").take(12)

  fun dialCodeToPhrase(rawDigits: String, salt: String = ""): String {
    val digits = normalizeDialDigits(rawDigits)
    require(digits.length >= 4) { "Dial code must be at least 4 digits" }
    val digest = sha256Hex("bitchain::dial::v2::$salt::$digits")
    val words = ArrayList<String>(4)
    for (i in 0 until 4) {
      val byteVal = digest.substring(i * 2, i * 2 + 2).toInt(16)
      words.add(DIAL_WORDS[byteVal % DIAL_WORDS.size])
    }
    return words.joinToString(" ")
  }

  fun randomPhrase(wordCount: Int = 24): String {
    val count = maxOf(24, wordCount)
    val words = ArrayList<String>(count)
    repeat(count) {
      words.add(DIAL_WORDS[random.nextInt(DIAL_WORDS.size)])
    }
    return words.joinToString(" ")
  }

  fun makeAlias(): String {
    val b = ByteArray(3)
    random.nextBytes(b)
    val s1 = SYLLABLES[(b[0].toInt() and 0xFF) % SYLLABLES.size]
    val s2 = SYLLABLES[(b[1].toInt() and 0xFF) % SYLLABLES.size]
    val num = ((b[2].toInt() and 0xFF) % 90) + 10
    return "$s1$s2$num"
  }

  fun toHex(bytes: ByteArray): String {
    val sb = StringBuilder(bytes.size * 2)
    for (b in bytes) {
      sb.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
      sb.append(Character.forDigit(b.toInt() and 0xF, 16))
    }
    return sb.toString()
  }

  fun randomHex(byteLength: Int = 12): String {
    val bytes = ByteArray(byteLength)
    random.nextBytes(bytes)
    return toHex(bytes)
  }

  fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

  fun unb64(text: String): ByteArray = Base64.getDecoder().decode(text)

  fun b64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

  fun unb64Url(text: String): ByteArray {
    require(Regex("^[A-Za-z0-9_-]+$").matches(text)) { "Invalid base64url string" }
    return Base64.getUrlDecoder().decode(text)
  }

  fun encodeV4Invite(secretHex: String, saltHex: String): String {
    val cleanSecret = secretHex.trim().lowercase()
    val cleanSalt = saltHex.trim().lowercase()
    require(HEX64_RE.matches(cleanSecret)) { "v4-invite requires 64-hex (256-bit) room secret" }
    require(HEX32_RE.matches(cleanSalt)) { "v4-invite requires 32-hex (128-bit) KDF salt" }
    val payload = ByteArray(53)
    try {
      payload[0] = 0x04
      System.arraycopy(fromHex(cleanSecret), 0, payload, 1, 32)
      System.arraycopy(fromHex(cleanSalt), 0, payload, 33, 16)
      val prefix = "openbit:invite:v4|".toByteArray(Charsets.UTF_8)
      val md = MessageDigest.getInstance("SHA-256")
      md.update(prefix)
      md.update(payload, 0, 49)
      val checksum = md.digest()
      System.arraycopy(checksum, 0, payload, 49, 4)
      return "openbit://${b64Url(payload)}"
    } finally {
      Arrays.fill(payload, 0)
    }
  }

  fun createV4Invite(): V4Invite {
    val secretBytes = ByteArray(32)
    val saltBytes = ByteArray(16)
    random.nextBytes(secretBytes)
    random.nextBytes(saltBytes)
    return try {
      val secretHex = toHex(secretBytes)
      val saltHex = toHex(saltBytes)
      V4Invite(
        version = 4,
        secretHex = secretHex,
        saltHex = saltHex,
        inviteUri = encodeV4Invite(secretHex, saltHex),
      )
    } finally {
      Arrays.fill(secretBytes, 0)
      Arrays.fill(saltBytes, 0)
    }
  }

  fun parseV4Invite(raw: String): V4Invite? {
    val trimmed = raw.trim()
    if (!trimmed.lowercase().startsWith("openbit://")) return null
    val encoded = trimmed.substring("openbit://".length).trim().trimEnd('=')
    if (encoded.isEmpty()) return null
    val bytes = try {
      unb64Url(encoded)
    } catch (_: Exception) {
      return null
    }
    try {
      if (bytes.size != 53 || bytes[0] != 0x04.toByte()) return null
      if (b64Url(bytes) != encoded) return null
      val md = MessageDigest.getInstance("SHA-256")
      md.update("openbit:invite:v4|".toByteArray(Charsets.UTF_8))
      md.update(bytes, 0, 49)
      val expected = md.digest().copyOfRange(0, 4)
      val actual = bytes.copyOfRange(49, 53)
      if (!MessageDigest.isEqual(expected, actual)) return null
      return V4Invite(
        version = 4,
        secretHex = toHex(bytes.copyOfRange(1, 33)),
        saltHex = toHex(bytes.copyOfRange(33, 49)),
        inviteUri = "openbit://$encoded",
      )
    } finally {
      Arrays.fill(bytes, 0)
    }
  }

  fun sha256Bytes(input: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(input)

  fun sha256Bytes(input: String): ByteArray =
    sha256Bytes(input.toByteArray(Charsets.UTF_8))

  fun sha256Hex(input: ByteArray): String = toHex(sha256Bytes(input))

  fun sha256Hex(input: String): String = toHex(sha256Bytes(input))

  fun hmacSha256(keyBytes: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
    return mac.doFinal(data)
  }

  private fun pbkdf2Sha256(password: String, salt: ByteArray, iterations: Int): ByteArray {
    val spec = PBEKeySpec(password.toCharArray(), salt, iterations, 256)
    return try {
      SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    } finally {
      spec.clearPassword()
    }
  }

  fun hkdfSha256(salt: ByteArray, ikm: ByteArray, info: ByteArray): ByteArray {
    val prk = hmacSha256(salt, ikm)
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(prk, "HmacSHA256"))
    mac.update(info)
    mac.update(0x01.toByte())
    val out = mac.doFinal()
    Arrays.fill(prk, 0)
    return out
  }

  fun generateX25519Keypair(): X25519Keypair {
    val priv = ByteArray(32).also { X25519.generatePrivateKey(random, it) }
    val pub = deriveX25519PublicKeyFromPriv(priv)
    return X25519Keypair(
      pubB64 = b64(pub),
      pubBytes = pub,
      privBytes = priv,
    )
  }

  fun mediaChunkAad(roomFp: String, mediaId: String, chunkIndex: Int, totalChunks: Int): String {
    val cleanRoom = roomFp.trim().lowercase()
    val cleanMedia = mediaId.trim().lowercase()
    require(HEX64_RE.matches(cleanRoom)) { "Invalid 64-hex roomFp for mediaChunkAad" }
    require(HEX32_RE.matches(cleanMedia)) { "Invalid 32-hex mediaId for mediaChunkAad" }
    require(totalChunks in 1..MAX_MEDIA_CHUNKS) { "Invalid totalChunks for mediaChunkAad" }
    require(chunkIndex in 0 until totalChunks) { "Invalid chunkIndex for mediaChunkAad" }
    return "openbit:media:v1|$cleanRoom|$cleanMedia|$chunkIndex|$totalChunks"
  }

  fun encryptMediaChunk(
    fileKeyBytes: ByteArray,
    chunkBytes: ByteArray,
    roomFp: String,
    mediaId: String,
    chunkIndex: Int,
    totalChunks: Int,
    ivOverride: ByteArray? = null,
  ): MediaChunkBox {
    require(fileKeyBytes.size == 32) { "Media fileKey must be 32 bytes" }
    require(chunkBytes.isNotEmpty() && chunkBytes.size <= MAX_MEDIA_CHUNK_BYTES) {
      "Media chunk size out of bounds (${chunkBytes.size})"
    }
    val aad = mediaChunkAad(roomFp, mediaId, chunkIndex, totalChunks)
    val iv = if (ivOverride != null) {
      require(ivOverride.size == 12) { "Media chunk IV must be 12 bytes" }
      ivOverride.copyOf()
    } else {
      ByteArray(12).also { random.nextBytes(it) }
    }
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(fileKeyBytes, "AES"), GCMParameterSpec(128, iv))
    cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
    val sealed = cipher.doFinal(chunkBytes)
    return MediaChunkBox(
      iv = b64(iv),
      ct = b64(sealed),
      cipherSha256 = sha256Hex(sealed),
    )
  }

  fun decryptMediaChunk(
    fileKeyBytes: ByteArray,
    ctB64: String,
    ivB64: String,
    roomFp: String,
    mediaId: String,
    chunkIndex: Int,
    totalChunks: Int,
    expectedCipherSha256: String? = null,
  ): ByteArray? {
    return try {
      if (fileKeyBytes.size != 32) return null
      val iv = unb64(ivB64)
      val ct = unb64(ctB64)
      if (iv.size != 12 || ct.size <= 16 || ct.size > MAX_MEDIA_CHUNK_BYTES + 16) return null
      if (!expectedCipherSha256.isNullOrEmpty()) {
        val actualSha = sha256Hex(ct)
        if (!actualSha.equals(expectedCipherSha256.trim(), ignoreCase = true)) return null
      }
      val aad = mediaChunkAad(roomFp, mediaId, chunkIndex, totalChunks)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(fileKeyBytes, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
      cipher.doFinal(ct)
    } catch (_: Exception) {
      null
    }
  }

  fun deriveRoomBundle(
    phrase: String,
    pin: String = "",
    version: String = "v2",
    saltHex: String = "",
  ): RoomBundle {
    val normalized = normalizePhrase(phrase)
    val cleanPin = pin.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")

    if (version == "v1") {
      val fingerprint = sha256Hex(normalized)
      val aesSalt = sha256Bytes("bitchain::v1::$normalized")
      val aesKey = pbkdf2Sha256(normalized, aesSalt, 210_000)
      val presRaw = sha256Bytes("bitchain::v1::pres::$normalized")
      val tagRaw = sha256Bytes("bitchain::v1::tag::$normalized")
      val ratchetRaw = sha256Bytes("bitchain::v1::ratchet::$normalized")
      return RoomBundle(
        version = "v1",
        fingerprint = fingerprint,
        aesKeyBytes = aesKey,
        presenceKeyBytes = presRaw,
        tagKeyBytes = tagRaw,
        ratchetKeyBytes = ratchetRaw,
        epoch = 0,
        kdfVersion = 1,
      )
    }

    if (version == "v4") {
      val secretInput = if (cleanPin.isNotEmpty()) "$normalized::pin:$cleanPin" else normalized
      val saltBytes = if (HEX32_RE.matches(saltHex)) {
        fromHex(saltHex.lowercase())
      } else {
        sha256Bytes("openbit::v4::salt::$normalized::${cleanPin.length}").copyOfRange(0, 16)
      }
      val masterBits = deriveArgon2id(secretInput, saltBytes)
      val hkdfSalt = "openbit::hkdf::v4".toByteArray(Charsets.UTF_8)
      val authBits = hkdfSha256(hkdfSalt, masterBits, "openbit:v4:auth".toByteArray(Charsets.UTF_8))
      val cipherBits = hkdfSha256(hkdfSalt, masterBits, "openbit:v4:cipher".toByteArray(Charsets.UTF_8))
      val presBits = hkdfSha256(hkdfSalt, masterBits, "openbit:v4:presence".toByteArray(Charsets.UTF_8))
      val tagBits = hkdfSha256(hkdfSalt, masterBits, "openbit:v4:tag".toByteArray(Charsets.UTF_8))
      val ratchetBits = hkdfSha256(hkdfSalt, masterBits, "openbit:v4:ratchet".toByteArray(Charsets.UTF_8))
      val gateVerifierHex = toHex(
        hkdfSha256(hkdfSalt, masterBits, "openbit:v4:gate-verifier".toByteArray(Charsets.UTF_8)),
      )
      Arrays.fill(masterBits, 0)
      return RoomBundle(
        version = "v4",
        fingerprint = toHex(authBits),
        aesKeyBytes = cipherBits,
        presenceKeyBytes = presBits,
        tagKeyBytes = tagBits,
        ratchetKeyBytes = ratchetBits,
        epoch = 0,
        gateVerifier = gateVerifierHex,
        kdfVersion = 4,
        kdfSalt = toHex(saltBytes),
      )
    }

    val isV3 = version == "v3"
    val secretInput = if (cleanPin.isNotEmpty()) "$normalized::pin:$cleanPin" else normalized
    val salt = sha256Bytes(
      if (isV3) "openbit::v3::salt::$normalized::${cleanPin.length}"
      else "bitchain::v2::salt::$normalized::${cleanPin.length}",
    )
    val masterBits = pbkdf2Sha256(secretInput, salt, if (isV3) 600_000 else 310_000)
    val hkdfSalt = (if (isV3) "openbit::hkdf::v3" else "bitchain::hkdf::v2").toByteArray(Charsets.UTF_8)
    val domainPrefix = if (isV3) "openbit:v3" else "bitchain:v2"

    val authBits = hkdfSha256(hkdfSalt, masterBits, "$domainPrefix:auth".toByteArray(Charsets.UTF_8))
    val cipherBits = hkdfSha256(hkdfSalt, masterBits, "$domainPrefix:cipher".toByteArray(Charsets.UTF_8))
    val presBits = hkdfSha256(hkdfSalt, masterBits, "$domainPrefix:presence".toByteArray(Charsets.UTF_8))
    val tagBits = hkdfSha256(hkdfSalt, masterBits, "$domainPrefix:tag".toByteArray(Charsets.UTF_8))
    val ratchetBits = hkdfSha256(hkdfSalt, masterBits, "$domainPrefix:ratchet".toByteArray(Charsets.UTF_8))
    val gateVerifierHex = if (isV3) {
      toHex(hkdfSha256(hkdfSalt, masterBits, "openbit:v3:gate-verifier".toByteArray(Charsets.UTF_8)))
    } else {
      null
    }
    Arrays.fill(masterBits, 0)

    return RoomBundle(
      version = version,
      fingerprint = toHex(authBits),
      aesKeyBytes = cipherBits,
      presenceKeyBytes = presBits,
      tagKeyBytes = tagBits,
      ratchetKeyBytes = ratchetBits,
      epoch = 0,
      gateVerifier = gateVerifierHex,
      kdfVersion = if (isV3) 3 else 2,
    )
  }

  fun epochAad(bundle: RoomBundle): String? =
    epochAad(bundle.version, bundle.fingerprint, bundle.epoch)

  fun epochAad(version: String, fingerprint: String, epoch: Int): String? {
    if (version == "v1") {
      return if (epoch > 0) "v1:e$epoch" else null
    }
    return if (epoch == 0) fingerprint else "$fingerprint:e$epoch"
  }

  /**
   * Legacy PSK epoch key rotation.
   * NOTE: Does NOT provide MLS RFC 9420 TreeKEM post-compromise security
   * against observers who held the prior epoch key.
   */
  fun ratchetBundle(bundle: RoomBundle, nextEpoch: Int, seed: String): RoomBundle {
    require(nextEpoch > bundle.epoch && nextEpoch - bundle.epoch <= 64) {
      "Invalid epoch ratchet ${bundle.epoch} -> $nextEpoch"
    }
    var currentRatchetKey = bundle.ratchetKeyBytes.copyOf()
    var currentAesKey = bundle.aesKeyBytes.copyOf()

    for (e in (bundle.epoch + 1)..nextEpoch) {
      val stepSeed = if (e == nextEpoch) seed else "skip:$e"
      val stepKey = hmacSha256(
        currentRatchetKey,
        "bitchain:ratchet:e$e:$stepSeed".toByteArray(Charsets.UTF_8),
      )
      val nextAes = hmacSha256(stepKey, "aes-gcm-256".toByteArray(Charsets.UTF_8))
      val nextRatchet = hmacSha256(stepKey, "ratchet-hmac-256".toByteArray(Charsets.UTF_8))
      Arrays.fill(stepKey, 0)
      Arrays.fill(currentAesKey, 0)
      Arrays.fill(currentRatchetKey, 0)
      currentAesKey = nextAes
      currentRatchetKey = nextRatchet
    }

    return bundle.copy(
      aesKeyBytes = currentAesKey,
      presenceKeyBytes = bundle.presenceKeyBytes.copyOf(),
      tagKeyBytes = bundle.tagKeyBytes.copyOf(),
      ratchetKeyBytes = currentRatchetKey,
      epoch = nextEpoch,
    )
  }

  /**
   * Post-Compromise Security (PCS) epoch key rotation.
   * Mixes 32-byte CSPRNG epochSeed (delivered individually via X25519 ECIES)
   * into the epoch ratchet so excluded/compromised peers cannot derive the new key.
   */
  fun ratchetBundlePcs(bundle: RoomBundle, nextEpoch: Int, epochSeedBytes: ByteArray): RoomBundle {
    require(nextEpoch > bundle.epoch && nextEpoch - bundle.epoch <= 64) {
      "Invalid PCS epoch ratchet ${bundle.epoch} -> $nextEpoch"
    }
    require(epochSeedBytes.size == 32) { "PCS epochSeed must be 32 bytes" }
    require(bundle.ratchetKeyBytes.size == 32) { "Bundle missing raw ratchetKeyBytes for PCS ratchet" }

    var currentRatchetKey = bundle.ratchetKeyBytes.copyOf()
    var currentAesKey = bundle.aesKeyBytes.copyOf()

    for (e in (bundle.epoch + 1)..nextEpoch) {
      val ikm = if (e == nextEpoch) epochSeedBytes else sha256Bytes("skip:$e")
      val nextAes = hkdfSha256(currentRatchetKey, ikm, "openbit:pcs:aes:e$e".toByteArray(Charsets.UTF_8))
      val nextRatchet = hkdfSha256(currentRatchetKey, ikm, "openbit:pcs:ratchet:e$e".toByteArray(Charsets.UTF_8))
      Arrays.fill(currentAesKey, 0)
      Arrays.fill(currentRatchetKey, 0)
      currentAesKey = nextAes
      currentRatchetKey = nextRatchet
    }

    return bundle.copy(
      aesKeyBytes = currentAesKey,
      presenceKeyBytes = bundle.presenceKeyBytes.copyOf(),
      tagKeyBytes = bundle.tagKeyBytes.copyOf(),
      ratchetKeyBytes = currentRatchetKey,
      epoch = nextEpoch,
    )
  }

  private fun primString(el: JsonElement?): String? =
    (el as? JsonPrimitive)?.takeIf { it !is JsonNull }?.contentOrNull

  private fun primIntStrict(el: JsonElement?): Int? =
    (el as? JsonPrimitive)?.takeIf { it !is JsonNull && !it.isString }?.intOrNull

  private fun primLongStrict(el: JsonElement?): Long? =
    (el as? JsonPrimitive)?.takeIf { it !is JsonNull && !it.isString }?.longOrNull

  fun deriveX25519PublicKeyFromPriv(privBytes: ByteArray): ByteArray {
    require(privBytes.size == 32) { "Expected 32-byte X25519 private key" }
    val pub = ByteArray(32)
    X25519.generatePublicKey(privBytes, 0, pub, 0)
    return pub
  }

  fun x25519SharedSecret(privBytes: ByteArray, pubBytes: ByteArray): ByteArray {
    require(privBytes.size == 32) { "Expected 32-byte X25519 private key" }
    require(pubBytes.size == 32) { "Expected 32-byte X25519 public key" }
    val shared = ByteArray(32)
    X25519.scalarMult(privBytes, 0, pubBytes, 0, shared, 0)
    if (shared.all { it == 0.toByte() }) {
      Arrays.fill(shared, 0)
      throw IllegalArgumentException("Invalid X25519 shared secret (all-zero)")
    }
    return shared
  }

  fun eciesWrapSeed(
    seedBytes: ByteArray,
    recipientEncPubB64: String,
    senderPubFp: String,
    recipientPubFp: String,
    nextEpoch: Int,
    roomFp: String,
    ephPrivOverride: ByteArray? = null,
    ivOverride: ByteArray? = null,
  ): EciesWrap {
    require(seedBytes.size == 32) { "PCS epochSeed must be 32 bytes" }
    val theirPubBytes = unb64(recipientEncPubB64)
    require(theirPubBytes.size == 32) { "Invalid recipient X25519 public key" }
    require(HEX64_RE.matches(senderPubFp) && HEX64_RE.matches(recipientPubFp)) {
      "Invalid sender/recipient pubFp for ECIES wrap"
    }
    require(HEX64_RE.matches(roomFp) && nextEpoch >= 1) {
      "Invalid roomFp/nextEpoch for ECIES wrap"
    }

    val ephPriv = if (ephPrivOverride != null) {
      require(ephPrivOverride.size == 32) { "Invalid ephemeral X25519 private key" }
      ephPrivOverride.copyOf()
    } else {
      ByteArray(32).also { X25519.generatePrivateKey(random, it) }
    }
    val ephPub = deriveX25519PublicKeyFromPriv(ephPriv)
    val shared = x25519SharedSecret(ephPriv, theirPubBytes)
    val salt = "openbit:pcs:rekey:v1".toByteArray(Charsets.UTF_8)
    val info = "openbit:pcs:wrap|${senderPubFp.lowercase()}|${recipientPubFp.lowercase()}|$nextEpoch|${roomFp.lowercase()}"
      .toByteArray(Charsets.UTF_8)
    val wrapKeyBytes = hkdfSha256(salt, shared, info)
    return try {
      val iv = if (ivOverride != null) {
        require(ivOverride.size == 12) { "ECIES wrap IV must be 12 bytes" }
        ivOverride.copyOf()
      } else {
        ByteArray(12).also { random.nextBytes(it) }
      }
      val aad = "openbit:pcs:aad|${roomFp.lowercase()}|$nextEpoch|${recipientPubFp.lowercase()}"
        .toByteArray(Charsets.UTF_8)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKeyBytes, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(aad)
      val ct = cipher.doFinal(seedBytes)
      EciesWrap(epk = b64(ephPub), iv = b64(iv), ct = b64(ct))
    } finally {
      Arrays.fill(ephPriv, 0)
      Arrays.fill(shared, 0)
      Arrays.fill(wrapKeyBytes, 0)
    }
  }

  fun eciesUnwrapSeed(
    wrap: EciesWrap,
    recipientEncPrivBytes: ByteArray,
    senderPubFp: String,
    recipientPubFp: String,
    nextEpoch: Int,
    roomFp: String,
  ): ByteArray? {
    var shared: ByteArray? = null
    var wrapKeyBytes: ByteArray? = null
    return try {
      val epkBytes = unb64(wrap.epk)
      val iv = unb64(wrap.iv)
      val ct = unb64(wrap.ct)
      if (epkBytes.size != 32 || iv.size != 12 || ct.size < 16) return null
      if (!HEX64_RE.matches(senderPubFp) || !HEX64_RE.matches(recipientPubFp)) return null
      if (!HEX64_RE.matches(roomFp) || nextEpoch < 1) return null
      shared = x25519SharedSecret(recipientEncPrivBytes, epkBytes)
      val salt = "openbit:pcs:rekey:v1".toByteArray(Charsets.UTF_8)
      val info = "openbit:pcs:wrap|${senderPubFp.lowercase()}|${recipientPubFp.lowercase()}|$nextEpoch|${roomFp.lowercase()}"
        .toByteArray(Charsets.UTF_8)
      wrapKeyBytes = hkdfSha256(salt, shared, info)
      val aad = "openbit:pcs:aad|${roomFp.lowercase()}|$nextEpoch|${recipientPubFp.lowercase()}"
        .toByteArray(Charsets.UTF_8)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrapKeyBytes, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(aad)
      val plain = cipher.doFinal(ct)
      if (plain.size != 32) {
        Arrays.fill(plain, 0)
        null
      } else {
        plain
      }
    } catch (_: Exception) {
      null
    } finally {
      if (shared != null) Arrays.fill(shared, 0)
      if (wrapKeyBytes != null) Arrays.fill(wrapKeyBytes, 0)
    }
  }

  fun ephemeralBlockAlias(): String = "nd_${randomHex(7)}"

  fun blindSessionTag(tagKeyBytes: ByteArray, pubFp: String): String {
    val sig = hmacSha256(tagKeyBytes, "alias:$pubFp".toByteArray(Charsets.UTF_8))
    return "nd_${toHex(sig).take(14)}"
  }

  fun padPlaintext(data: ByteArray, buckets: IntArray = CIPHER_BUCKETS): ByteArray {
    val len = data.size
    var target = buckets.firstOrNull { len <= it }
    if (target == null) {
      val step = buckets.lastOrNull() ?: 14400
      target = ((len + step - 1) / step) * step
      if (target == 0) target = step
    }
    if (len == target) return data
    val out = ByteArray(target)
    System.arraycopy(data, 0, out, 0, len)
    Arrays.fill(out, len, target, 0x20.toByte())
    return out
  }

  fun sealRaw(keyBytes: ByteArray, jsonString: String, aad: String? = null, pad: Boolean = true): SealedBox {
    val iv = ByteArray(12)
    random.nextBytes(iv)
    val raw = jsonString.toByteArray(Charsets.UTF_8)
    val data = if (pad) padPlaintext(raw) else raw
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
    if (aad != null) {
      cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
    }
    val sealed = cipher.doFinal(data)
    return SealedBox(ciphertext = b64(sealed), iv = b64(iv))
  }

  fun openRaw(keyBytes: ByteArray, ciphertextB64: String, ivB64: String, aad: String? = null): String? {
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      val iv = unb64(ivB64)
      val ct = unb64(ciphertextB64)
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
      if (aad != null) {
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
      }
      val plain = cipher.doFinal(ct)
      String(plain, Charsets.UTF_8).trimEnd()
    } catch (_: Exception) {
      null
    }
  }

  fun createIdentity(): IdentityKeys {
    val gen = KeyPairGenerator.getInstance("EC")
    gen.initialize(ECGenParameterSpec("secp256r1"), random)
    val pair = gen.generateKeyPair()
    val rawPub = exportRawPublicKey(pair.public)
    val pub = b64(rawPub)
    val pubFp = sha256Hex(rawPub)
    val encPriv = ByteArray(32).also { X25519.generatePrivateKey(random, it) }
    val encPubRaw = deriveX25519PublicKeyFromPriv(encPriv)
    return IdentityKeys(
      pub = pub,
      pubFp = pubFp,
      privateKey = pair.private,
      publicKey = pair.public,
      encPub = b64(encPubRaw),
      encPrivBytes = encPriv,
    )
  }

  fun derivePubFpFromRawPub(pubB64: String): String? {
    return try {
      val raw = unb64(pubB64)
      importRawPublicKey(raw)
      sha256Hex(raw)
    } catch (_: Exception) {
      null
    }
  }

  fun exportRawPublicKey(publicKey: PublicKey): ByteArray {
    val ecPub = publicKey as ECPublicKey
    val w = ecPub.w
    val x = bigIntToUnsigned32(w.affineX)
    val y = bigIntToUnsigned32(w.affineY)
    val out = ByteArray(65)
    out[0] = 0x04
    System.arraycopy(x, 0, out, 1, 32)
    System.arraycopy(y, 0, out, 33, 32)
    return out
  }

  fun importRawPublicKey(raw: ByteArray): PublicKey {
    require(raw.size == 65 && raw[0] == 0x04.toByte()) { "Expected 65-byte uncompressed P-256 key" }
    val p = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    val b = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    val x = BigInteger(1, raw.copyOfRange(1, 33))
    val y = BigInteger(1, raw.copyOfRange(33, 65))
    require(x > BigInteger.ZERO && x < p && y > BigInteger.ZERO && y < p) { "Coordinate out of P-256 field" }
    val lhs = y.multiply(y).mod(p)
    val rhs = x.multiply(x).multiply(x).subtract(x.multiply(BigInteger.valueOf(3))).add(b).mod(p)
    require(lhs == rhs) { "Point is not on P-256 curve" }
    val spec = ECPublicKeySpec(ECPoint(x, y), secp256r1Spec)
    return KeyFactory.getInstance("EC").generatePublic(spec)
  }

  private fun bigIntToUnsigned32(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    val out = ByteArray(32)
    if (raw.size == 32) return raw
    if (raw.size > 32) {
      // Strip leading 0x00 sign byte(s)
      System.arraycopy(raw, raw.size - 32, out, 0, 32)
    } else {
      System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
    }
    return out
  }

  fun derToP1363(der: ByteArray): ByteArray {
    require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
    var idx = 1
    val seqLenByte = der[idx++].toInt() and 0xFF
    if ((seqLenByte and 0x80) != 0) {
      val lenBytes = seqLenByte and 0x7F
      idx += lenBytes
    }
    require(der[idx++] == 0x02.toByte()) { "Expected INTEGER for r" }
    val rLen = der[idx++].toInt() and 0xFF
    val rBytes = der.copyOfRange(idx, idx + rLen)
    idx += rLen
    require(der[idx++] == 0x02.toByte()) { "Expected INTEGER for s" }
    val sLen = der[idx++].toInt() and 0xFF
    val sBytes = der.copyOfRange(idx, idx + sLen)

    val out = ByteArray(64)
    copyIntegerTo32(rBytes, out, 0)
    copyIntegerTo32(sBytes, out, 32)
    return out
  }

  private fun copyIntegerTo32(src: ByteArray, dst: ByteArray, dstOffset: Int) {
    var start = 0
    while (start < src.size && src[start] == 0.toByte()) start++
    val len = src.size - start
    require(len <= 32) { "ECDSA coordinate exceeds 32 bytes" }
    if (len > 0) {
      System.arraycopy(src, start, dst, dstOffset + (32 - len), len)
    }
  }

  fun p1363ToDer(p1363: ByteArray): ByteArray {
    require(p1363.size == 64) { "Expected 64-byte IEEE P1363 ECDSA signature" }
    val r = toDerPositiveInt(p1363.copyOfRange(0, 32))
    val s = toDerPositiveInt(p1363.copyOfRange(32, 64))
    val totalLen = 2 + r.size + 2 + s.size
    val out = ArrayList<Byte>(totalLen + 3)
    out.add(0x30.toByte())
    if (totalLen >= 128) {
      out.add(0x81.toByte())
    }
    out.add(totalLen.toByte())
    out.add(0x02.toByte())
    out.add(r.size.toByte())
    r.forEach { out.add(it) }
    out.add(0x02.toByte())
    out.add(s.size.toByte())
    s.forEach { out.add(it) }
    return out.toByteArray()
  }

  private fun toDerPositiveInt(bytes32: ByteArray): ByteArray {
    var start = 0
    while (start < bytes32.size - 1 && bytes32[start] == 0.toByte()) start++
    val trimmed = bytes32.copyOfRange(start, bytes32.size)
    return if ((trimmed[0].toInt() and 0x80) != 0) {
      byteArrayOf(0x00) + trimmed
    } else {
      trimmed
    }
  }

  fun canonicalizeJsonElement(el: JsonElement): JsonElement {
    return when (el) {
      is JsonObject -> {
        val sorted = LinkedHashMap<String, JsonElement>()
        for (k in el.keys.sorted()) {
          sorted[k] = canonicalizeJsonElement(el[k]!!)
        }
        JsonObject(sorted)
      }
      is JsonArray -> JsonArray(el.map { canonicalizeJsonElement(it) })
      else -> el
    }
  }

  fun canonicalEnvelope(
    kind: String,
    alias: String,
    t: String,
    clientSeq: String,
    pubFp: String,
    meta: JsonObject? = null,
  ): String {
    val arr = buildJsonArray {
      add(JsonPrimitive(kind))
      add(JsonPrimitive(alias))
      add(JsonPrimitive(t))
      add(JsonPrimitive(clientSeq))
      add(JsonPrimitive(pubFp))
      add(meta ?: JsonNull)
    }
    return jsonCompact.encodeToString(JsonElement.serializer(), arr)
  }

  fun canonicalEnvelopeV3(
    version: Int = 3,
    kind: String,
    alias: String,
    pubFp: String,
    clientSeq: String,
    t: String,
    meta: JsonObject? = null,
    ttl: Int? = null,
    epoch: Int = 0,
    roomFp: String,
  ): String {
    val arr = buildJsonArray {
      add(JsonPrimitive(version))
      add(JsonPrimitive(kind))
      add(JsonPrimitive(alias))
      add(JsonPrimitive(pubFp))
      add(JsonPrimitive(clientSeq))
      add(JsonPrimitive(t))
      add(if (meta != null) canonicalizeJsonElement(meta) else JsonNull)
      add(if (ttl != null) JsonPrimitive(ttl) else JsonNull)
      add(JsonPrimitive(epoch))
      add(JsonPrimitive(roomFp))
    }
    return jsonCompact.encodeToString(JsonElement.serializer(), arr)
  }

  fun normalizeParentHashes(parentHashes: List<String>?): List<String> {
    if (parentHashes.isNullOrEmpty()) return emptyList()
    val set = LinkedHashSet<String>()
    for (h in parentHashes) {
      val clean = h.trim().lowercase()
      if (HEX64_RE.matches(clean)) set.add(clean)
    }
    return set.sorted()
  }

  fun canonicalEnvelopeV4(
    version: Int = 4,
    kind: String,
    alias: String,
    pubFp: String,
    clientSeq: String,
    t: String,
    meta: JsonObject? = null,
    ttl: Int? = null,
    expiresAtMs: Long? = null,
    epoch: Int = 0,
    parentHashes: List<String> = emptyList(),
    ts: Long = 0L,
    encPub: String? = null,
    roomFp: String,
  ): String {
    val normParents = normalizeParentHashes(parentHashes)
    val arr = buildJsonArray {
      add(JsonPrimitive(version))
      add(JsonPrimitive(kind))
      add(JsonPrimitive(alias))
      add(JsonPrimitive(pubFp.lowercase()))
      add(JsonPrimitive(clientSeq))
      add(JsonPrimitive(t))
      add(if (meta != null) canonicalizeJsonElement(meta) else JsonNull)
      add(if (ttl != null) JsonPrimitive(ttl) else JsonNull)
      add(if (expiresAtMs != null) JsonPrimitive(expiresAtMs) else JsonNull)
      add(JsonPrimitive(epoch))
      add(buildJsonArray { normParents.forEach { add(JsonPrimitive(it)) } })
      add(JsonPrimitive(ts))
      add(if (encPub != null) JsonPrimitive(encPub) else JsonNull)
      add(JsonPrimitive(roomFp.lowercase()))
    }
    return jsonCompact.encodeToString(JsonElement.serializer(), arr)
  }

  fun canonicalPayloadV4(parsedObj: JsonObject): String {
    val parentList = (parsedObj["parentHashes"] as? JsonArray)
      ?.mapNotNull { primString(it) }
      .orEmpty()
    val normParents = normalizeParentHashes(parentList)
    val metaObj = parsedObj["meta"] as? JsonObject
    val canonicalObj = buildJsonObject {
      put("alias", JsonPrimitive(primString(parsedObj["alias"]).orEmpty()))
      val cNonce = primIntStrict(parsedObj["clientNonce"])
      put("clientNonce", if (cNonce != null) JsonPrimitive(cNonce) else JsonNull)
      val cPow = primString(parsedObj["clientPow"])
      put("clientPow", if (cPow != null) JsonPrimitive(cPow) else JsonNull)
      put("clientSeq", JsonPrimitive(primString(parsedObj["clientSeq"]).orEmpty()))
      val ePub = primString(parsedObj["encPub"])
      put("encPub", if (ePub != null) JsonPrimitive(ePub) else JsonNull)
      put("epoch", JsonPrimitive(primIntStrict(parsedObj["epoch"]) ?: 0))
      val exp = primLongStrict(parsedObj["expiresAtMs"])
      put("expiresAtMs", if (exp != null) JsonPrimitive(exp) else JsonNull)
      put("kind", JsonPrimitive(primString(parsedObj["kind"]).orEmpty()))
      put("meta", if (metaObj != null) canonicalizeJsonElement(metaObj) else JsonNull)
      put("parentHashes", buildJsonArray { normParents.forEach { add(JsonPrimitive(it)) } })
      put("pub", JsonPrimitive(primString(parsedObj["pub"]).orEmpty()))
      put("pubFp", JsonPrimitive(primString(parsedObj["pubFp"]).orEmpty().lowercase()))
      put("sig", JsonPrimitive(primString(parsedObj["sig"]).orEmpty()))
      put("t", JsonPrimitive(primString(parsedObj["t"]).orEmpty()))
      put("ts", JsonPrimitive(primLongStrict(parsedObj["ts"]) ?: 0L))
      val ttlVal = primIntStrict(parsedObj["ttl"])
      put("ttl", if (ttlVal != null) JsonPrimitive(ttlVal) else JsonNull)
      put("v", JsonPrimitive(4))
    }
    return jsonCompact.encodeToString(JsonElement.serializer(), canonicalObj)
  }

  fun computeBlockIdV4(parsedObj: JsonObject): String =
    sha256Hex(canonicalPayloadV4(parsedObj))

  fun verifyPayloadEnvelope(
    parsedObj: JsonObject,
    roomFp: String,
    allowLegacyV2: Boolean = false,
    roomKdfVersion: Int? = null,
  ): EnvelopeVerificationResult {
    val vEl = parsedObj["v"]
    val version = if (vEl == null || vEl is JsonNull) 1 else (primIntStrict(vEl) ?: -1)
    if (version != 2 && version != 3 && version != 4) {
      return EnvelopeVerificationResult(valid = false, version = version, reason = "Unauthenticated legacy v1 payload")
    }
    val pub = primString(parsedObj["pub"])
    val sig = primString(parsedObj["sig"])
    val clientSeq = primString(parsedObj["clientSeq"])
    val claimedFp = primString(parsedObj["pubFp"])
    val kind = primString(parsedObj["kind"])
    val alias = primString(parsedObj["alias"])
    val text = primString(parsedObj["t"])
    if (pub.isNullOrEmpty() || sig.isNullOrEmpty() || clientSeq.isNullOrEmpty() ||
      clientSeq.length > 128 || claimedFp.isNullOrEmpty() || kind.isNullOrEmpty() ||
      alias == null || text == null
    ) {
      return EnvelopeVerificationResult(valid = false, version = version, reason = "Missing required authentication fields")
    }

    val derivedPubFp = derivePubFpFromRawPub(pub)
      ?: return EnvelopeVerificationResult(valid = false, version = version, reason = "Invalid P-256 public key")

    val metaEl = parsedObj["meta"]
    if (metaEl != null && metaEl !is JsonNull && metaEl !is JsonObject) {
      return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = version, reason = "Invalid meta field")
    }
    val meta = metaEl as? JsonObject
    val ttlEl = parsedObj["ttl"]
    val ttl = if (ttlEl != null && ttlEl !is JsonNull) {
      primIntStrict(ttlEl) ?: return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = version, reason = "Invalid ttl field")
    } else {
      null
    }
    val epochEl = parsedObj["epoch"]
    val epoch = if (epochEl != null && epochEl !is JsonNull) {
      primIntStrict(epochEl) ?: return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = version, reason = "Invalid epoch field")
    } else {
      0
    }

    if (version == 4) {
      if (!HEX64_RE.matches(claimedFp) || !claimedFp.equals(derivedPubFp, ignoreCase = true)) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "256-bit pubFp mismatch")
      }
      if (!HEX64_RE.matches(roomFp)) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Missing room context")
      }
      val parentArr = parsedObj["parentHashes"] as? JsonArray
        ?: return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 parentHashes")
      if (parentArr.size > 4) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Too many v4 parentHashes")
      }
      val parentList = ArrayList<String>(parentArr.size)
      val parentSet = HashSet<String>()
      for (el in parentArr) {
        val rawPh = primString(el)
        if (rawPh == null || !HEX64_RE.matches(rawPh)) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid 64-hex parentHash")
        }
        val normPh = rawPh.lowercase()
        if (!parentSet.add(normPh)) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Duplicate parentHash")
        }
        parentList.add(normPh)
      }
      val tsVal = primLongStrict(parsedObj["ts"])
      if (tsVal == null || tsVal <= 0L) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 timestamp")
      }
      if (ttl != null && ttl !in 1..86_400) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 ttl")
      }
      val expiresEl = parsedObj["expiresAtMs"]
      val expiresAtMs = if (expiresEl != null && expiresEl !is JsonNull) {
        val vExp = primLongStrict(expiresEl)
        if (vExp == null || vExp <= 0L) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 expiresAtMs")
        }
        if (ttl != null && vExp != tsVal + ttl.toLong() * 1000L) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Mismatched v4 ttl and expiresAtMs")
        }
        vExp
      } else {
        null
      }
      val encPubEl = parsedObj["encPub"]
      val encPub = if (encPubEl != null && encPubEl !is JsonNull) {
        val ep = primString(encPubEl)
          ?: return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 encPub")
        val encBytes = try {
          unb64(ep)
        } catch (_: Exception) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Malformed v4 encPub")
        }
        if (encBytes.size != 32) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Invalid v4 X25519 encPub length")
        }
        ep
      } else {
        null
      }
      val normObj = JsonObject(parsedObj + ("pubFp" to JsonPrimitive(derivedPubFp)))
      val blockId = computeBlockIdV4(normObj)
      val claimedBlockIdEl = parsedObj["blockId"]
      if (claimedBlockIdEl != null && claimedBlockIdEl !is JsonNull) {
        val claimedId = primString(claimedBlockIdEl)
        if (claimedId == null || !claimedId.equals(blockId, ignoreCase = true)) {
          return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Content-addressed blockId mismatch")
        }
      }
      if (parentSet.contains(blockId)) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 4, reason = "Self-referential parentHash rejected")
      }
      val canonicalV4 = canonicalEnvelopeV4(
        version = 4,
        kind = kind,
        alias = alias,
        pubFp = derivedPubFp,
        clientSeq = clientSeq,
        t = text,
        meta = meta,
        ttl = ttl,
        expiresAtMs = expiresAtMs,
        epoch = epoch,
        parentHashes = parentList,
        ts = tsVal,
        encPub = encPub,
        roomFp = roomFp.lowercase(),
      )
      val ok = verifyEnvelope(pub, sig, canonicalV4)
      return EnvelopeVerificationResult(
        valid = ok,
        derivedPubFp = derivedPubFp,
        version = 4,
        reason = if (ok) null else "Invalid ECDSA signature",
        blockId = if (ok) blockId else null,
        encPub = if (ok) encPub else null,
        parentHashes = if (ok) normalizeParentHashes(parentList) else emptyList(),
        ts = if (ok) tsVal else null,
        expiresAtMs = if (ok) expiresAtMs else null,
      )
    }

    if (version == 3) {
      if (!HEX64_RE.matches(claimedFp) || !claimedFp.equals(derivedPubFp, ignoreCase = true)) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 3, reason = "256-bit pubFp mismatch")
      }
      if (!HEX64_RE.matches(roomFp)) {
        return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 3, reason = "Missing room context")
      }
      val canonicalV3 = canonicalEnvelopeV3(
        version = 3,
        kind = kind,
        alias = alias,
        pubFp = derivedPubFp,
        clientSeq = clientSeq,
        t = text,
        meta = meta,
        ttl = ttl,
        epoch = epoch,
        roomFp = roomFp.lowercase(),
      )
      val ok = verifyEnvelope(pub, sig, canonicalV3)
      return EnvelopeVerificationResult(
        valid = ok,
        derivedPubFp = derivedPubFp,
        version = 3,
        reason = if (ok) null else "Invalid ECDSA signature",
      )
    }

    // Legacy V2: always rejected in v4-gated rooms; otherwise requires explicit allowLegacyV2 opt-in.
    if (roomKdfVersion == 4) {
      return EnvelopeVerificationResult(
        valid = false,
        derivedPubFp = derivedPubFp,
        version = 2,
        reason = "Legacy V2 envelope rejected in v4 room",
      )
    }
    if (!allowLegacyV2) {
      return EnvelopeVerificationResult(
        valid = false,
        derivedPubFp = derivedPubFp,
        version = 2,
        reason = "Legacy V2 envelope rejected (enable legacy V2 compatibility in settings)",
      )
    }
    val allowShortPrefix = roomKdfVersion == 2 || roomKdfVersion == 3
    val lowerClaimed = claimedFp.lowercase()
    val fpOk = lowerClaimed == derivedPubFp ||
      (allowShortPrefix && Regex("^[0-9a-f]{8}$").matches(lowerClaimed) && derivedPubFp.startsWith(lowerClaimed))
    if (!fpOk) {
      return EnvelopeVerificationResult(valid = false, derivedPubFp = derivedPubFp, version = 2, reason = "pubFp mismatch")
    }
    val canonicalV2 = canonicalEnvelope(kind, alias, text, clientSeq, claimedFp, meta)
    var ok = verifyEnvelope(pub, sig, canonicalV2)
    if (!ok && meta != null) {
      val sortedMeta = canonicalizeJsonElement(meta) as JsonObject
      ok = verifyEnvelope(pub, sig, canonicalEnvelope(kind, alias, text, clientSeq, claimedFp, sortedMeta))
    }
    return EnvelopeVerificationResult(
      valid = ok,
      derivedPubFp = derivedPubFp,
      version = 2,
      reason = if (ok) null else "Invalid ECDSA signature",
    )
  }

  fun canonicalBlockSeedV2(
    prevHash: String,
    height: Long,
    alias: String,
    kind: String,
    ciphertext: String,
    iv: String,
    createdAtMs: Long,
    nonce: Long,
  ): String = "openbit:block:v2|$prevHash|$height|$alias|$kind|$ciphertext|$iv|$createdAtMs|$nonce"

  fun signEnvelope(privateKey: PrivateKey, canonical: String): String {
    val sig = Signature.getInstance("SHA256withECDSA")
    sig.initSign(privateKey, random)
    sig.update(canonical.toByteArray(Charsets.UTF_8))
    val der = sig.sign()
    return b64(derToP1363(der))
  }

  fun verifyEnvelope(pubB64: String, sigB64: String, canonical: String): Boolean {
    return try {
      val pubKey = importRawPublicKey(unb64(pubB64))
      val der = p1363ToDer(unb64(sigB64))
      val verifier = Signature.getInstance("SHA256withECDSA")
      verifier.initVerify(pubKey)
      verifier.update(canonical.toByteArray(Charsets.UTF_8))
      verifier.verify(der)
    } catch (_: Exception) {
      false
    }
  }

  fun mineClientCommitment(seed: String, difficulty: Int = 2, maxIterations: Int = 24_000): PowResult {
    val prefix = "0".repeat(difficulty)
    val digest = MessageDigest.getInstance("SHA-256")
    val base = "$seed|"
    var nonce = 0
    while (nonce < maxIterations) {
      digest.reset()
      val h = toHex(digest.digest("$base$nonce".toByteArray(Charsets.UTF_8)))
      if (h.startsWith(prefix)) return PowResult(nonce, h)
      nonce++
    }
    digest.reset()
    return PowResult(nonce, toHex(digest.digest("$base$nonce".toByteArray(Charsets.UTF_8))))
  }
}
