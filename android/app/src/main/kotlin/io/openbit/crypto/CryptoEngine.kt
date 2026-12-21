package io.openbit.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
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
)

data class SealedBox(
  val ciphertext: String,
  val iv: String,
)

data class PowResult(
  val nonce: Int,
  val hash: String,
)

data class GateCredentials(
  val gateId: String,
  val verifier: String,
  val bundle: RoomBundle,
)

object CryptoEngine {
  private val random = SecureRandom()
  private val jsonCompact = Json {
    encodeDefaults = true
    ignoreUnknownKeys = true
    explicitNulls = true
  }

  private val CIPHER_BUCKETS = intArrayOf(1024, 4096, 14400)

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

  fun computeGateId(phrase: String): String {
    val normalized = normalizePhrase(phrase)
    val salt = sha256Bytes("openbit:gate:v2:salt:$normalized")
    val bits = pbkdf2Sha256("openbit:gate:v2:$normalized", salt, 100_000)
    return toHex(bits)
  }

  fun computeGateCredentials(phrase: String, passcode: String): GateCredentials {
    val cleanPass = validateRoomPasscode(passcode)
    val normalized = normalizePhrase(phrase)
    val gateId = computeGateId(normalized)
    val bundle = deriveRoomBundle(normalized, pin = cleanPass, version = "v3")
    val verifier = bundle.gateVerifier ?: sha256Hex("bitchain:gate:verify:$normalized:${bundle.fingerprint}")
    return GateCredentials(gateId = gateId, verifier = verifier, bundle = bundle)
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
    for (i in 0 until 5_000_000) {
      val nonce = baseNonce + i.toLong()
      val input = "openbit:pow:v1|$op|$cleanTarget|$tsSec|$nonce".toByteArray(Charsets.UTF_8)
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

  fun randomPhrase(wordCount: Int = 4): String {
    val words = ArrayList<String>(wordCount)
    repeat(wordCount) {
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

  private fun hkdfSha256(salt: ByteArray, ikm: ByteArray, info: ByteArray): ByteArray {
    val prk = hmacSha256(salt, ikm)
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(prk, "HmacSHA256"))
    mac.update(info)
    mac.update(0x01.toByte())
    return mac.doFinal()
  }

  fun deriveRoomBundle(phrase: String, pin: String = "", version: String = "v2"): RoomBundle {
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
      ratchetKeyBytes = currentRatchetKey,
      epoch = nextEpoch,
    )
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
    val pubFp = sha256Hex(rawPub).take(8)
    return IdentityKeys(
      pub = pub,
      pubFp = pubFp,
      privateKey = pair.private,
      publicKey = pair.public,
    )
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
    val x = BigInteger(1, raw.copyOfRange(1, 33))
    val y = BigInteger(1, raw.copyOfRange(33, 65))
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
    var nonce = 0
    while (nonce < maxIterations) {
      val h = sha256Hex("$seed|$nonce")
      if (h.startsWith(prefix)) return PowResult(nonce, h)
      nonce++
    }
    return PowResult(nonce, sha256Hex("$seed|$nonce"))
  }
}
