package io.openbit.btc

import fr.acinq.secp256k1.Secp256k1
import io.openbit.crypto.CryptoEngine
import io.openbit.net.Socks5HttpClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.floor
import kotlin.math.log2

data class NwcConfig(
  val uri: String,
  val walletPubkey: String,
  val relay: String,
  val relays: List<String>,
  val secret: String,
  val clientPubkey: String,
  val lud16: String? = null,
  val secretBytes: ByteArray = ByteArray(0),
) {
  fun wipe() {
    Arrays.fill(secretBytes, 0)
  }
}

data class NwcInfo(
  val capabilities: List<String> = emptyList(),
  val encryption: List<String> = listOf("nip04"),
)

data class NwcPayResult(
  val preimage: String,
  val preimageHash: String,
  val feesPaidMsats: Long? = null,
  val encryptionUsed: String = "nip04",
)

object NwcClient {
  private const val MAX_WS_MESSAGE_BYTES = 1_048_576L // 1 MiB strict max accumulated message size
  private const val MAX_REPLAY_CACHE = 4096

  private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")
  private val HEX128_RE = Regex("^[0-9a-fA-F]{128}$")
  private val random = SecureRandom()
  private val seenResponseIds = LinkedHashSet<String>()
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  @Synchronized
  private fun recordSeenResponseId(id: String): Boolean {
    val clean = id.lowercase(Locale.US)
    if (!HEX64_RE.matches(clean)) return false
    if (seenResponseIds.contains(clean)) return false
    if (seenResponseIds.size >= MAX_REPLAY_CACHE) {
      val first = seenResponseIds.firstOrNull()
      if (first != null) seenResponseIds.remove(first)
    }
    seenResponseIds.add(clean)
    return true
  }

  private fun hexToBytes(hex: String): ByteArray {
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
      out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
  }

  fun taggedHash(tag: String, vararg parts: ByteArray): ByteArray {
    val mdTag = MessageDigest.getInstance("SHA-256").digest(tag.toByteArray(Charsets.UTF_8))
    val md = MessageDigest.getInstance("SHA-256")
    md.update(mdTag)
    md.update(mdTag)
    for (p in parts) md.update(p)
    return md.digest()
  }

  fun getPublicKeyHex(privHex: String): String {
    require(HEX64_RE.matches(privHex)) { "Expected 64-hex secp256k1 secret key" }
    val privBytes = hexToBytes(privHex)
    require(Secp256k1.secKeyVerify(privBytes)) { "Secret key out of secp256k1 scalar range" }
    val uncompressed = Secp256k1.pubkeyCreate(privBytes)
    return CryptoEngine.toHex(uncompressed.copyOfRange(1, 33))
  }

  fun signSchnorr(msg32: ByteArray, priv32: ByteArray, aux32: ByteArray? = null): ByteArray {
    require(msg32.size == 32 && priv32.size == 32) { "BIP-340 requires 32-byte msg and secret" }
    require(Secp256k1.secKeyVerify(priv32)) { "Invalid secp256k1 private key" }
    val aux = aux32 ?: ByteArray(32).also { random.nextBytes(it) }
    require(aux.size == 32) { "BIP-340 aux randomness must be 32 bytes" }
    return Secp256k1.signSchnorr(msg32, priv32, aux)
  }

  fun verifySchnorr(msg32: ByteArray, pubX32: ByteArray, sig64: ByteArray): Boolean {
    return try {
      if (msg32.size != 32 || pubX32.size != 32 || sig64.size != 64) return false
      Secp256k1.verifySchnorr(sig64, msg32, pubX32)
    } catch (_: Exception) {
      false
    }
  }

  private val secp256k1Domain: ECDomainParameters by lazy {
    val curve: X9ECParameters = CustomNamedCurves.getByName("secp256k1")
    ECDomainParameters(curve.curve, curve.g, curve.n, curve.h)
  }

  fun computeEcdhX(privHex: String, theirPubHex: String): ByteArray {
    require(HEX64_RE.matches(privHex) && HEX64_RE.matches(theirPubHex)) {
      "Expected 64-hex keys for secp256k1 ECDH"
    }
    val privBytes = hexToBytes(privHex)
    require(Secp256k1.secKeyVerify(privBytes)) { "Invalid private key scalar" }
    val compressedPub = byteArrayOf(0x02) + hexToBytes(theirPubHex.lowercase(Locale.US))
    val point = secp256k1Domain.curve.decodePoint(compressedPub)
    require(!point.isInfinity && point.isValid) { "Invalid secp256k1 peer public key" }
    val agreement = ECDHBasicAgreement()
    agreement.init(ECPrivateKeyParameters(BigInteger(1, privBytes), secp256k1Domain))
    val sharedX = agreement.calculateAgreement(ECPublicKeyParameters(point, secp256k1Domain))
    return BigIntegers.asUnsignedByteArray(32, sharedX)
  }

  fun computeNip04SharedSecret(privHex: String, theirPubHex: String): ByteArray =
    computeEcdhX(privHex, theirPubHex)

  /**
   * Legacy NIP-04 encryption (AES-256-CBC without MAC or padding).
   * Used ONLY as an explicit fallback when the wallet does not support NIP-44 v2.
   */
  fun encryptNip04(plaintext: String, privHex: String, theirPubHex: String, ivOverride: ByteArray? = null): String {
    val shared = computeEcdhX(privHex, theirPubHex)
    val iv = ivOverride ?: ByteArray(16).also { random.nextBytes(it) }
    require(iv.size == 16) { "NIP-04 IV must be 16 bytes" }
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(shared, "AES"), IvParameterSpec(iv))
    val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
    val encB64 = Base64.getEncoder()
    return "${encB64.encodeToString(ct)}?iv=${encB64.encodeToString(iv)}"
  }

  fun decryptNip04(payload: String, privHex: String, theirPubHex: String): String {
    val sep = payload.indexOf("?iv=")
    require(sep != -1) { "Malformed NIP-04 ciphertext" }
    val dec = Base64.getDecoder()
    val ct = dec.decode(payload.substring(0, sep))
    val iv = dec.decode(payload.substring(sep + 4))
    require(iv.size == 16) { "Invalid NIP-04 IV length" }
    val shared = computeEcdhX(privHex, theirPubHex)
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(shared, "AES"), IvParameterSpec(iv))
    return String(cipher.doFinal(ct), Charsets.UTF_8)
  }

  private fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    for (p in parts) mac.update(p)
    return mac.doFinal()
  }

  private fun hkdfExpandSha256(prk: ByteArray, info: ByteArray, len: Int): ByteArray {
    val out = ByteArray(len)
    var prev = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < len) {
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(SecretKeySpec(prk, "HmacSHA256"))
      mac.update(prev)
      mac.update(info)
      mac.update(counter.toByte())
      prev = mac.doFinal()
      val copy = minOf(prev.size, len - offset)
      System.arraycopy(prev, 0, out, offset, copy)
      offset += copy
      counter += 1
    }
    return out
  }

  private fun calcNip44PaddedLen(unpaddedLen: Int): Int {
    require(unpaddedLen in 1..65535) { "NIP-44 plaintext length out of range (1..65535)" }
    if (unpaddedLen <= 32) return 32
    val nextPower = 1 shl (floor(log2((unpaddedLen - 1).toDouble())).toInt() + 1)
    val chunk = if (nextPower <= 256) 32 else nextPower / 8
    return chunk * (((unpaddedLen - 1) / chunk) + 1)
  }

  fun computeNip44ConversationKey(privHex: String, theirPubHex: String): ByteArray {
    val sharedX = computeEcdhX(privHex, theirPubHex)
    return hmacSha256("nip44-v2".toByteArray(Charsets.UTF_8), sharedX)
  }

  private fun chacha20Crypt(key32: ByteArray, nonce12: ByteArray, input: ByteArray): ByteArray {
    val engine = ChaCha7539Engine()
    engine.init(true, ParametersWithIV(KeyParameter(key32), nonce12))
    val out = ByteArray(input.size)
    engine.processBytes(input, 0, input.size, out, 0)
    return out
  }

  fun encryptNip44(
    plaintext: String,
    privHex: String,
    theirPubHex: String,
    nonceOverride: ByteArray? = null,
  ): String {
    val unpadded = plaintext.toByteArray(Charsets.UTF_8)
    val paddedLen = calcNip44PaddedLen(unpadded.size)
    val padded = ByteArray(2 + paddedLen)
    padded[0] = ((unpadded.size ushr 8) and 0xFF).toByte()
    padded[1] = (unpadded.size and 0xFF).toByte()
    System.arraycopy(unpadded, 0, padded, 2, unpadded.size)

    val nonce = nonceOverride ?: ByteArray(32).also { random.nextBytes(it) }
    require(nonce.size == 32) { "NIP-44 nonce must be 32 bytes" }
    val convKey = computeNip44ConversationKey(privHex, theirPubHex)
    val okm = hkdfExpandSha256(convKey, nonce, 76)
    val chachaKey = okm.copyOfRange(0, 32)
    val chachaNonce = okm.copyOfRange(32, 44)
    val hmacKey = okm.copyOfRange(44, 76)

    val ciphertext = chacha20Crypt(chachaKey, chachaNonce, padded)
    val mac = hmacSha256(hmacKey, nonce, ciphertext)
    val full = byteArrayOf(0x02) + nonce + ciphertext + mac
    return Base64.getEncoder().encodeToString(full)
  }

  fun decryptNip44(payload: String, privHex: String, theirPubHex: String): String {
    require(payload.isNotEmpty() && !payload.startsWith("#")) {
      "Unsupported NIP-44 payload version or format"
    }
    val raw = Base64.getDecoder().decode(payload)
    require(raw.size in 99..65603) { "Invalid NIP-44 payload size" }
    require(raw[0] == 0x02.toByte()) { "Unsupported NIP-44 version ${raw[0].toInt() and 0xFF}" }
    val nonce = raw.copyOfRange(1, 33)
    val ciphertext = raw.copyOfRange(33, raw.size - 32)
    val mac = raw.copyOfRange(raw.size - 32, raw.size)

    val convKey = computeNip44ConversationKey(privHex, theirPubHex)
    val okm = hkdfExpandSha256(convKey, nonce, 76)
    val chachaKey = okm.copyOfRange(0, 32)
    val chachaNonce = okm.copyOfRange(32, 44)
    val hmacKey = okm.copyOfRange(44, 76)

    val expectedMac = hmacSha256(hmacKey, nonce, ciphertext)
    require(MessageDigest.isEqual(mac, expectedMac)) { "NIP-44 MAC verification failed" }

    val padded = chacha20Crypt(chachaKey, chachaNonce, ciphertext)
    require(padded.size >= 34) { "Invalid NIP-44 padded plaintext" }
    val unpaddedLen = ((padded[0].toInt() and 0xFF) shl 8) or (padded[1].toInt() and 0xFF)
    require(unpaddedLen in 1..65535 && padded.size == 2 + calcNip44PaddedLen(unpaddedLen)) {
      "Invalid NIP-44 unpadded length"
    }
    return String(padded, 2, unpaddedLen, Charsets.UTF_8)
  }

  private fun isAllowedRelayUrl(rawRelay: String): Boolean {
    return try {
      val uri = URI(rawRelay)
      val scheme = uri.scheme?.lowercase(Locale.US)
      val host = uri.host?.lowercase(Locale.US).orEmpty()
      when (scheme) {
        "wss" -> host.isNotEmpty()
        "ws" -> host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host.endsWith(".onion")
        else -> false
      }
    } catch (_: Exception) {
      false
    }
  }

  fun parseNwcUri(raw: String): NwcConfig {
    val trimmed = raw.trim()
    require(trimmed.isNotEmpty()) { "NWC pairing URI is required" }
    require(trimmed.lowercase(Locale.US).startsWith("nostr+walletconnect://")) {
      "Expected nostr+walletconnect:// URI"
    }
    val afterScheme = trimmed.substring("nostr+walletconnect://".length)
    val qIdx = afterScheme.indexOf('?')
    require(qIdx != -1) { "NWC URI missing relay and secret query parameters" }
    val rawPubkey = afterScheme.substring(0, qIdx).trimEnd('/')
    require(HEX64_RE.matches(rawPubkey)) { "Invalid NWC wallet pubkey — expected 64-character hex" }
    val walletPubkey = rawPubkey.lowercase(Locale.US)

    val relays = ArrayList<String>()
    var secret = ""
    var lud16: String? = null
    for (pair in afterScheme.substring(qIdx + 1).split('&')) {
      if (pair.isEmpty()) continue
      val eq = pair.indexOf('=')
      val k = URLDecoder.decode(if (eq == -1) pair else pair.substring(0, eq), "UTF-8")
      val v = URLDecoder.decode(if (eq == -1) "" else pair.substring(eq + 1), "UTF-8").trim()
      when (k) {
        "relay" -> if (v.isNotEmpty()) relays.add(v)
        "secret" -> secret = v.lowercase(Locale.US)
        "lud16" -> if (v.isNotEmpty()) lud16 = v.take(120)
      }
    }
    require(relays.isNotEmpty()) { "NWC URI missing relay= parameter" }
    for (r in relays) {
      require(isAllowedRelayUrl(r)) {
        "Invalid NWC relay URL '$r' — wss:// (or .onion / localhost ws://) required"
      }
    }
    require(HEX64_RE.matches(secret)) { "Invalid NWC secret — expected 64-character hex" }
    val clientPubkey = getPublicKeyHex(secret)
    val secretBytes = CryptoEngine.fromHex(secret)
    return NwcConfig(
      uri = trimmed,
      walletPubkey = walletPubkey,
      relay = relays[0],
      relays = relays,
      secret = secret,
      clientPubkey = clientPubkey,
      lud16 = lud16,
      secretBytes = secretBytes,
    )
  }

  fun signNostrEvent(
    kind: Int,
    content: String,
    tags: JsonArray,
    privHex: String,
    createdAt: Long = System.currentTimeMillis() / 1000L,
  ): JsonObject {
    val pubkey = getPublicKeyHex(privHex)
    val arr = buildJsonArray {
      add(JsonPrimitive(0))
      add(JsonPrimitive(pubkey))
      add(JsonPrimitive(createdAt))
      add(JsonPrimitive(kind))
      add(tags)
      add(JsonPrimitive(content))
    }
    val serialized = json.encodeToString(JsonElement.serializer(), arr)
    val idBytes = CryptoEngine.sha256Bytes(serialized)
    val sigBytes = signSchnorr(idBytes, hexToBytes(privHex))
    return buildJsonObject {
      put("id", JsonPrimitive(CryptoEngine.toHex(idBytes)))
      put("pubkey", JsonPrimitive(pubkey))
      put("created_at", JsonPrimitive(createdAt))
      put("kind", JsonPrimitive(kind))
      put("tags", tags)
      put("content", JsonPrimitive(content))
      put("sig", JsonPrimitive(CryptoEngine.toHex(sigBytes)))
    }
  }

  fun verifyNostrEvent(ev: JsonObject): Boolean {
    val id = ev["id"]?.jsonPrimitive?.contentOrNull ?: return false
    val pubkey = ev["pubkey"]?.jsonPrimitive?.contentOrNull ?: return false
    val sig = ev["sig"]?.jsonPrimitive?.contentOrNull ?: return false
    val createdAt = ev["created_at"]?.jsonPrimitive?.longOrNull ?: return false
    val kind = ev["kind"]?.jsonPrimitive?.intOrNull ?: return false
    val tags = ev["tags"] as? JsonArray ?: return false
    val content = ev["content"]?.jsonPrimitive?.contentOrNull ?: return false
    if (!HEX64_RE.matches(id) || !HEX64_RE.matches(pubkey) || !HEX128_RE.matches(sig)) return false

    val arr = buildJsonArray {
      add(JsonPrimitive(0))
      add(JsonPrimitive(pubkey.lowercase(Locale.US)))
      add(JsonPrimitive(createdAt))
      add(JsonPrimitive(kind))
      add(tags)
      add(JsonPrimitive(content))
    }
    val expectedId = CryptoEngine.sha256Bytes(json.encodeToString(JsonElement.serializer(), arr))
    if (CryptoEngine.toHex(expectedId) != id.lowercase(Locale.US)) return false
    return verifySchnorr(expectedId, hexToBytes(pubkey), hexToBytes(sig))
  }

  private class MinimalWebSocket(
    private val socket: Socket,
    private val input: InputStream,
    private val output: OutputStream,
  ) {
    fun sendText(text: String) {
      sendFrame(0x1, text.toByteArray(Charsets.UTF_8))
    }

    @Synchronized
    fun sendFrame(opcode: Int, payload: ByteArray) {
      val len = payload.size
      val mask = ByteArray(4).also { random.nextBytes(it) }
      val head = when {
        len < 126 -> byteArrayOf((0x80 or opcode).toByte(), (0x80 or len).toByte())
        len < 65536 -> byteArrayOf(
          (0x80 or opcode).toByte(),
          (0x80 or 126).toByte(),
          ((len ushr 8) and 0xFF).toByte(),
          (len and 0xFF).toByte(),
        )
        else -> {
          val buf = ByteBuffer.allocate(10)
          buf.put((0x80 or opcode).toByte())
          buf.put((0x80 or 127).toByte())
          buf.putLong(len.toLong())
          buf.array()
        }
      }
      val masked = ByteArray(len)
      for (i in 0 until len) masked[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
      output.write(head)
      output.write(mask)
      output.write(masked)
      output.flush()
    }

    private fun readExact(n: Int): ByteArray {
      val out = ByteArray(n)
      var off = 0
      while (off < n) {
        val r = input.read(out, off, n - off)
        if (r == -1) throw EOFException("WebSocket closed")
        off += r
      }
      return out
    }

    fun readTextMessage(): String? {
      val frag = ByteArrayOutputStream()
      var expectingContinuation = false
      while (true) {
        val h = readExact(2)
        val b0 = h[0].toInt() and 0xFF
        val b1 = h[1].toInt() and 0xFF
        val fin = (b0 and 0x80) != 0
        val rsv = b0 and 0x70
        val opcode = b0 and 0x0F
        val masked = (b1 and 0x80) != 0

        require(rsv == 0) { "Unsupported WebSocket RSV bits" }
        require(!masked) { "RFC 6455 violation: server frame must not be masked" }
        require(opcode in listOf(0x0, 0x1, 0x2, 0x8, 0x9, 0xA)) { "Invalid WebSocket opcode $opcode" }

        var len = (b1 and 0x7F).toLong()
        if (len == 126L) {
          val ext = readExact(2)
          len = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
        } else if (len == 127L) {
          val ext = readExact(8)
          len = ByteBuffer.wrap(ext).long
        }
        require(len in 0..MAX_WS_MESSAGE_BYTES) { "WebSocket frame exceeds max size" }

        val isControl = opcode >= 0x8
        if (isControl) {
          require(fin && len <= 125L) { "RFC 6455 violation: invalid control frame" }
        } else {
          if (opcode == 0x0) {
            require(expectingContinuation) { "Unexpected WebSocket continuation frame" }
          } else {
            require(!expectingContinuation) { "Expected WebSocket continuation frame" }
          }
          require(frag.size().toLong() + len <= MAX_WS_MESSAGE_BYTES) {
            "Accumulated WebSocket message exceeds max size ($MAX_WS_MESSAGE_BYTES bytes)"
          }
        }

        val payload = readExact(len.toInt())
        when (opcode) {
          0x8 -> return null
          0x9 -> sendFrame(0xA, payload)
          0xA -> continue
          0x1, 0x0 -> {
            frag.write(payload)
            if (fin) {
              return String(frag.toByteArray(), Charsets.UTF_8)
            }
            expectingContinuation = true
          }
          0x2 -> throw IllegalStateException("Unexpected binary WebSocket frame from Nostr relay")
        }
      }
    }

    fun close() {
      try {
        sendFrame(0x8, ByteArray(0))
      } catch (_: Exception) {
      }
      try {
        socket.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun openWebSocket(relayUrl: String, proxyUrl: String, soTimeoutMs: Int = 20_000): MinimalWebSocket {
    val uri = URI(relayUrl)
    val isWss = uri.scheme.equals("wss", ignoreCase = true)
    val host = uri.host ?: throw IllegalArgumentException("Invalid relay host: $relayUrl")
    val port = if (uri.port > 0) uri.port else if (isWss) 443 else 80
    val proxy = Socks5HttpClient.parseProxyUrl(proxyUrl)
    if (host.lowercase(Locale.US).endsWith(".onion") && proxy == null) {
      throw IllegalStateException("Refusing .onion NWC relay without active Tor SOCKS5h proxy (fail-closed)")
    }

    val socket: Socket = if (proxy != null) {
      Socks5HttpClient.openSocks5Socket(proxy, host, port, isWss, soTimeoutMs)
    } else {
      val raw = Socket()
      raw.connect(InetSocketAddress(host, port), 15_000)
      raw.soTimeout = soTimeoutMs
      if (!isWss) {
        raw
      } else {
        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
          .createSocket(raw, host, port, true) as SSLSocket
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = params
        ssl.startHandshake()
        if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ssl.session)) {
          ssl.close()
          throw IllegalStateException("TLS hostname verification failed for $host")
        }
        ssl
      }
    }

    val wsKeyBytes = ByteArray(16).also { random.nextBytes(it) }
    val wsKey = Base64.getEncoder().encodeToString(wsKeyBytes)
    val expectedAccept = Base64.getEncoder().encodeToString(
      MessageDigest.getInstance("SHA-1")
        .digest("${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".toByteArray(Charsets.US_ASCII)),
    )
    val pathAndQuery = buildString {
      append(uri.rawPath.ifEmpty { "/" })
      if (!uri.rawQuery.isNullOrEmpty()) append("?${uri.rawQuery}")
    }
    val hostHeader = if (uri.port > 0) "$host:${uri.port}" else host
    val handshakeReq = buildString {
      append("GET $pathAndQuery HTTP/1.1\r\n")
      append("Host: $hostHeader\r\n")
      append("Upgrade: websocket\r\n")
      append("Connection: Upgrade\r\n")
      append("Sec-WebSocket-Key: $wsKey\r\n")
      append("Sec-WebSocket-Version: 13\r\n\r\n")
    }
    val out = socket.getOutputStream()
    val inp = socket.getInputStream()
    out.write(handshakeReq.toByteArray(Charsets.ISO_8859_1))
    out.flush()

    val headBuf = ByteArrayOutputStream()
    var foundEnd = false
    while (headBuf.size() < 16_384) {
      val b = inp.read()
      if (b == -1) throw EOFException("Relay closed during WebSocket handshake")
      headBuf.write(b)
      val arr = headBuf.toByteArray()
      val n = arr.size
      if (n >= 4 && arr[n - 4] == '\r'.code.toByte() && arr[n - 3] == '\n'.code.toByte() &&
        arr[n - 2] == '\r'.code.toByte() && arr[n - 1] == '\n'.code.toByte()
      ) {
        foundEnd = true
        break
      }
    }
    if (!foundEnd) {
      socket.close()
      throw IllegalStateException("WebSocket handshake headers too large")
    }
    val headLines = String(headBuf.toByteArray(), Charsets.ISO_8859_1).split("\r\n")
    require(Regex("^HTTP/1\\.1\\s+101\\b", RegexOption.IGNORE_CASE).containsMatchIn(headLines.firstOrNull().orEmpty())) {
      "WebSocket upgrade failed: ${headLines.firstOrNull().orEmpty()}"
    }
    val serverAccept = headLines
      .firstOrNull { it.lowercase(Locale.US).startsWith("sec-websocket-accept:") }
      ?.substringAfter(':')
      ?.trim()
    require(serverAccept == expectedAccept) { "Invalid Sec-WebSocket-Accept from relay" }

    return MinimalWebSocket(socket, inp, out)
  }

  suspend fun getInfo(config: NwcConfig, proxyUrl: String = "", timeoutMs: Long = 3_000L): NwcInfo =
    withContext(Dispatchers.IO) {
      withTimeout(timeoutMs) {
        val ws = openWebSocket(config.relay, proxyUrl, timeoutMs.toInt())
        try {
          val subId = "bci_${CryptoEngine.randomHex(6)}"
          val filter = buildJsonObject {
            put("kinds", buildJsonArray { add(JsonPrimitive(13194)) })
            put("authors", buildJsonArray { add(JsonPrimitive(config.walletPubkey)) })
            put("limit", JsonPrimitive(1))
          }
          ws.sendText(
            json.encodeToString(
              JsonArray.serializer(),
              buildJsonArray {
                add(JsonPrimitive("REQ"))
                add(JsonPrimitive(subId))
                add(filter)
              },
            ),
          )
          while (true) {
            val raw = ws.readTextMessage() ?: break
            val msg = try {
              json.parseToJsonElement(raw) as? JsonArray ?: continue
            } catch (_: Exception) {
              continue
            }
            val msgType = msg.getOrNull(0)?.jsonPrimitive?.contentOrNull ?: continue
            if (msgType == "EOSE" && msg.getOrNull(1)?.jsonPrimitive?.contentOrNull == subId) {
              break
            }
            if (msgType == "EVENT" && msg.getOrNull(1)?.jsonPrimitive?.contentOrNull == subId) {
              val ev = msg.getOrNull(2) as? JsonObject ?: continue
              if (ev["kind"]?.jsonPrimitive?.intOrNull != 13194) continue
              if (!ev["pubkey"]?.jsonPrimitive?.contentOrNull.equals(config.walletPubkey, ignoreCase = true)) continue
              if (!verifyNostrEvent(ev)) continue
              val caps = ev["content"]?.jsonPrimitive?.contentOrNull.orEmpty().trim()
                .split(Regex("\\s+")).filter { it.isNotEmpty() }
              val tags = ev["tags"] as? JsonArray
              val encStr = tags?.firstOrNull {
                (it as? JsonArray)?.getOrNull(0)?.jsonPrimitive?.contentOrNull == "encryption"
              }?.jsonArray?.getOrNull(1)?.jsonPrimitive?.contentOrNull
              val enc = encStr?.trim()?.split(Regex("\\s+"))?.filter { it.isNotEmpty() } ?: listOf("nip04")
              return@withTimeout NwcInfo(caps, enc)
            }
          }
          NwcInfo()
        } finally {
          ws.close()
        }
      }
    }

  private suspend fun nwcRpc(
    config: NwcConfig,
    method: String,
    params: JsonObject,
    proxyUrl: String,
    timeoutMs: Long,
    encryption: String = "auto",
  ): Pair<JsonObject, String> = withContext(Dispatchers.IO) {
    val scheme = if (encryption == "auto") {
      try {
        val info = getInfo(config, proxyUrl, 2_500L)
        if ("nip44_v2" in info.encryption) "nip44_v2" else "nip04"
      } catch (_: Exception) {
        "nip04"
      }
    } else {
      encryption
    }
    require(scheme == "nip44_v2" || scheme == "nip04") { "Unsupported NWC encryption scheme: $scheme" }

    withTimeout(timeoutMs) {
      val ws = openWebSocket(config.relay, proxyUrl, timeoutMs.toInt())
      try {
        val subId = "bc_${CryptoEngine.randomHex(6)}"
        val reqJson = json.encodeToString(
          JsonObject.serializer(),
          buildJsonObject {
            put("method", JsonPrimitive(method))
            put("params", params)
          },
        )
        val encrypted = if (scheme == "nip44_v2") {
          encryptNip44(reqJson, config.secret, config.walletPubkey)
        } else {
          encryptNip04(reqJson, config.secret, config.walletPubkey)
        }
        val reqEvent = signNostrEvent(
          kind = 23194,
          content = encrypted,
          tags = buildJsonArray {
            add(buildJsonArray { add(JsonPrimitive("p")); add(JsonPrimitive(config.walletPubkey)) })
            add(buildJsonArray { add(JsonPrimitive("encryption")); add(JsonPrimitive(scheme)) })
          },
          privHex = config.secret,
        )
        val reqEventId = reqEvent["id"]!!.jsonPrimitive.content
        val reqCreatedAt = reqEvent["created_at"]!!.jsonPrimitive.longOrNull ?: (System.currentTimeMillis() / 1000L)

        val filter = buildJsonObject {
          put("kinds", buildJsonArray { add(JsonPrimitive(23195)) })
          put("authors", buildJsonArray { add(JsonPrimitive(config.walletPubkey)) })
          put("#p", buildJsonArray { add(JsonPrimitive(config.clientPubkey)) })
          put("#e", buildJsonArray { add(JsonPrimitive(reqEventId)) })
          put("since", JsonPrimitive(reqCreatedAt - 30L))
        }
        ws.sendText(
          json.encodeToString(
            JsonArray.serializer(),
            buildJsonArray {
              add(JsonPrimitive("REQ"))
              add(JsonPrimitive(subId))
              add(filter)
            },
          ),
        )
        ws.sendText(
          json.encodeToString(
            JsonArray.serializer(),
            buildJsonArray {
              add(JsonPrimitive("EVENT"))
              add(reqEvent)
            },
          ),
        )

        while (true) {
          val raw = ws.readTextMessage() ?: throw IllegalStateException("NWC relay disconnected")
          val msg = try {
            json.parseToJsonElement(raw) as? JsonArray ?: continue
          } catch (_: Exception) {
            continue
          }
          val msgType = msg.getOrNull(0)?.jsonPrimitive?.contentOrNull ?: continue
          if (msgType == "OK" && msg.getOrNull(1)?.jsonPrimitive?.contentOrNull == reqEventId) {
            if (msg.getOrNull(2)?.jsonPrimitive?.booleanOrNull == false) {
              val reason = msg.getOrNull(3)?.jsonPrimitive?.contentOrNull ?: "rejected"
              throw IllegalStateException("NWC relay rejected request: $reason")
            }
          }
          if (msgType == "EVENT" && msg.getOrNull(1)?.jsonPrimitive?.contentOrNull == subId) {
            val ev = msg.getOrNull(2) as? JsonObject ?: continue
            val nowSec = System.currentTimeMillis() / 1000L
            val evCreatedAt = ev["created_at"]?.jsonPrimitive?.longOrNull ?: continue
            if (ev["kind"]?.jsonPrimitive?.intOrNull != 23195) continue
            if (!ev["pubkey"]?.jsonPrimitive?.contentOrNull.equals(config.walletPubkey, ignoreCase = true)) continue
            if (evCreatedAt < reqCreatedAt - 30L || evCreatedAt > nowSec + 60L) continue
            if (!verifyNostrEvent(ev)) continue

            val tags = ev["tags"] as? JsonArray ?: continue
            val eTags = tags.mapNotNull { t ->
              val arr = t as? JsonArray ?: return@mapNotNull null
              if (arr.getOrNull(0)?.jsonPrimitive?.contentOrNull == "e") {
                arr.getOrNull(1)?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
              } else null
            }
            if (!eTags.contains(reqEventId.lowercase(Locale.US))) continue

            val pTags = tags.mapNotNull { t ->
              val arr = t as? JsonArray ?: return@mapNotNull null
              if (arr.getOrNull(0)?.jsonPrimitive?.contentOrNull == "p") {
                arr.getOrNull(1)?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
              } else null
            }
            if (pTags.isNotEmpty() && !pTags.contains(config.clientPubkey.lowercase(Locale.US))) continue

            val evId = ev["id"]?.jsonPrimitive?.contentOrNull ?: continue
            if (!recordSeenResponseId(evId)) continue

            val plain = try {
              val contentStr = ev["content"]!!.jsonPrimitive.content
              if (contentStr.contains("?iv=")) {
                if (encryption == "nip44_v2") continue
                decryptNip04(contentStr, config.secret, config.walletPubkey)
              } else {
                decryptNip44(contentStr, config.secret, config.walletPubkey)
              }
            } catch (_: Exception) {
              continue
            }
            val reply = try {
              json.parseToJsonElement(plain).jsonObject
            } catch (_: Exception) {
              continue
            }
            val resultType = reply["result_type"]?.jsonPrimitive?.contentOrNull
            if (resultType != method) continue
            val errObj = reply["error"] as? JsonObject
            if (errObj != null) {
              val errMsg = errObj["message"]?.jsonPrimitive?.contentOrNull
                ?: errObj["code"]?.jsonPrimitive?.contentOrNull
                ?: "NWC wallet error"
              throw IllegalStateException(errMsg)
            }
            return@withTimeout (reply["result"] as? JsonObject ?: buildJsonObject {}) to scheme
          }
        }
        @Suppress("UNREACHABLE_CODE")
        buildJsonObject {} to scheme
      } finally {
        ws.close()
      }
    }
  }

  suspend fun getBalance(config: NwcConfig, proxyUrl: String = "", encryption: String = "auto"): Long {
    val (result, _) = nwcRpc(
      config = config,
      method = "get_balance",
      params = buildJsonObject {},
      proxyUrl = proxyUrl,
      timeoutMs = 15_000L,
      encryption = encryption,
    )
    val msats = result["balance"]?.jsonPrimitive?.longOrNull
      ?: throw IllegalStateException("Invalid balance returned by NWC wallet")
    require(msats >= 0L) { "Negative NWC balance" }
    return msats / 1000L
  }

  fun verifyPreimageHash(expectedPaymentHash: String?, preimageHex: String?): String {
    val expected = expectedPaymentHash?.trim()?.lowercase(Locale.US).orEmpty()
    if (!HEX64_RE.matches(expected)) {
      throw IllegalStateException("BOLT-11 invoice missing required 32-byte payment_hash")
    }
    val preimage = preimageHex?.trim()?.lowercase(Locale.US).orEmpty()
    if (!HEX64_RE.matches(preimage)) {
      throw IllegalStateException("NWC wallet returned invalid payment preimage (expected 32-byte hex)")
    }
    val preimageHash = CryptoEngine.sha256Hex(hexToBytes(preimage))
    if (preimageHash != expected) {
      throw IllegalStateException("NWC preimage SHA-256 does not match invoice payment_hash")
    }
    return preimageHash
  }

  suspend fun payInvoice(
    config: NwcConfig,
    bolt11: String,
    amountMsats: Long? = null,
    proxyUrl: String = "",
    encryption: String = "auto",
    nowSec: Long = System.currentTimeMillis() / 1000L,
  ): NwcPayResult {
    val parsed = BtcEngine.parseLightningInvoice(bolt11, nowSec)
    require(parsed is LightningResult.Valid) {
      "Invalid BOLT-11 invoice: ${(parsed as LightningResult.Invalid).reason}"
    }
    val expectedPaymentHash = parsed.paymentHash.trim().lowercase(Locale.US)
    if (!HEX64_RE.matches(expectedPaymentHash)) {
      throw IllegalStateException("BOLT-11 invoice missing required 32-byte payment_hash")
    }
    val params = buildJsonObject {
      put("invoice", JsonPrimitive(parsed.invoice))
      if (amountMsats != null && amountMsats > 0L) {
        put("amount", JsonPrimitive(amountMsats))
      }
    }
    val (result, scheme) = nwcRpc(
      config = config,
      method = "pay_invoice",
      params = params,
      proxyUrl = proxyUrl,
      timeoutMs = 45_000L,
      encryption = encryption,
    )
    val preimage = result["preimage"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
    val preimageHash = verifyPreimageHash(expectedPaymentHash, preimage)
    val feesPaid = result["fees_paid"]?.jsonPrimitive?.longOrNull
    return NwcPayResult(
      preimage = preimage,
      preimageHash = preimageHash,
      feesPaidMsats = feesPaid,
      encryptionUsed = scheme,
    )
  }
}
