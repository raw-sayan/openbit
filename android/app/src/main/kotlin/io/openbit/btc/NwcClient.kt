package io.openbit.btc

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
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class NwcConfig(
  val uri: String,
  val walletPubkey: String,
  val relay: String,
  val relays: List<String>,
  val secret: String,
  val clientPubkey: String,
  val lud16: String? = null,
)

data class NwcPayResult(
  val preimage: String,
  val preimageHash: String,
  val feesPaidMsats: Long? = null,
)

private data class JacPoint(val x: BigInteger, val y: BigInteger, val z: BigInteger)

object NwcClient {
  private val SECP_P = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
  private val SECP_N = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
  private val SECP_GX = BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
  private val SECP_GY = BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
  private val SECP_G = JacPoint(SECP_GX, SECP_GY, BigInteger.ONE)

  private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")
  private val HEX128_RE = Regex("^[0-9a-fA-F]{128}$")
  private val random = SecureRandom()
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private fun bigIntTo32Bytes(v: BigInteger): ByteArray {
    val raw = v.toByteArray()
    val out = ByteArray(32)
    if (raw.size == 32) return raw
    if (raw.size > 32) {
      System.arraycopy(raw, raw.size - 32, out, 0, 32)
    } else {
      System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
    }
    return out
  }

  private fun jacDouble(pt: JacPoint?): JacPoint? {
    if (pt == null || pt.z == BigInteger.ZERO || pt.y == BigInteger.ZERO) return null
    val y1Sq = pt.y.multiply(pt.y).mod(SECP_P)
    val s = BigInteger.valueOf(4).multiply(pt.x).multiply(y1Sq).mod(SECP_P)
    val m = BigInteger.valueOf(3).multiply(pt.x).multiply(pt.x).mod(SECP_P)
    val x3 = m.multiply(m).subtract(s.shiftLeft(1)).mod(SECP_P)
    val y1Fourth = y1Sq.multiply(y1Sq).mod(SECP_P)
    val y3 = m.multiply(s.subtract(x3)).subtract(BigInteger.valueOf(8).multiply(y1Fourth)).mod(SECP_P)
    val z3 = pt.y.multiply(pt.z).shiftLeft(1).mod(SECP_P)
    return if (z3 == BigInteger.ZERO) null else JacPoint(x3, y3, z3)
  }

  private fun jacAdd(p: JacPoint?, q: JacPoint?): JacPoint? {
    if (p == null || p.z == BigInteger.ZERO) return q
    if (q == null || q.z == BigInteger.ZERO) return p
    val z1Sq = p.z.multiply(p.z).mod(SECP_P)
    val z2Sq = q.z.multiply(q.z).mod(SECP_P)
    val u1 = p.x.multiply(z2Sq).mod(SECP_P)
    val u2 = q.x.multiply(z1Sq).mod(SECP_P)
    val s1 = p.y.multiply(q.z).multiply(z2Sq).mod(SECP_P)
    val s2 = q.y.multiply(p.z).multiply(z1Sq).mod(SECP_P)
    if (u1 == u2) {
      return if (s1 == s2) jacDouble(p) else null
    }
    val h = u2.subtract(u1).mod(SECP_P)
    val r = s2.subtract(s1).mod(SECP_P)
    val h2 = h.multiply(h).mod(SECP_P)
    val h3 = h.multiply(h2).mod(SECP_P)
    val u1h2 = u1.multiply(h2).mod(SECP_P)
    val x3 = r.multiply(r).subtract(h3).subtract(u1h2.shiftLeft(1)).mod(SECP_P)
    val y3 = r.multiply(u1h2.subtract(x3)).subtract(s1.multiply(h3)).mod(SECP_P)
    val z3 = h.multiply(p.z).multiply(q.z).mod(SECP_P)
    return if (z3 == BigInteger.ZERO) null else JacPoint(x3, y3, z3)
  }

  private fun toAffine(pt: JacPoint?): Pair<BigInteger, BigInteger>? {
    if (pt == null || pt.z == BigInteger.ZERO) return null
    val zInv = pt.z.modInverse(SECP_P)
    val zInv2 = zInv.multiply(zInv).mod(SECP_P)
    val zInv3 = zInv2.multiply(zInv).mod(SECP_P)
    return pt.x.multiply(zInv2).mod(SECP_P) to pt.y.multiply(zInv3).mod(SECP_P)
  }

  private fun pointMul(k: BigInteger, base: JacPoint = SECP_G): Pair<BigInteger, BigInteger>? {
    if (k <= BigInteger.ZERO) return null
    var acc: JacPoint? = null
    var addend: JacPoint? = base
    val bits = k.bitLength()
    for (i in 0 until bits) {
      if (k.testBit(i)) {
        acc = jacAdd(acc, addend)
      }
      addend = jacDouble(addend)
    }
    return toAffine(acc)
  }

  private fun liftX(x: BigInteger): Pair<BigInteger, BigInteger>? {
    if (x < BigInteger.ZERO || x >= SECP_P) return null
    val c = x.modPow(BigInteger.valueOf(3), SECP_P).add(BigInteger.valueOf(7)).mod(SECP_P)
    val exp = SECP_P.add(BigInteger.ONE).shiftRight(2)
    val y = c.modPow(exp, SECP_P)
    if (y.multiply(y).mod(SECP_P) != c) return null
    val evenY = if (y.testBit(0)) SECP_P.subtract(y) else y
    return x to evenY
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
    val d = BigInteger(privHex, 16)
    require(d >= BigInteger.ONE && d < SECP_N) { "Secret key out of secp256k1 scalar range" }
    val pt = pointMul(d) ?: throw IllegalStateException("Invalid public key derivation")
    return CryptoEngine.toHex(bigIntTo32Bytes(pt.first))
  }

  fun signSchnorr(msg32: ByteArray, priv32: ByteArray, aux32: ByteArray? = null): ByteArray {
    require(msg32.size == 32 && priv32.size == 32) { "BIP-340 requires 32-byte msg and secret" }
    val aux = aux32 ?: ByteArray(32).also { random.nextBytes(it) }
    require(aux.size == 32) { "BIP-340 aux randomness must be 32 bytes" }

    val d0 = BigInteger(1, priv32)
    require(d0 >= BigInteger.ONE && d0 < SECP_N) { "Invalid secp256k1 private key" }
    val pub = pointMul(d0) ?: throw IllegalStateException("Invalid secp256k1 point")
    val d = if (pub.second.testBit(0)) SECP_N.subtract(d0) else d0
    val px = bigIntTo32Bytes(pub.first)

    val auxHash = taggedHash("BIP0340/aux", aux)
    val dBytes = bigIntTo32Bytes(d)
    val t = ByteArray(32)
    for (i in 0 until 32) t[i] = (dBytes[i].toInt() xor auxHash[i].toInt()).toByte()

    val rand = taggedHash("BIP0340/nonce", t, px, msg32)
    val k0 = BigInteger(1, rand).mod(SECP_N)
    require(k0 != BigInteger.ZERO) { "Nonce generation failed (k0=0)" }
    val rPt = pointMul(k0) ?: throw IllegalStateException("Nonce point at infinity")
    val k = if (rPt.second.testBit(0)) SECP_N.subtract(k0) else k0
    val rx = bigIntTo32Bytes(rPt.first)

    val e = BigInteger(1, taggedHash("BIP0340/challenge", rx, px, msg32)).mod(SECP_N)
    val s = k.add(e.multiply(d)).mod(SECP_N)
    return rx + bigIntTo32Bytes(s)
  }

  fun verifySchnorr(msg32: ByteArray, pubX32: ByteArray, sig64: ByteArray): Boolean {
    return try {
      if (msg32.size != 32 || pubX32.size != 32 || sig64.size != 64) return false
      val pub = liftX(BigInteger(1, pubX32)) ?: return false
      val rx = sig64.copyOfRange(0, 32)
      val r = BigInteger(1, rx)
      val s = BigInteger(1, sig64.copyOfRange(32, 64))
      if (r >= SECP_P || s >= SECP_N) return false
      val e = BigInteger(1, taggedHash("BIP0340/challenge", rx, pubX32, msg32)).mod(SECP_N)
      val sG = pointMul(s, SECP_G)
      val negE = SECP_N.subtract(e).mod(SECP_N)
      val negEP = if (negE == BigInteger.ZERO) null else pointMul(negE, JacPoint(pub.first, pub.second, BigInteger.ONE))
      val rJac = jacAdd(
        sG?.let { JacPoint(it.first, it.second, BigInteger.ONE) },
        negEP?.let { JacPoint(it.first, it.second, BigInteger.ONE) },
      )
      val rAff = toAffine(rJac) ?: return false
      !rAff.second.testBit(0) && rAff.first == r
    } catch (_: Exception) {
      false
    }
  }

  fun computeNip04SharedSecret(privHex: String, theirPubHex: String): ByteArray {
    require(HEX64_RE.matches(privHex) && HEX64_RE.matches(theirPubHex)) {
      "Expected 64-hex keys for NIP-04 ECDH"
    }
    val theirPt = liftX(BigInteger(theirPubHex, 16))
      ?: throw IllegalArgumentException("Invalid secp256k1 x-only public key")
    val d = BigInteger(privHex, 16)
    require(d >= BigInteger.ONE && d < SECP_N) { "Invalid private key scalar" }
    val sharedPt = pointMul(d, JacPoint(theirPt.first, theirPt.second, BigInteger.ONE))
      ?: throw IllegalStateException("Invalid ECDH shared point")
    return bigIntTo32Bytes(sharedPt.first)
  }

  fun encryptNip04(plaintext: String, privHex: String, theirPubHex: String, ivOverride: ByteArray? = null): String {
    val shared = computeNip04SharedSecret(privHex, theirPubHex)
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
    val shared = computeNip04SharedSecret(privHex, theirPubHex)
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(shared, "AES"), IvParameterSpec(iv))
    return String(cipher.doFinal(ct), Charsets.UTF_8)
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
    return NwcConfig(
      uri = trimmed,
      walletPubkey = walletPubkey,
      relay = relays[0],
      relays = relays,
      secret = secret,
      clientPubkey = clientPubkey,
      lud16 = lud16,
    )
  }

  private fun hexToBytes(hex: String): ByteArray {
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
      out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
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
      while (true) {
        val h = readExact(2)
        val b0 = h[0].toInt() and 0xFF
        val b1 = h[1].toInt() and 0xFF
        val fin = (b0 and 0x80) != 0
        val opcode = b0 and 0x0F
        val masked = (b1 and 0x80) != 0
        var len = (b1 and 0x7F).toLong()
        if (len == 126L) {
          val ext = readExact(2)
          len = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
        } else if (len == 127L) {
          val ext = readExact(8)
          len = ByteBuffer.wrap(ext).long
        }
        require(len in 0..4_194_304L) { "WebSocket frame too large" }
        val maskKey = if (masked) readExact(4) else null
        val payload = readExact(len.toInt())
        if (maskKey != null) {
          for (i in payload.indices) payload[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
        }
        when (opcode) {
          0x8 -> return null
          0x9 -> sendFrame(0xA, payload)
          0xA -> continue
          0x1, 0x0 -> {
            frag.write(payload)
            if (fin) return String(frag.toByteArray(), Charsets.UTF_8)
          }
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

  private suspend fun nwcRpc(
    config: NwcConfig,
    method: String,
    params: JsonObject,
    proxyUrl: String,
    timeoutMs: Long,
  ): JsonObject = withContext(Dispatchers.IO) {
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
        val encrypted = encryptNip04(reqJson, config.secret, config.walletPubkey)
        val reqEvent = signNostrEvent(
          kind = 23194,
          content = encrypted,
          tags = buildJsonArray {
            add(buildJsonArray { add(JsonPrimitive("p")); add(JsonPrimitive(config.walletPubkey)) })
            add(buildJsonArray { add(JsonPrimitive("encryption")); add(JsonPrimitive("nip04")) })
          },
          privHex = config.secret,
        )
        val reqEventId = reqEvent["id"]!!.jsonPrimitive.content

        val filter = buildJsonObject {
          put("kinds", buildJsonArray { add(JsonPrimitive(23195)) })
          put("authors", buildJsonArray { add(JsonPrimitive(config.walletPubkey)) })
          put("#p", buildJsonArray { add(JsonPrimitive(config.clientPubkey)) })
          put("since", JsonPrimitive(System.currentTimeMillis() / 1000L - 30L))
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
            if (ev["kind"]?.jsonPrimitive?.intOrNull != 23195) continue
            if (!ev["pubkey"]?.jsonPrimitive?.contentOrNull.equals(config.walletPubkey, ignoreCase = true)) continue
            if (!verifyNostrEvent(ev)) continue
            val tags = ev["tags"] as? JsonArray
            val eTag = tags?.firstOrNull { t ->
              (t as? JsonArray)?.getOrNull(0)?.jsonPrimitive?.contentOrNull == "e"
            }?.jsonArray?.getOrNull(1)?.jsonPrimitive?.contentOrNull
            if (eTag != null && !eTag.equals(reqEventId, ignoreCase = true)) continue

            val plain = try {
              decryptNip04(ev["content"]!!.jsonPrimitive.content, config.secret, config.walletPubkey)
            } catch (_: Exception) {
              continue
            }
            val reply = try {
              json.parseToJsonElement(plain).jsonObject
            } catch (_: Exception) {
              continue
            }
            val resultType = reply["result_type"]?.jsonPrimitive?.contentOrNull
            if (resultType != null && resultType != method) continue
            val errObj = reply["error"] as? JsonObject
            if (errObj != null) {
              val errMsg = errObj["message"]?.jsonPrimitive?.contentOrNull
                ?: errObj["code"]?.jsonPrimitive?.contentOrNull
                ?: "NWC wallet error"
              throw IllegalStateException(errMsg)
            }
            return@withTimeout reply["result"] as? JsonObject ?: buildJsonObject {}
          }
        }
        @Suppress("UNREACHABLE_CODE")
        buildJsonObject {}
      } finally {
        ws.close()
      }
    }
  }

  suspend fun getBalance(config: NwcConfig, proxyUrl: String = ""): Long {
    val result = nwcRpc(
      config = config,
      method = "get_balance",
      params = buildJsonObject {},
      proxyUrl = proxyUrl,
      timeoutMs = 15_000L,
    )
    val msats = result["balance"]?.jsonPrimitive?.longOrNull
      ?: throw IllegalStateException("Invalid balance returned by NWC wallet")
    require(msats >= 0L) { "Negative NWC balance" }
    return msats / 1000L
  }

  suspend fun payInvoice(
    config: NwcConfig,
    bolt11: String,
    amountMsats: Long? = null,
    proxyUrl: String = "",
  ): NwcPayResult {
    val params = buildJsonObject {
      put("invoice", JsonPrimitive(bolt11.trim()))
      if (amountMsats != null && amountMsats > 0L) {
        put("amount", JsonPrimitive(amountMsats))
      }
    }
    val result = nwcRpc(
      config = config,
      method = "pay_invoice",
      params = params,
      proxyUrl = proxyUrl,
      timeoutMs = 45_000L,
    )
    val preimage = result["preimage"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
    if (preimage.isEmpty()) {
      throw IllegalStateException("NWC wallet did not return payment preimage")
    }
    val preimageHash = if (HEX64_RE.matches(preimage)) {
      CryptoEngine.sha256Hex(hexToBytes(preimage))
    } else {
      CryptoEngine.sha256Hex(preimage)
    }
    val feesPaid = result["fees_paid"]?.jsonPrimitive?.longOrNull
    return NwcPayResult(preimage = preimage, preimageHash = preimageHash, feesPaidMsats = feesPaid)
  }
}
