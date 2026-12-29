package io.openbit.net

import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.DEFAULT_MIN_CONFIRMATIONS
import io.openbit.btc.FINAL_CONFIRMATIONS
import io.openbit.btc.MAX_BTC_SATS
import io.openbit.btc.SATS_PER_BTC
import io.openbit.btc.SettlementState
import io.openbit.crypto.CryptoEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs
import kotlin.math.roundToLong

private const val MAX_HTTP_RESPONSE_BYTES = 4 * 1024 * 1024
private val HEADER_NAME_RE = Regex("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
private val CTL_CRLF_RE = Regex("[\\r\\n\\u0000]")

enum class TransportBackend(val prefValue: String) {
  NOSTR_MESH("nostr-mesh"),
  RELAY("relay"),
  SUPABASE("supabase");

  companion object {
    fun fromPref(raw: String?): TransportBackend =
      entries.firstOrNull { it.prefValue == raw } ?: NOSTR_MESH
  }
}

data class ProxyEndpoint(val host: String, val port: Int)

data class HttpResponse(val status: Int, val body: String)

@Serializable
data class RoomInfo(
  val id: String,
  val label: String,
  @SerialName("genesis_hash") val genesisHash: String,
  @SerialName("created_at") val createdAt: String,
  val height: Long = 0,
)

@Serializable
data class ProbeGateResult(
  val exists: Boolean = false,
  @SerialName("locked_seconds") val lockedSeconds: Int = 0,
  @SerialName("kdf_version") val kdfVersion: Int = 3,
  @SerialName("kdf_salt") val kdfSalt: String? = null,
)

@Serializable
data class GateVerifyResult(
  val verified: Boolean? = null,
  @SerialName("error_msg") val errorMsg: String? = null,
  @SerialName("locked_seconds") val lockedSeconds: Int? = null,
  val id: String? = null,
  val label: String? = null,
  @SerialName("genesis_hash") val genesisHash: String? = null,
  @SerialName("created_at") val createdAt: String? = null,
  val height: Long? = null,
)

@Serializable
data class RawBlock(
  val id: String,
  val height: Long,
  val alias: String,
  val kind: String = "msg",
  val ciphertext: String = "",
  val iv: String = "",
  @SerialName("prev_hash") val prevHash: String,
  val hash: String,
  val nonce: Long = 0,
  @SerialName("created_at") val createdAt: String,
  @SerialName("hash_version") val hashVersion: Int = 1,
  val shredded: Boolean = false,
)

@Serializable
data class CommitResult(
  val id: String? = null,
  val height: Long,
  val hash: String,
  @SerialName("prev_hash") val prevHash: String? = null,
  val nonce: Long = 0,
)

@Serializable
data class VerifyChainResult(
  val valid: Boolean,
  val blocks: Int = 0,
  @SerialName("broken_at") val brokenAt: Long? = null,
)

data class ElectrumEndpoint(val host: String, val port: Int, val useTls: Boolean, val url: String)

data class MempoolVerifyResult(
  val ok: Boolean,
  val found: Boolean,
  val txid: String,
  val paidSats: Long = 0,
  val exactMatch: Boolean = false,
  val confirmed: Boolean = false,
  val confirmedMatch: Boolean = false,
  val confirmations: Int = 0,
  val minConfirmations: Int = DEFAULT_MIN_CONFIRMATIONS,
  val state: SettlementState = SettlementState.INVALID,
  val verificationSource: String = "esplora-quorum (provider-reported)",
  val authoritative: Boolean = false,
  val blockHeight: Long? = null,
  val blockHash: String? = null,
  val error: String? = null,
)

object Socks5HttpClient {
  fun parseProxyUrl(raw: String): ProxyEndpoint? {
    val clean = raw.trim()
    if (clean.isEmpty()) return null
    val normalized = if (clean.contains("://")) clean else "socks5h://$clean"
    val uri = URI(normalized)
    require(uri.scheme?.lowercase(Locale.US)?.startsWith("socks5") == true) {
      "Unsupported proxy scheme '${uri.scheme}' — expected socks5h://host:port"
    }
    val host = uri.host ?: "127.0.0.1"
    val port = if (uri.port > 0) uri.port else 9050
    return ProxyEndpoint(host, port)
  }

  private fun readExact(input: InputStream, n: Int): ByteArray {
    val out = ByteArray(n)
    var off = 0
    while (off < n) {
      val read = input.read(out, off, n - off)
      if (read == -1) throw IllegalStateException("SOCKS5 socket closed unexpectedly")
      off += read
    }
    return out
  }

  fun openSocks5Socket(
    proxy: ProxyEndpoint,
    targetHost: String,
    targetPort: Int,
    useTls: Boolean,
    soTimeoutMs: Int = 20_000,
    connectTimeoutMs: Int = 12_000,
  ): Socket {
    val rawSocket = Socket()
    rawSocket.connect(InetSocketAddress(proxy.host, proxy.port), connectTimeoutMs)
    rawSocket.soTimeout = soTimeoutMs

    val out = rawSocket.getOutputStream()
    val input = rawSocket.getInputStream()

    // Greeting: SOCKS v5, 1 method, 0x00 (no auth)
    out.write(byteArrayOf(0x05, 0x01, 0x00))
    out.flush()
    val authReply = readExact(input, 2)
    if (authReply[0] != 0x05.toByte() || authReply[1] != 0x00.toByte()) {
      rawSocket.close()
      throw IllegalStateException("SOCKS5 proxy rejected no-auth handshake")
    }

    // CONNECT request with ATYP = 0x03 (domain name — prevents local DNS leaks)
    val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
    require(hostBytes.size <= 255) { "Target hostname too long for SOCKS5" }
    val req = ByteArray(7 + hostBytes.size)
    req[0] = 0x05
    req[1] = 0x01
    req[2] = 0x00
    req[3] = 0x03
    req[4] = hostBytes.size.toByte()
    System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
    req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
    req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
    out.write(req)
    out.flush()

    val head = readExact(input, 4)
    if (head[1] != 0x00.toByte()) {
      rawSocket.close()
      throw IllegalStateException("SOCKS5 CONNECT failed (code ${head[1].toInt() and 0xFF})")
    }
    when (head[3].toInt() and 0xFF) {
      0x01 -> readExact(input, 6)
      0x04 -> readExact(input, 18)
      0x03 -> {
        val len = readExact(input, 1)[0].toInt() and 0xFF
        readExact(input, len + 2)
      }
    }

    if (!useTls) return rawSocket

    val tlsSocket = (SSLSocketFactory.getDefault() as SSLSocketFactory)
      .createSocket(rawSocket, targetHost, targetPort, true) as SSLSocket
    val sslParams = tlsSocket.sslParameters
    sslParams.endpointIdentificationAlgorithm = "HTTPS"
    tlsSocket.sslParameters = sslParams
    tlsSocket.startHandshake()
    if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(targetHost, tlsSocket.session)) {
      tlsSocket.close()
      throw IllegalStateException("TLS hostname verification failed for $targetHost")
    }
    return tlsSocket
  }

  private class ExposedByteArrayOutputStream(initialCapacity: Int = 4096) : ByteArrayOutputStream(initialCapacity) {
    fun buffer(): ByteArray = buf
    fun length(): Int = count
  }

  private fun readBoundedHttpResponse(
    input: InputStream,
    maxBytes: Int = MAX_HTTP_RESPONSE_BYTES,
    isHead: Boolean = false,
  ): ByteArray {
    val out = ExposedByteArrayOutputStream(4096)
    val buf = ByteArray(8192)
    var total = 0
    var sepIdx = -1
    var scannedHeaderTo = 0
    var contentLength: Int? = null
    var isChunked = false
    var expectNoBody = isHead

    while (true) {
      val n = input.read(buf)
      if (n <= 0) break
      total += n
      if (total > maxBytes) {
        throw IllegalStateException("HTTP response exceeded max size ($maxBytes bytes)")
      }
      out.write(buf, 0, n)
      val backing = out.buffer()
      val curLen = out.length()
      if (sepIdx == -1) {
        val scanFrom = maxOf(0, scannedHeaderTo - 3)
        sepIdx = findHeaderSeparator(backing, curLen, scanFrom)
        scannedHeaderTo = curLen
        if (sepIdx != -1) {
          val headLines = String(backing, 0, sepIdx, Charsets.ISO_8859_1).split("\r\n")
          val statusCode = Regex("^HTTP/\\d\\.\\d\\s+(\\d{3})")
            .find(headLines.firstOrNull().orEmpty())
            ?.groupValues?.getOrNull(1)?.toIntOrNull()
          if (statusCode != null && (statusCode in 100..199 || statusCode == 204 || statusCode == 304)) {
            expectNoBody = true
          }
          for (line in headLines.drop(1)) {
            val lower = line.lowercase(Locale.US)
            if (lower.startsWith("content-length:")) {
              contentLength = line.substringAfter(':').trim().toIntOrNull()?.takeIf { it >= 0 }
            } else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
              isChunked = true
            }
          }
          if (expectNoBody) break
          val bodyRead = curLen - (sepIdx + 4)
          if (contentLength != null && bodyRead >= contentLength) break
          if (isChunked && endsWithChunkedTerminator(backing, curLen, sepIdx + 4)) break
        }
      } else {
        if (expectNoBody) break
        val bodyRead = curLen - (sepIdx + 4)
        if (contentLength != null && bodyRead >= contentLength) break
        if (isChunked && endsWithChunkedTerminator(backing, curLen, sepIdx + 4)) break
      }
    }
    return out.toByteArray()
  }

  private fun endsWithChunkedTerminator(raw: ByteArray, length: Int, bodyStart: Int): Boolean {
    val bodyLen = length - bodyStart
    if (bodyLen < 5) return false
    if (bodyLen == 5 &&
      raw[bodyStart] == '0'.code.toByte() &&
      raw[bodyStart + 1] == '\r'.code.toByte() &&
      raw[bodyStart + 2] == '\n'.code.toByte() &&
      raw[bodyStart + 3] == '\r'.code.toByte() &&
      raw[bodyStart + 4] == '\n'.code.toByte()
    ) {
      return true
    }
    return bodyLen >= 7 &&
      raw[length - 7] == '\r'.code.toByte() &&
      raw[length - 6] == '\n'.code.toByte() &&
      raw[length - 5] == '0'.code.toByte() &&
      raw[length - 4] == '\r'.code.toByte() &&
      raw[length - 3] == '\n'.code.toByte() &&
      raw[length - 2] == '\r'.code.toByte() &&
      raw[length - 1] == '\n'.code.toByte()
  }

  private fun decodeChunkedBody(raw: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    var offset = 0
    while (offset < raw.size) {
      val crlf = findCrlf(raw, offset)
      if (crlf == -1) break
      val sizeHex = String(raw, offset, crlf - offset, Charsets.US_ASCII).split(';')[0].trim()
      val len = sizeHex.toIntOrNull(16) ?: break
      if (len == 0) break
      val start = crlf + 2
      if (start + len > raw.size) break
      out.write(raw, start, len)
      offset = start + len + 2
    }
    return out.toByteArray()
  }

  private fun findCrlf(buf: ByteArray, from: Int): Int {
    for (i in from until buf.size - 1) {
      if (buf[i] == '\r'.code.toByte() && buf[i + 1] == '\n'.code.toByte()) return i
    }
    return -1
  }

  private fun findHeaderSeparator(buf: ByteArray, length: Int = buf.size, from: Int = 0): Int {
    for (i in from until length - 3) {
      if (buf[i] == '\r'.code.toByte() && buf[i + 1] == '\n'.code.toByte() &&
        buf[i + 2] == '\r'.code.toByte() && buf[i + 3] == '\n'.code.toByte()
      ) {
        return i
      }
    }
    return -1
  }

  fun requestViaSocks5(
    proxy: ProxyEndpoint,
    urlStr: String,
    method: String,
    headers: Map<String, String>,
    body: String?,
  ): HttpResponse {
    val uri = URI(urlStr)
    val isHttps = uri.scheme.equals("https", ignoreCase = true)
    require(isHttps || uri.scheme.equals("http", ignoreCase = true)) { "Unsupported scheme: ${uri.scheme}" }
    val cleanMethod = method.uppercase(Locale.US)
    require(cleanMethod.matches(Regex("^[A-Z]+$"))) { "Invalid HTTP method: $method" }
    val host = uri.host ?: throw IllegalArgumentException("Invalid URL host: $urlStr")
    require(!CTL_CRLF_RE.containsMatchIn(host) && !host.contains(" ")) { "Unsafe host header" }
    val port = if (uri.port > 0) uri.port else if (isHttps) 443 else 80
    val pathAndQuery = buildString {
      append(uri.rawPath.ifEmpty { "/" })
      if (!uri.rawQuery.isNullOrEmpty()) append("?${uri.rawQuery}")
    }
    require(!CTL_CRLF_RE.containsMatchIn(pathAndQuery) && !pathAndQuery.contains(" ")) {
      "Unsafe HTTP request path"
    }

    val bodyBytes = body?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
    val reqHeaders = LinkedHashMap<String, String>()
    reqHeaders["Host"] = if (uri.port > 0) "$host:${uri.port}" else host
    reqHeaders["Connection"] = "close"
    reqHeaders["User-Agent"] = "openbit-android/2.0"
    for ((k, v) in headers) {
      require(HEADER_NAME_RE.matches(k) && !CTL_CRLF_RE.containsMatchIn(v)) {
        "Unsafe HTTP header: $k"
      }
      reqHeaders[k] = v
    }
    if (body != null && !reqHeaders.containsKey("Content-Length")) {
      reqHeaders["Content-Length"] = bodyBytes.size.toString()
    }

    val headerStr = buildString {
      append("$cleanMethod $pathAndQuery HTTP/1.1\r\n")
      for ((k, v) in reqHeaders) {
        append("$k: $v\r\n")
      }
      append("\r\n")
    }

    val socket = openSocks5Socket(proxy, host, port, isHttps)
    socket.use { sock ->
      val out = sock.getOutputStream()
      out.write(headerStr.toByteArray(Charsets.ISO_8859_1))
      if (bodyBytes.isNotEmpty()) out.write(bodyBytes)
      out.flush()

      val raw = readBoundedHttpResponse(
        input = BufferedInputStream(sock.getInputStream(), 16_384),
        isHead = cleanMethod == "HEAD",
      )
      val sep = findHeaderSeparator(raw)
      if (sep == -1) throw IllegalStateException("Malformed HTTP response over SOCKS5")
      val headLines = String(raw, 0, sep, Charsets.ISO_8859_1).split("\r\n")
      val status = Regex("^HTTP/\\d\\.\\d\\s+(\\d{3})")
        .find(headLines.firstOrNull().orEmpty())
        ?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 502
      val isChunked = headLines.drop(1).any { line ->
        line.lowercase(Locale.US).startsWith("transfer-encoding:") &&
          line.lowercase(Locale.US).contains("chunked")
      }
      val rawBody = raw.copyOfRange(sep + 4, raw.size)
      val finalBody = if (isChunked) decodeChunkedBody(rawBody) else rawBody
      return HttpResponse(status, String(finalBody, Charsets.UTF_8))
    }
  }
}

class TransportClient(
  val relayUrl: String = "",
  val proxyUrl: String = "",
  private val supabaseUrl: String = DEFAULT_SUPABASE_URL,
  private val supabaseKey: String = DEFAULT_SUPABASE_KEY,
  val backend: TransportBackend = TransportBackend.SUPABASE,
  val nostrRelays: List<String>? = null,
  val allowDirect: Boolean = false,
  val esploraMirrors: List<String>? = null,
  val electrumUrl: String = "",
  val btcRpcUrl: String = "",
  val btcRpcAuth: String = "",
  private val onlineCheck: (() -> Boolean)? = null,
) {
  companion object {
    const val DEFAULT_SUPABASE_URL = "https://ysibtufnczfizyxwdkzt.supabase.co"
    const val DEFAULT_SUPABASE_KEY = "sb_publishable_KHycO2YnnoskJZbYdGP_8A_d3A4OO-7"
    const val DEFAULT_TOR_PROXY = "socks5h://127.0.0.1:9050"

    val DEFAULT_ESPLORA_MIRRORS = listOf(
      "https://mempool.space/api",
      "https://blockstream.info/api",
      "https://mempool.emzy.de/api",
      "https://mempool.bisq.services/api",
      "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api",
      "http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion/api",
    )

    val DEFAULT_PRICE_FEED_URLS = listOf(
      "https://mempool.space/api/v1/prices",
      "https://mempool.emzy.de/api/v1/prices",
      "https://api.coinbase.com/v2/prices/BTC-USD/spot",
      "https://api.kraken.com/0/public/Ticker?pair=XBTUSD",
      "https://www.bitstamp.net/api/v2/ticker/btcusd/",
    )

    private val rng = SecureRandom()

    fun isLoopbackHost(host: String): Boolean {
      val h = host.lowercase(Locale.US)
      return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]" || h == "10.0.2.2"
    }

    fun isPrivateLanHost(host: String): Boolean {
      val clean = host.trim().lowercase(Locale.US).removeSurrounding("[", "]")
      if (isLoopbackHost(clean)) return true
      if (clean.endsWith(".local")) return true
      val ipv4 = clean.split('.')
      if (ipv4.size == 4) {
        val a = ipv4[0].toIntOrNull() ?: return false
        val b = ipv4[1].toIntOrNull() ?: return false
        val c = ipv4[2].toIntOrNull() ?: return false
        val d = ipv4[3].toIntOrNull() ?: return false
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
      }
      return clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe80:")
    }

    fun isPrivateLanUrl(rawUrl: String): Boolean = try {
      isPrivateLanHost(URI(rawUrl.trim()).host.orEmpty())
    } catch (_: Exception) {
      false
    }

    fun isLoopbackUrl(rawUrl: String): Boolean {
      return try {
        isLoopbackHost(URI(rawUrl.trim()).host.orEmpty())
      } catch (_: Exception) {
        false
      }
    }

    fun validateEsploraUrl(rawUrl: String, hasProxy: Boolean): String {
      val clean = rawUrl.trim().trimEnd('/')
      if (clean.isEmpty()) return ""
      val uri = URI(clean)
      val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
      val host = uri.host?.lowercase(Locale.US).orEmpty()
      require(host.isNotEmpty()) { "Invalid Esplora URL: '$rawUrl'" }
      if (scheme == "https") {
        if (host.endsWith(".onion") && !hasProxy) {
          throw IllegalArgumentException("Refusing .onion Esplora mirror without Tor proxy (fail-closed)")
        }
        return clean
      }
      if (scheme == "http") {
        if (isLoopbackHost(host)) return clean
        if (host.endsWith(".onion")) {
          require(hasProxy) { "Refusing .onion Esplora mirror without Tor proxy (fail-closed)" }
          return clean
        }
        throw IllegalArgumentException("Refusing cleartext http:// Esplora mirror '$clean' — HTTPS or .onion required")
      }
      throw IllegalArgumentException("Unsupported Esplora scheme '$scheme'")
    }

    fun selectRandomizedMirrors(
      mirrors: List<String> = DEFAULT_ESPLORA_MIRRORS,
      hasProxy: Boolean,
      count: Int = mirrors.size,
    ): List<String> {
      val eligible = ArrayList<String>()
      val seen = HashSet<String>()
      for (raw in mirrors) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) continue
        val isOnion = try {
          URI(trimmed).host?.lowercase(Locale.US)?.endsWith(".onion") == true
        } catch (_: Exception) {
          false
        }
        if (isOnion && !hasProxy) continue
        val clean = validateEsploraUrl(trimmed, hasProxy)
        if (clean.isNotEmpty() && seen.add(clean)) eligible.add(clean)
      }
      for (i in eligible.size - 1 downTo 1) {
        val j = rng.nextInt(i + 1)
        val tmp = eligible[i]
        eligible[i] = eligible[j]
        eligible[j] = tmp
      }
      return eligible.take(maxOf(0, count))
    }

    fun parseElectrumUrl(raw: String): ElectrumEndpoint? {
      val clean = raw.trim()
      if (clean.isEmpty()) return null
      val normalized = if (clean.contains("://")) clean else "ssl://$clean"
      val uri = URI(normalized)
      val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
      require(scheme == "ssl" || scheme == "tls" || scheme == "tcp") {
        "Unsupported Electrum scheme '$scheme' — expected ssl:// or tcp://"
      }
      val host = uri.host ?: throw IllegalArgumentException("Electrum host is required")
      val useTls = scheme == "ssl" || scheme == "tls"
      val port = if (uri.port > 0) uri.port else if (useTls) 50002 else 50001
      require(port in 1..65535) { "Invalid Electrum port: $port" }
      return ElectrumEndpoint(host, port, useTls, "${if (useTls) "ssl" else "tcp"}://$host:$port")
    }

    fun validateRelayUrl(rawUrl: String, hasProxy: Boolean): String {
      val clean = rawUrl.trim().trimEnd('/')
      if (clean.isEmpty()) return ""
      val uri = URI(clean)
      val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
      val host = uri.host?.lowercase(Locale.US).orEmpty()
      require(host.isNotEmpty()) { "Invalid relay URL: '$rawUrl'" }
      if (scheme == "https") return clean
      if (scheme == "http") {
        if (isLoopbackHost(host)) return clean
        if (host.endsWith(".onion")) {
          require(hasProxy) { "Refusing .onion relay without active Tor SOCKS5h proxy (fail-closed)" }
          return clean
        }
        throw IllegalArgumentException("Refusing cleartext http:// remote relay '$clean' — HTTPS or .onion over Tor required")
      }
      throw IllegalArgumentException("Unsupported relay scheme '$scheme' — expected https:// or .onion")
    }
  }

  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private val proxyEndpoint: ProxyEndpoint? = Socks5HttpClient.parseProxyUrl(proxyUrl)
  private val cleanRelay = validateRelayUrl(relayUrl, proxyEndpoint != null)
  private val cleanSupabaseUrl = validateRelayUrl(supabaseUrl, proxyEndpoint != null)
  val effectiveBackend: TransportBackend = when {
    cleanRelay.isNotEmpty() -> TransportBackend.RELAY
    backend == TransportBackend.NOSTR_MESH -> TransportBackend.NOSTR_MESH
    else -> TransportBackend.SUPABASE
  }
  val nostrMesh: NostrMeshTransport? = if (effectiveBackend == TransportBackend.NOSTR_MESH) {
    NostrMeshTransport(
      rawRelays = nostrRelays,
      proxyUrl = proxyUrl,
      allowDirect = allowDirect,
      onlineCheck = onlineCheck,
    )
  } else {
    null
  }
  val isNostrMesh: Boolean get() = nostrMesh != null

  val modeLabel: String
    get() = when {
      nostrMesh != null -> nostrMesh.modeLabel
      cleanRelay.isNotEmpty() && proxyEndpoint != null -> "relay+tor"
      cleanRelay.isNotEmpty() -> "relay"
      proxyEndpoint != null -> "supabase+tor"
      else -> "supabase"
    }

  fun close() {
    nostrMesh?.close()
  }

  suspend fun httpRequest(
    url: String,
    method: String = "GET",
    headers: Map<String, String> = emptyMap(),
    body: String? = null,
  ): HttpResponse = withContext(Dispatchers.IO) {
    if (!isLoopbackUrl(url) && !(allowDirect && isPrivateLanUrl(url)) && onlineCheck?.invoke() == false) {
      throw OfflineException("Offline — no validated internet connection")
    }
    if (proxyEndpoint != null) {
      return@withContext Socks5HttpClient.requestViaSocks5(proxyEndpoint, url, method, headers, body)
    }

    val conn = (URL(url).openConnection() as HttpURLConnection).apply {
      requestMethod = method
      connectTimeout = 8_000
      readTimeout = 12_000
      for ((k, v) in headers) setRequestProperty(k, v)
      if (body != null) {
        doOutput = true
      }
    }
    try {
      if (body != null) {
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
      }
      val status = conn.responseCode
      val stream = if (status in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
      val text = stream?.use { readStreamTextBounded(it) } ?: ""
      HttpResponse(status, text)
    } finally {
      conn.disconnect()
    }
  }

  private fun readStreamTextBounded(input: InputStream, maxBytes: Int = MAX_HTTP_RESPONSE_BYTES): String {
    val out = ByteArrayOutputStream()
    val buf = ByteArray(8192)
    var total = 0
    while (true) {
      val n = input.read(buf)
      if (n <= 0) break
      total += n
      if (total > maxBytes) {
        throw IllegalStateException("HTTP response exceeded max size ($maxBytes bytes)")
      }
      out.write(buf, 0, n)
    }
    return String(out.toByteArray(), Charsets.UTF_8)
  }

  private suspend fun rpcRaw(fn: String, args: JsonObject): String {
    val bodyStr = json.encodeToString(JsonObject.serializer(), args)
    val res = if (cleanRelay.isNotEmpty()) {
      httpRequest(
        url = "$cleanRelay/rpc/$fn",
        method = "POST",
        headers = mapOf("Content-Type" to "application/json", "Accept" to "application/json"),
        body = bodyStr,
      )
    } else {
      if (cleanSupabaseUrl.isBlank() || supabaseKey.isBlank()) {
        throw IllegalStateException("Open Options (⋮) and enter a Server / Relay URL before dialing")
      }
      httpRequest(
        url = "$cleanSupabaseUrl/rest/v1/rpc/$fn",
        method = "POST",
        headers = mapOf(
          "apikey" to supabaseKey,
          "Content-Type" to "application/json",
          "Accept" to "application/json",
        ),
        body = bodyStr,
      )
    }

    if (res.status !in 200..299) {
      val errMsg = try {
        val obj = json.parseToJsonElement(res.body).jsonObject
        obj["error"]?.jsonPrimitive?.content ?: obj["message"]?.jsonPrimitive?.content
      } catch (_: Exception) {
        null
      }
      throw IllegalStateException(errMsg ?: "HTTP ${res.status}: ${res.body.take(120)}")
    }
    return res.body
  }

  suspend fun joinRoom(codeHash: String, label: String? = null): RoomInfo {
    val (powTs, powNonce) = withContext(Dispatchers.Default) {
      CryptoEngine.mineGatePow("join_room", codeHash)
    }
    val raw = rpcRaw(
      "join_room",
      buildJsonObject {
        put("p_code_hash", JsonPrimitive(codeHash))
        put("p_pow_ts", JsonPrimitive(powTs))
        put("p_pow_nonce", JsonPrimitive(powNonce))
      },
    )
    val rows = json.decodeFromString<List<RoomInfo>>(raw)
    return rows.firstOrNull() ?: throw IllegalStateException("Room handshake failed")
  }

  suspend fun probeGate(gateId: String): ProbeGateResult? {
    return try {
      val (powTs, powNonce) = withContext(Dispatchers.Default) {
        CryptoEngine.mineGatePow("probe_gate", gateId)
      }
      val raw = rpcRaw(
        "probe_gate",
        buildJsonObject {
          put("p_gate_id", JsonPrimitive(gateId))
          put("p_pow_ts", JsonPrimitive(powTs))
          put("p_pow_nonce", JsonPrimitive(powNonce))
        },
      )
      val rows = json.decodeFromString<List<ProbeGateResult>>(raw)
      rows.firstOrNull() ?: ProbeGateResult(exists = false, lockedSeconds = 0)
    } catch (e: Exception) {
      if (Regex("Could not find the function|PGRST202|Unknown RPC", RegexOption.IGNORE_CASE)
          .containsMatchIn(e.message.orEmpty())
      ) {
        null
      } else {
        throw e
      }
    }
  }

  suspend fun claimGateAndJoin(
    gateId: String,
    verifier: String,
    codeHash: String,
    label: String? = null,
    decoyVerifier: String? = null,
    decoyCodeHash: String? = null,
    kdfVersion: Int = 3,
    kdfSalt: String? = null,
  ): RoomInfo {
    val (powTs, powNonce) = withContext(Dispatchers.Default) {
      CryptoEngine.mineGatePow("claim_gate_and_join", gateId)
    }
    val raw = rpcRaw(
      "claim_gate_and_join",
      buildJsonObject {
        put("p_gate_id", JsonPrimitive(gateId))
        put("p_verifier", JsonPrimitive(verifier))
        put("p_code_hash", JsonPrimitive(codeHash))
        put("p_kdf_version", JsonPrimitive(kdfVersion))
        if (!kdfSalt.isNullOrEmpty()) {
          put("p_kdf_salt", JsonPrimitive(kdfSalt))
        }
        if (!decoyVerifier.isNullOrEmpty() && !decoyCodeHash.isNullOrEmpty()) {
          put("p_decoy_verifier", JsonPrimitive(decoyVerifier))
          put("p_decoy_code_hash", JsonPrimitive(decoyCodeHash))
        }
        put("p_pow_ts", JsonPrimitive(powTs))
        put("p_pow_nonce", JsonPrimitive(powNonce))
      },
    )
    val rows = json.decodeFromString<List<RoomInfo>>(raw)
    return rows.firstOrNull() ?: throw IllegalStateException("Channel claim failed")
  }

  suspend fun verifyGateAndJoin(
    gateId: String,
    verifier: String,
    codeHash: String,
    label: String? = null,
  ): RoomInfo {
    val (powTs, powNonce) = withContext(Dispatchers.Default) {
      CryptoEngine.mineGatePow("verify_gate_and_join", gateId)
    }
    val raw = rpcRaw(
      "verify_gate_and_join",
      buildJsonObject {
        put("p_gate_id", JsonPrimitive(gateId))
        put("p_verifier", JsonPrimitive(verifier))
        put("p_code_hash", JsonPrimitive(codeHash))
        put("p_pow_ts", JsonPrimitive(powTs))
        put("p_pow_nonce", JsonPrimitive(powNonce))
      },
    )
    val rows = json.decodeFromString<List<GateVerifyResult>>(raw)
    val row = rows.firstOrNull() ?: throw IllegalStateException("Channel gate verification failed")
    if (row.verified == false) {
      throw IllegalStateException(row.errorMsg ?: "Wrong channel passcode — access denied")
    }
    val roomId = row.id ?: throw IllegalStateException("Room handshake failed")
    return RoomInfo(
      id = roomId,
      label = row.label ?: "sealed",
      genesisHash = row.genesisHash.orEmpty(),
      createdAt = row.createdAt.orEmpty(),
      height = row.height ?: 0L,
    )
  }

  suspend fun fetchBlocks(codeHash: String, after: Long): List<RawBlock> {
    val raw = rpcRaw(
      "fetch_blocks",
      buildJsonObject {
        put("p_code_hash", JsonPrimitive(codeHash))
        put("p_after", JsonPrimitive(after))
      },
    )
    return json.decodeFromString<List<RawBlock>>(raw)
  }

  suspend fun commitBlock(
    codeHash: String,
    blindedAlias: String,
    ciphertext: String,
    iv: String,
    ttlSeconds: Int? = null,
  ): CommitResult {
    val base = buildJsonObject {
      put("p_code_hash", JsonPrimitive(codeHash))
      put("p_alias", JsonPrimitive(blindedAlias))
      put("p_ciphertext", JsonPrimitive(ciphertext))
      put("p_iv", JsonPrimitive(iv))
      put("p_kind", JsonPrimitive("msg"))
    }
    val raw = try {
      if (ttlSeconds != null && ttlSeconds > 0) {
        val withTtl = JsonObject(base + ("p_ttl_seconds" to JsonPrimitive(ttlSeconds)))
        rpcRaw("commit_block", withTtl)
      } else {
        rpcRaw("commit_block", base)
      }
    } catch (e: Exception) {
      if (ttlSeconds != null && ttlSeconds > 0 &&
        Regex("p_ttl_seconds|Could not find the function", RegexOption.IGNORE_CASE)
          .containsMatchIn(e.message.orEmpty())
      ) {
        rpcRaw("commit_block", base)
      } else {
        throw e
      }
    }
    val rows = json.decodeFromString<List<CommitResult>>(raw)
    return rows.firstOrNull() ?: throw IllegalStateException("Block commit rejected")
  }

  suspend fun verifyChain(codeHash: String): VerifyChainResult {
    val raw = rpcRaw(
      "verify_chain",
      buildJsonObject { put("p_code_hash", JsonPrimitive(codeHash)) },
    )
    val rows = json.decodeFromString<List<VerifyChainResult>>(raw)
    return rows.firstOrNull() ?: throw IllegalStateException("Verify chain failed")
  }

  private val priceCacheLock = Any()
  private var cachedBtcUsd: Pair<Double, Long>? = null

  private fun parsePriceResponse(url: String, body: String): Double? {
    return try {
      val obj = json.parseToJsonElement(body).jsonObject
      when {
        url.contains("coinbase.com") ->
          obj["data"]?.jsonObject?.get("amount")?.jsonPrimitive?.contentOrNull?.toDoubleOrNull()
        url.contains("kraken.com") ->
          obj["result"]?.jsonObject?.get("XXBTZUSD")?.jsonObject?.get("c")
            ?.jsonArray?.firstOrNull()?.jsonPrimitive?.contentOrNull?.toDoubleOrNull()
        url.contains("bitstamp.net") ->
          obj["last"]?.jsonPrimitive?.contentOrNull?.toDoubleOrNull()
        else -> obj["USD"]?.jsonPrimitive?.doubleOrNull
      }?.takeIf { it.isFinite() && it > 0.0 }
    } catch (_: Exception) {
      null
    }
  }

  suspend fun fetchBtcPriceUsd(
    feedUrls: List<String> = DEFAULT_PRICE_FEED_URLS,
  ): Double? {
    if (proxyEndpoint == null && !allowDirect && feedUrls.any { !isLoopbackUrl(it) }) {
      return null
    }
    val now = System.currentTimeMillis()
    synchronized(priceCacheLock) {
      val cur = cachedBtcUsd
      if (cur != null && now - cur.second < 60_000L) return cur.first
    }
    val shuffled = feedUrls.toMutableList()
    for (i in shuffled.size - 1 downTo 1) {
      val j = rng.nextInt(i + 1)
      val tmp = shuffled[i]
      shuffled[i] = shuffled[j]
      shuffled[j] = tmp
    }
    val selected = shuffled.take(minOf(3, shuffled.size))
    val prices = coroutineScope {
      selected.map { url ->
        async {
          try {
            val res = httpRequest(url)
            if (res.status in 200..299) parsePriceResponse(url, res.body) else null
          } catch (_: Exception) {
            null
          }
        }
      }.awaitAll().filterNotNull().sorted()
    }
    if (prices.isEmpty()) return synchronized(priceCacheLock) { cachedBtcUsd?.first }
    val median = prices[prices.size / 2]
    val consistent = prices.filter { abs(it - median) / median <= 0.15 }
    val finalList = consistent.ifEmpty { listOf(median) }
    val chosen = finalList[finalList.size / 2]
    synchronized(priceCacheLock) {
      cachedBtcUsd = chosen to now
    }
    return chosen
  }

  private sealed interface MirrorCheckResult {
    data class Found(
      val mirror: String,
      val paidSats: Long,
      val rawConfirmed: Boolean,
      val blockHeight: Long?,
      val blockHash: String?,
      val confirmations: Int,
    ) : MirrorCheckResult
    data class NotFound(val mirror: String) : MirrorCheckResult
    data class Mismatch(val mirror: String, val error: String) : MirrorCheckResult
    data class Error(val mirror: String, val error: String) : MirrorCheckResult
  }

  private suspend fun querySingleEsploraMirror(
    mirrorBase: String,
    cleanTx: String,
    targetAddress: String,
    normBlockHash: String?,
  ): MirrorCheckResult {
    val base = mirrorBase.trimEnd('/')
    return try {
      val (txRes, tipRes) = coroutineScope {
        val txDef = async { httpRequest("$base/tx/$cleanTx") }
        val tipDef = async {
          try {
            httpRequest("$base/blocks/tip/height")
          } catch (_: Exception) {
            null
          }
        }
        txDef.await() to tipDef.await()
      }
      if (txRes.status == 404) return MirrorCheckResult.NotFound(base)
      if (txRes.status !in 200..299) return MirrorCheckResult.Error(base, "HTTP ${txRes.status}")

      val txJson = json.parseToJsonElement(txRes.body).jsonObject
      val returnedTxid = txJson["txid"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
      if (returnedTxid != null && returnedTxid != cleanTx) {
        return MirrorCheckResult.Mismatch(base, "Mismatched txid")
      }
      val vout = txJson["vout"] as? JsonArray ?: JsonArray(emptyList())
      var paidSats = 0L
      for (item in vout) {
        val vo = item as? JsonObject ?: continue
        val outAddr = vo["scriptpubkey_address"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
        val valSats = vo["value"]?.jsonPrimitive?.longOrNull ?: 0L
        if (outAddr == targetAddress && valSats in 1L..MAX_BTC_SATS) {
          paidSats += valSats
        }
      }
      val statusObj = txJson["status"]?.jsonObject
      val rawConfirmed = statusObj?.get("confirmed")?.jsonPrimitive?.content == "true"
      val blockHeight = statusObj?.get("block_height")?.jsonPrimitive?.longOrNull
      val reportedHash = statusObj?.get("block_hash")?.jsonPrimitive?.contentOrNull
        ?.trim()?.lowercase(Locale.US)?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }

      if (rawConfirmed && normBlockHash != null && reportedHash != null && reportedHash != normBlockHash) {
        return MirrorCheckResult.Error(base, "Block hash disagrees with expected blockHash")
      }

      var verifiedBlockHash = reportedHash
      if (rawConfirmed && blockHeight != null) {
        val heightHashRes = try {
          httpRequest("$base/block-height/$blockHeight")
        } catch (_: Exception) {
          null
        }
        if (heightHashRes != null && heightHashRes.status in 200..299) {
          val hTxt = heightHashRes.body.trim().lowercase(Locale.US)
          if (Regex("^[0-9a-f]{64}$").matches(hTxt)) {
            if (reportedHash != null && hTxt != reportedHash) {
              return MirrorCheckResult.Error(base, "Block height hash disagrees with tx block_hash")
            }
            verifiedBlockHash = hTxt
          }
        } else if (reportedHash != null && heightHashRes?.status == 404) {
          return MirrorCheckResult.Error(base, "Mirror failed block-height header sanity check")
        }
        if (verifiedBlockHash != null) {
          val blkRes = try {
            httpRequest("$base/block/$verifiedBlockHash")
          } catch (_: Exception) {
            null
          }
          if (blkRes != null && blkRes.status in 200..299) {
            try {
              val blkJson = json.parseToJsonElement(blkRes.body).jsonObject
              val blkId = blkJson["id"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US) ?: verifiedBlockHash
              val blkH = blkJson["height"]?.jsonPrimitive?.longOrNull ?: blockHeight
              if (blkId != verifiedBlockHash || blkH != blockHeight) {
                return MirrorCheckResult.Error(base, "Block header metadata mismatch")
              }
            } catch (_: Exception) {
            }
          }
        }
      }

      var confirmations = 0
      if (rawConfirmed && blockHeight != null) {
        val tipHeight = if (tipRes != null && tipRes.status in 200..299) {
          tipRes.body.trim().toLongOrNull()
        } else {
          null
        }
        confirmations = if (tipHeight != null && tipHeight >= blockHeight) {
          (tipHeight - blockHeight + 1).toInt()
        } else {
          1
        }
      }
      MirrorCheckResult.Found(
        mirror = base,
        paidSats = paidSats,
        rawConfirmed = rawConfirmed,
        blockHeight = blockHeight,
        blockHash = verifiedBlockHash,
        confirmations = confirmations,
      )
    } catch (e: Exception) {
      MirrorCheckResult.Error(base, e.message ?: "Mirror lookup failed")
    }
  }

  private fun openElectrumSocket(ep: ElectrumEndpoint): Socket {
    val isLocal = isLoopbackHost(ep.host)
    if (!isLocal && !(allowDirect && isPrivateLanHost(ep.host)) && onlineCheck?.invoke() == false) {
      throw OfflineException("Offline — no validated internet connection")
    }
    val isOnion = ep.host.lowercase(Locale.US).endsWith(".onion")
    if (isOnion && proxyEndpoint == null) {
      throw IllegalStateException("Refusing .onion Electrum server without Tor proxy (fail-closed)")
    }
    if (!isLocal && proxyEndpoint == null && !allowDirect) {
      throw IllegalStateException("Refusing clearnet Electrum server without Tor proxy (fail-closed)")
    }
    if (!ep.useTls && !isLocal && !isOnion) {
      throw IllegalArgumentException("Refusing unencrypted tcp:// remote Electrum server — use ssl:// or .onion")
    }
    if (proxyEndpoint != null && !isLocal) {
      return Socks5HttpClient.openSocks5Socket(proxyEndpoint, ep.host, ep.port, ep.useTls, 15_000)
    }
    val raw = Socket()
    raw.connect(InetSocketAddress(ep.host, ep.port), 12_000)
    raw.soTimeout = 15_000
    if (!ep.useTls) return raw
    val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
      .createSocket(raw, ep.host, ep.port, true) as SSLSocket
    val sslParams = tls.sslParameters
    sslParams.endpointIdentificationAlgorithm = "HTTPS"
    tls.sslParameters = sslParams
    tls.startHandshake()
    return tls
  }

  private fun doubleSha256ReverseHex(bytes: ByteArray): String {
    val h1 = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
    val h2 = java.security.MessageDigest.getInstance("SHA-256").digest(h1)
    return CryptoEngine.toHex(h2.reversedArray())
  }

  suspend fun verifyTxViaElectrum(
    electrumEndpointUrl: String,
    txid: String,
    address: String,
    minSats: Long,
    minConfirmations: Int = DEFAULT_MIN_CONFIRMATIONS,
    previouslyConfirmed: Boolean = false,
    blockHash: String? = null,
  ): MempoolVerifyResult = withContext(Dispatchers.IO) {
    val cleanTx = txid.trim().lowercase(Locale.US)
    val ep = parseElectrumUrl(electrumEndpointUrl)
      ?: return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, error = "Electrum URL missing")
    val addrCheck = BtcEngine.validateBtcAddress(address)
    if (addrCheck !is BtcAddressResult.Valid) {
      return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, error = "Invalid mainnet address")
    }
    val scripthash = BtcEngine.addressToElectrumScripthash(addrCheck.address)
    val reqConf = minConfirmations.coerceAtLeast(1)
    try {
      openElectrumSocket(ep).use { sock ->
        val out = sock.getOutputStream()
        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))

        fun rpc(id: Int, method: String, params: JsonArray): kotlinx.serialization.json.JsonElement {
          val req = json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
              put("jsonrpc", JsonPrimitive("2.0"))
              put("id", JsonPrimitive(id))
              put("method", JsonPrimitive(method))
              put("params", params)
            },
          ) + "\n"
          out.write(req.toByteArray(Charsets.UTF_8))
          out.flush()
          while (true) {
            val line = reader.readLine() ?: throw IllegalStateException("Electrum socket closed")
            if (line.isBlank()) continue
            val obj = json.parseToJsonElement(line).jsonObject
            if (obj["id"]?.jsonPrimitive?.intOrNull == id) {
              val errObj = obj["error"]
              if (errObj != null && errObj !is kotlinx.serialization.json.JsonNull) {
                throw IllegalStateException(errObj.toString())
              }
              return obj["result"] ?: throw IllegalStateException("Empty Electrum result")
            }
          }
        }

        val tipObj = rpc(1, "blockchain.headers.subscribe", JsonArray(emptyList())).jsonObject
        val tipHeight = tipObj["height"]?.jsonPrimitive?.longOrNull ?: 0L
        val history = rpc(2, "blockchain.scripthash.get_history", JsonArray(listOf(JsonPrimitive(scripthash)))).jsonArray
        val histEntry = history.firstOrNull {
          (it as? JsonObject)?.get("tx_hash")?.jsonPrimitive?.contentOrNull?.equals(cleanTx, ignoreCase = true) == true
        } as? JsonObject ?: return@withContext MempoolVerifyResult(
          ok = false,
          found = false,
          txid = cleanTx,
          state = if (previouslyConfirmed) SettlementState.UNVERIFIED else SettlementState.INVALID,
          verificationSource = "electrum (${ep.host})",
          error = "Transaction not found in Electrum scripthash history",
        )

        val txVerbose = rpc(3, "blockchain.transaction.get", JsonArray(listOf(JsonPrimitive(cleanTx), JsonPrimitive(true)))).jsonObject
        val returnedTxid = txVerbose["txid"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
        if (returnedTxid != cleanTx) {
          return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, verificationSource = "electrum (${ep.host})", error = "Electrum returned mismatched txid")
        }
        val vout = txVerbose["vout"] as? JsonArray ?: JsonArray(emptyList())
        var paidSats = 0L
        for (item in vout) {
          val vo = item as? JsonObject ?: continue
          val spk = vo["scriptPubKey"] as? JsonObject ?: continue
          val addrs = (spk["addresses"] as? JsonArray)?.mapNotNull { it.jsonPrimitive.contentOrNull?.lowercase(Locale.US) }
            ?: listOfNotNull(spk["address"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US))
          val valBtc = vo["value"]?.jsonPrimitive?.doubleOrNull ?: 0.0
          if (addrCheck.address in addrs && valBtc > 0.0 && valBtc <= 21_000_000.0) {
            paidSats += (valBtc * SATS_PER_BTC).roundToLong()
          }
        }

        val txHeight = histEntry["height"]?.jsonPrimitive?.longOrNull ?: 0L
        var txBlockHash = txVerbose["blockhash"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
          ?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }
        if (txHeight > 0L) {
          val headerHex = rpc(4, "blockchain.block.header", JsonArray(listOf(JsonPrimitive(txHeight)))).jsonPrimitive.content.trim()
          if (!Regex("^[0-9a-fA-F]{160}$").matches(headerHex)) {
            return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "electrum (${ep.host})", error = "Invalid 80-byte Electrum block header")
          }
          val computedHash = doubleSha256ReverseHex(CryptoEngine.fromHex(headerHex))
          if (txBlockHash != null && txBlockHash != computedHash) {
            return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "electrum (${ep.host})", error = "Electrum block header hash mismatch")
          }
          txBlockHash = computedHash
          val normExpectedHash = blockHash?.trim()?.lowercase(Locale.US)?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }
          if (normExpectedHash != null && txBlockHash != normExpectedHash) {
            return@withContext MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "electrum (${ep.host})", error = "Electrum block hash does not match expected blockHash")
          }
        }

        val confirmations = when {
          txHeight > 0L && tipHeight >= txHeight -> (tipHeight - txHeight + 1L).toInt()
          txVerbose["confirmations"]?.jsonPrimitive?.intOrNull != null -> txVerbose["confirmations"]!!.jsonPrimitive.intOrNull!!
          txHeight > 0L -> 1
          else -> 0
        }
        val exactMatch = paidSats >= minSats
        val confirmed = confirmations >= reqConf
        val confirmedMatch = exactMatch && confirmed
        val state = when {
          !exactMatch -> SettlementState.INVALID
          confirmations <= 0 -> if (previouslyConfirmed) SettlementState.REORGED else SettlementState.MEMPOOL_SEEN
          confirmations < reqConf -> SettlementState.CONFIRMING
          confirmations >= FINAL_CONFIRMATIONS -> SettlementState.FINAL
          else -> SettlementState.CONFIRMED
        }
        MempoolVerifyResult(
          ok = true,
          found = true,
          txid = cleanTx,
          paidSats = paidSats,
          exactMatch = exactMatch,
          confirmed = confirmed,
          confirmedMatch = confirmedMatch,
          confirmations = confirmations,
          minConfirmations = reqConf,
          state = state,
          verificationSource = "electrum (${ep.host})",
          authoritative = false,
          blockHeight = if (txHeight > 0L) txHeight else null,
          blockHash = txBlockHash,
        )
      }
    } catch (e: Exception) {
      MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = SettlementState.UNVERIFIED,
        verificationSource = "electrum (${ep.host})",
        error = e.message ?: "Electrum lookup failed",
      )
    }
  }

  private suspend fun verifyTxViaBitcoinCoreRpc(
    rpcUrl: String,
    rpcAuth: String,
    cleanTx: String,
    targetAddress: String,
    minSats: Long,
    reqConf: Int,
    previouslyConfirmed: Boolean,
    normBlockHash: String?,
  ): MempoolVerifyResult {
    if (proxyEndpoint == null && !allowDirect && !isLoopbackUrl(rpcUrl)) {
      return MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = SettlementState.UNVERIFIED,
        verificationSource = "bitcoin-core-rpc",
        error = "Refusing remote Bitcoin Core RPC without Tor proxy (fail-closed)",
      )
    }
    return try {
      val parsedUri = URI(rpcUrl)
      val effectiveAuth = rpcAuth.ifBlank { parsedUri.userInfo.orEmpty() }
      val cleanRpcUrl = if (!parsedUri.userInfo.isNullOrEmpty()) {
        URI(
          parsedUri.scheme,
          null,
          parsedUri.host,
          parsedUri.port,
          parsedUri.rawPath,
          parsedUri.rawQuery,
          parsedUri.rawFragment,
        ).toString()
      } else {
        rpcUrl
      }
      val headers = LinkedHashMap<String, String>()
      headers["Content-Type"] = "application/json"
      if (effectiveAuth.isNotBlank()) {
        headers["Authorization"] = "Basic " + Base64.getEncoder().encodeToString(effectiveAuth.toByteArray(Charsets.UTF_8))
      }
      val params = if (normBlockHash != null) {
        JsonArray(listOf(JsonPrimitive(cleanTx), JsonPrimitive(true), JsonPrimitive(normBlockHash)))
      } else {
        JsonArray(listOf(JsonPrimitive(cleanTx), JsonPrimitive(true)))
      }
      val bodyStr = json.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
          put("jsonrpc", JsonPrimitive("2.0"))
          put("id", JsonPrimitive("openbit"))
          put("method", JsonPrimitive("getrawtransaction"))
          put("params", params)
        },
      )
      val res = httpRequest(cleanRpcUrl, method = "POST", headers = headers, body = bodyStr)
      if (res.status !in 200..299) {
        return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "bitcoin-core-rpc", error = "Bitcoin Core RPC returned HTTP ${res.status}")
      }
      val rpcJson = json.parseToJsonElement(res.body).jsonObject
      val errObj = rpcJson["error"] as? JsonObject
      if (errObj != null) {
        val code = errObj["code"]?.jsonPrimitive?.intOrNull
        val msg = errObj["message"]?.jsonPrimitive?.contentOrNull.orEmpty()
        if (code == -5 && (normBlockHash != null || msg.contains("blockchain transaction", ignoreCase = true))) {
          return MempoolVerifyResult(
            ok = false,
            found = false,
            txid = cleanTx,
            state = if (previouslyConfirmed) SettlementState.REORGED else SettlementState.INVALID,
            verificationSource = "bitcoin-core-rpc",
            authoritative = true,
            error = if (previouslyConfirmed) "Previously confirmed tx missing on Bitcoin Core node (possible reorg)" else msg.ifBlank { "Transaction not found on Bitcoin Core node" },
          )
        }
        return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "bitcoin-core-rpc", error = msg.ifBlank { "Bitcoin Core RPC error" })
      }
      val txResult = rpcJson["result"] as? JsonObject
        ?: return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, verificationSource = "bitcoin-core-rpc", authoritative = true, error = "Missing tx result")
      val vout = txResult["vout"] as? JsonArray ?: JsonArray(emptyList())
      var paidSats = 0L
      for (item in vout) {
        val vo = item as? JsonObject ?: continue
        val outAddr = vo["scriptPubKey"]?.jsonObject?.get("address")?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
        val valBtc = vo["value"]?.jsonPrimitive?.doubleOrNull ?: 0.0
        if (outAddr == targetAddress && valBtc > 0.0 && valBtc <= 21_000_000.0) {
          paidSats += (valBtc * SATS_PER_BTC).roundToLong()
        }
      }
      val confirmations = txResult["confirmations"]?.jsonPrimitive?.intOrNull ?: 0
      val exactMatch = paidSats >= minSats
      val confirmed = confirmations >= reqConf
      val confirmedMatch = exactMatch && confirmed
      val state = when {
        !exactMatch -> SettlementState.INVALID
        confirmations <= 0 -> if (previouslyConfirmed) SettlementState.REORGED else SettlementState.MEMPOOL_SEEN
        confirmations < reqConf -> SettlementState.CONFIRMING
        confirmations >= FINAL_CONFIRMATIONS -> SettlementState.FINAL
        else -> SettlementState.CONFIRMED
      }
      MempoolVerifyResult(
        ok = true,
        found = true,
        txid = cleanTx,
        paidSats = paidSats,
        exactMatch = exactMatch,
        confirmed = confirmed,
        confirmedMatch = confirmedMatch,
        confirmations = confirmations,
        minConfirmations = reqConf,
        state = state,
        verificationSource = "bitcoin-core-rpc",
        authoritative = true,
      )
    } catch (e: Exception) {
      MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, verificationSource = "bitcoin-core-rpc", error = e.message ?: "Bitcoin Core RPC unreachable")
    }
  }

  suspend fun verifyTxOnMempool(
    txid: String,
    address: String,
    minSats: Long,
    minConfirmations: Int = DEFAULT_MIN_CONFIRMATIONS,
    previouslyConfirmed: Boolean = false,
    minSources: Int = 2,
    blockHash: String? = null,
    mirrorsOverride: List<String>? = null,
    electrumOverride: String? = null,
    btcRpcUrlOverride: String? = null,
    btcRpcAuthOverride: String? = null,
  ): MempoolVerifyResult {
    val cleanTx = txid.trim().lowercase(Locale.US)
    if (!BtcEngine.isValidTxId(cleanTx)) {
      return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, error = "Invalid 64-hex Bitcoin txid")
    }
    val addrCheck = BtcEngine.validateBtcAddress(address)
    if (addrCheck !is BtcAddressResult.Valid) {
      return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, error = "Invalid mainnet address")
    }
    val reqConf = minConfirmations.coerceAtLeast(1)
    val normBlockHash = blockHash?.trim()?.lowercase(Locale.US)?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }

    val effectiveRpcUrl = (btcRpcUrlOverride ?: btcRpcUrl).trim()
    val effectiveRpcAuth = (btcRpcAuthOverride ?: btcRpcAuth).trim()
    if (effectiveRpcUrl.isNotEmpty()) {
      return verifyTxViaBitcoinCoreRpc(
        rpcUrl = effectiveRpcUrl,
        rpcAuth = effectiveRpcAuth,
        cleanTx = cleanTx,
        targetAddress = addrCheck.address,
        minSats = minSats,
        reqConf = reqConf,
        previouslyConfirmed = previouslyConfirmed,
        normBlockHash = normBlockHash,
      )
    }

    val effectiveElectrum = (electrumOverride ?: electrumUrl).trim()
    val rawMirrors = mirrorsOverride ?: esploraMirrors
    val electrumResult = if (effectiveElectrum.isNotEmpty()) {
      verifyTxViaElectrum(
        electrumEndpointUrl = effectiveElectrum,
        txid = cleanTx,
        address = addrCheck.address,
        minSats = minSats,
        minConfirmations = reqConf,
        previouslyConfirmed = previouslyConfirmed,
        blockHash = normBlockHash,
      )
    } else {
      null
    }
    if (rawMirrors != null && rawMirrors.isEmpty() && electrumResult != null) {
      return electrumResult
    }

    val hasProxy = proxyEndpoint != null
    val mirrors = try {
      selectRandomizedMirrors(
        mirrors = rawMirrors?.takeIf { it.isNotEmpty() } ?: DEFAULT_ESPLORA_MIRRORS,
        hasProxy = hasProxy,
      )
    } catch (e: Exception) {
      return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, error = e.message ?: "Invalid Esplora mirror pool")
    }
    if (mirrors.isEmpty()) {
      return electrumResult ?: MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, error = "No eligible Esplora mirrors")
    }
    if (!hasProxy && !allowDirect && !mirrors.all { isLoopbackUrl(it) }) {
      return MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = SettlementState.UNVERIFIED,
        verificationSource = "esplora-pool (fail-closed)",
        error = "Refusing clearnet Esplora verification without active Tor proxy (fail-closed)",
      )
    }

    val requiredSources = minOf(maxOf(1, minSources), mirrors.size)
    val initialCount = minOf(mirrors.size, maxOf(requiredSources, 3))
    val initialBatch = mirrors.take(initialCount)
    val responses = coroutineScope {
      initialBatch.map { mirror ->
        async { querySingleEsploraMirror(mirror, cleanTx, addrCheck.address, normBlockHash) }
      }.awaitAll()
    }.toMutableList()

    val validSoFar = responses.count { it is MirrorCheckResult.Found || it is MirrorCheckResult.NotFound }
    if (validSoFar < requiredSources && initialCount < mirrors.size) {
      val fallbackBatch = mirrors.drop(initialCount)
      val extraResponses = coroutineScope {
        fallbackBatch.map { mirror ->
          async { querySingleEsploraMirror(mirror, cleanTx, addrCheck.address, normBlockHash) }
        }.awaitAll()
      }
      responses.addAll(extraResponses)
    }

    val mismatches = responses.filterIsInstance<MirrorCheckResult.Mismatch>()
    val foundList = responses.filterIsInstance<MirrorCheckResult.Found>()
    val notFoundList = responses.filterIsInstance<MirrorCheckResult.NotFound>()

    if (mismatches.isNotEmpty() && foundList.isEmpty()) {
      return MempoolVerifyResult(false, false, cleanTx, state = SettlementState.INVALID, verificationSource = "esplora-quorum (provider-reported)", error = "Esplora API returned mismatched transaction ID")
    }
    if (foundList.isEmpty() && notFoundList.size >= requiredSources) {
      return MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = if (previouslyConfirmed) SettlementState.UNVERIFIED else SettlementState.INVALID,
        verificationSource = "esplora-quorum (${notFoundList.size} mirrors)",
        error = if (previouslyConfirmed) {
          "Transaction missing on third-party providers (kept UNVERIFIED; use Bitcoin Core RPC for authoritative reorg check)"
        } else {
          "Transaction not found on Bitcoin mempool or chain"
        },
      )
    }
    if (foundList.isEmpty()) {
      return electrumResult ?: MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = SettlementState.UNVERIFIED,
        error = "Could not reach enough Bitcoin Esplora mirrors",
      )
    }

    val buckets = LinkedHashMap<String, MutableList<MirrorCheckResult.Found>>()
    for (r in foundList) {
      val key = "${r.paidSats}|${if (r.rawConfirmed) 1 else 0}|${r.blockHeight ?: ""}|${r.blockHash ?: ""}"
      buckets.getOrPut(key) { ArrayList() }.add(r)
    }
    val bestBucket = buckets.values.maxByOrNull { it.size } ?: emptyList()

    var electrumAgreed = false
    if (electrumResult != null && bestBucket.isNotEmpty()) {
      if (electrumResult.ok && electrumResult.found) {
        val rep = bestBucket[0]
        val hashAgree = rep.blockHash == null || electrumResult.blockHash == null || rep.blockHash == electrumResult.blockHash
        val heightAgree = rep.blockHeight == null || electrumResult.blockHeight == null || rep.blockHeight == electrumResult.blockHeight
        if (rep.paidSats != electrumResult.paidSats || !hashAgree || !heightAgree) {
          return MempoolVerifyResult(
            ok = false,
            found = false,
            txid = cleanTx,
            state = SettlementState.UNVERIFIED,
            verificationSource = "esplora+electrum (disagreement)",
            error = "Electrum and Esplora mirrors disagreed on tx amount or block header",
          )
        }
        electrumAgreed = true
      } else if (!electrumResult.found && electrumResult.state == SettlementState.INVALID) {
        return MempoolVerifyResult(
          ok = false,
          found = false,
          txid = cleanTx,
          state = SettlementState.UNVERIFIED,
          verificationSource = "esplora+electrum (disagreement)",
          error = electrumResult.error ?: "Configured Electrum server did not find tx for address",
        )
      }
    }

    val totalAgreeing = bestBucket.size + (if (electrumAgreed) 1 else 0)
    if (totalAgreeing < requiredSources) {
      return MempoolVerifyResult(
        ok = false,
        found = false,
        txid = cleanTx,
        state = SettlementState.UNVERIFIED,
        verificationSource = "esplora-quorum (uncorroborated)",
        error = "Multi-source sanity check failed ($totalAgreeing/$requiredSources agreeing sources)",
      )
    }

    val rep = bestBucket[0]
    val minConfObserved = minOf(
      bestBucket.minOf { it.confirmations },
      if (electrumAgreed) electrumResult!!.confirmations else Int.MAX_VALUE,
    )
    val exactMatch = rep.paidSats >= minSats
    val confirmed = minConfObserved >= reqConf
    val confirmedMatch = exactMatch && confirmed
    val state = when {
      !exactMatch -> SettlementState.INVALID
      minConfObserved <= 0 -> if (previouslyConfirmed) SettlementState.REORGED else SettlementState.MEMPOOL_SEEN
      minConfObserved < reqConf -> SettlementState.CONFIRMING
      minConfObserved >= FINAL_CONFIRMATIONS -> SettlementState.FINAL
      else -> SettlementState.CONFIRMED
    }
    val hostTags = bestBucket.map { m ->
      try {
        URI(m.mirror).host ?: m.mirror
      } catch (_: Exception) {
        m.mirror
      }
    }.toMutableList()
    if (electrumAgreed) hostTags.add("electrum")

    return MempoolVerifyResult(
      ok = true,
      found = true,
      txid = cleanTx,
      paidSats = rep.paidSats,
      exactMatch = exactMatch,
      confirmed = confirmed,
      confirmedMatch = confirmedMatch,
      confirmations = minConfObserved,
      minConfirmations = reqConf,
      state = state,
      verificationSource = "${hostTags.joinToString("+")} ($totalAgreeing-source sanity checked)",
      authoritative = false,
      blockHeight = rep.blockHeight,
      blockHash = rep.blockHash,
    )
  }
}
