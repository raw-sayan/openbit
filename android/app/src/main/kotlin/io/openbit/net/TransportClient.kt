package io.openbit.net

import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.DEFAULT_MIN_CONFIRMATIONS
import io.openbit.btc.FINAL_CONFIRMATIONS
import io.openbit.btc.MAX_BTC_SATS
import io.openbit.btc.SettlementState
import io.openbit.crypto.CryptoEngine
import kotlinx.coroutines.Dispatchers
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
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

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
  val verificationSource: String = "mempool.space (provider-reported)",
  val authoritative: Boolean = false,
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
    soTimeoutMs: Int = 30_000,
  ): Socket {
    val rawSocket = Socket()
    rawSocket.connect(InetSocketAddress(proxy.host, proxy.port), 25_000)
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

  private fun readBoundedBytes(input: InputStream, maxBytes: Int = MAX_HTTP_RESPONSE_BYTES): ByteArray {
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
    return out.toByteArray()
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

  private fun findHeaderSeparator(buf: ByteArray): Int {
    for (i in 0 until buf.size - 3) {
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

      val raw = readBoundedBytes(sock.getInputStream())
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
) {
  companion object {
    const val DEFAULT_SUPABASE_URL = "https://ysibtufnczfizyxwdkzt.supabase.co"
    const val DEFAULT_SUPABASE_KEY = "sb_publishable_KHycO2YnnoskJZbYdGP_8A_d3A4OO-7"
    const val DEFAULT_TOR_PROXY = "socks5h://127.0.0.1:9050"

    fun isLoopbackHost(host: String): Boolean {
      val h = host.lowercase(Locale.US)
      return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]" || h == "10.0.2.2"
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
    if (proxyEndpoint != null) {
      return@withContext Socks5HttpClient.requestViaSocks5(proxyEndpoint, url, method, headers, body)
    }

    val conn = (URL(url).openConnection() as HttpURLConnection).apply {
      requestMethod = method
      connectTimeout = 12_000
      readTimeout = 15_000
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

  suspend fun fetchBtcPriceUsd(): Double? {
    return try {
      val res = httpRequest("https://mempool.space/api/v1/prices")
      if (res.status !in 200..299) return null
      val obj = json.parseToJsonElement(res.body).jsonObject
      obj["USD"]?.jsonPrimitive?.doubleOrNull
    } catch (_: Exception) {
      null
    }
  }

  suspend fun verifyTxOnMempool(
    txid: String,
    address: String,
    minSats: Long,
    minConfirmations: Int = DEFAULT_MIN_CONFIRMATIONS,
    previouslyConfirmed: Boolean = false,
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
    return try {
      val txRes = httpRequest("https://mempool.space/api/tx/$cleanTx")
      if (txRes.status == 404) {
        return MempoolVerifyResult(
          ok = false,
          found = false,
          txid = cleanTx,
          state = if (previouslyConfirmed) SettlementState.UNVERIFIED else SettlementState.INVALID,
          error = if (previouslyConfirmed) {
            "Transaction missing on third-party provider (kept UNVERIFIED; use Bitcoin Core RPC for authoritative reorg check)"
          } else {
            "Transaction not found on mempool.space yet"
          },
        )
      }
      if (txRes.status !in 200..299) {
        return MempoolVerifyResult(
          ok = false,
          found = false,
          txid = cleanTx,
          state = SettlementState.UNVERIFIED,
          error = "Mempool API returned HTTP ${txRes.status}",
        )
      }
      val txJson = json.parseToJsonElement(txRes.body).jsonObject
      val returnedTxid = txJson["txid"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
      if (returnedTxid != null && returnedTxid != cleanTx) {
        return MempoolVerifyResult(
          ok = false,
          found = false,
          txid = cleanTx,
          state = SettlementState.INVALID,
          error = "Mempool API returned mismatched transaction ID",
        )
      }
      val vout = txJson["vout"] as? JsonArray ?: JsonArray(emptyList())
      var paidSats = 0L
      for (item in vout) {
        val vo = item as? JsonObject ?: continue
        val outAddr = vo["scriptpubkey_address"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US)
        val valSats = vo["value"]?.jsonPrimitive?.longOrNull ?: 0L
        if (outAddr == addrCheck.address && valSats in 1L..MAX_BTC_SATS) {
          paidSats += valSats
        }
      }
      val statusObj = txJson["status"]?.jsonObject
      val rawConfirmed = statusObj?.get("confirmed")?.jsonPrimitive?.content == "true"
      val blockHeight = statusObj?.get("block_height")?.jsonPrimitive?.longOrNull
      var confirmations = 0
      if (rawConfirmed && blockHeight != null) {
        val tipRes = httpRequest("https://mempool.space/api/blocks/tip/height")
        if (tipRes.status in 200..299) {
          val tipHeight = tipRes.body.trim().toLongOrNull()
          if (tipHeight != null && tipHeight >= blockHeight) {
            confirmations = (tipHeight - blockHeight + 1).toInt()
          }
        }
        if (confirmations == 0) confirmations = 1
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
        verificationSource = "mempool.space (provider-reported)",
        authoritative = false,
      )
    } catch (e: Exception) {
      MempoolVerifyResult(false, false, cleanTx, state = SettlementState.UNVERIFIED, error = e.message ?: "Mempool lookup failed")
    }
  }
}
