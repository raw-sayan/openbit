package io.openbit.net

import fr.acinq.secp256k1.Secp256k1
import io.openbit.btc.NwcClient
import io.openbit.crypto.CryptoEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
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
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class NostrWrappedBlock(
  val innerHash: String,
  val ciphertext: String,
  val iv: String,
  val createdAtSec: Long,
  val eventId: String,
  val outerPubkey: String,
  val relays: List<String> = emptyList(),
)

data class NostrPublishResult(
  val eventId: String,
  val outerPubkey: String,
  val createdAtSec: Long,
  val blindedTag: String,
  val innerHash: String,
  val ackedRelays: List<String>,
  val attemptedRelays: List<String>,
)

data class NostrFetchResult(
  val blocks: List<NostrWrappedBlock>,
  val queriedRelays: Int,
  val healthyRelays: Int,
  val blindedTags: List<String>,
)

data class RelayHealthEntry(
  val url: String,
  var successes: Int = 0,
  var failures: Int = 0,
  var consecutiveFailures: Int = 0,
  var avgLatencyMs: Long = 500L,
  var cooldownUntilMs: Long = 0L,
)

class RelayHealthTracker(relays: List<String> = emptyList()) {
  private val stats = ConcurrentHashMap<String, RelayHealthEntry>()

  init {
    relays.forEach { ensure(it) }
  }

  private fun ensure(url: String): RelayHealthEntry =
    stats.computeIfAbsent(url) { RelayHealthEntry(it) }

  @Synchronized
  fun recordSuccess(url: String, latencyMs: Long = 200L) {
    val s = ensure(url)
    s.successes += 1
    s.consecutiveFailures = 0
    s.cooldownUntilMs = 0L
    s.avgLatencyMs = ((s.avgLatencyMs * 7L) + maxOf(1L, latencyMs) * 3L) / 10L
  }

  @Synchronized
  fun recordFailure(url: String, nowMs: Long = System.currentTimeMillis()) {
    val s = ensure(url)
    s.failures += 1
    s.consecutiveFailures += 1
    val shift = (s.consecutiveFailures - 1).coerceIn(0, 4)
    val backoff = minOf(60_000L, 5_000L shl shift)
    s.cooldownUntilMs = nowMs + backoff
  }

  @Synchronized
  fun selectRelays(
    relays: List<String>,
    limit: Int = relays.size,
    nowMs: Long = System.currentTimeMillis(),
    hasProxy: Boolean = false,
  ): List<String> {
    val eligible = relays.filter { !(NostrMeshProtocol.isOnionUrl(it) && !hasProxy) }
    return eligible
      .map { url ->
        val s = ensure(url)
        val inCooldown = nowMs < s.cooldownUntilMs
        val total = s.successes + s.failures
        val reliability = if (total == 0) 0.8 else s.successes.toDouble() / total.toDouble()
        val score = (if (inCooldown) -1000.0 else 100.0) + reliability * 50.0 - minOf(s.avgLatencyMs, 5000L) / 100.0
        url to score
      }
      .sortedByDescending { it.second }
      .take(maxOf(1, limit))
      .map { it.first }
  }

  @Synchronized
  fun healthyCount(relays: List<String>, nowMs: Long = System.currentTimeMillis()): Int =
    relays.count { url ->
      val s = stats[url]
      s == null || nowMs >= s.cooldownUntilMs
    }
}

object NostrMeshProtocol {
  const val NOSTR_EVENT_KIND = 4004
  const val NOSTR_EPHEMERAL_KIND = 20004
  const val NOSTR_MAX_EVENT_BYTES = 256 * 1024
  const val DEFAULT_JITTER_SEC = 300
  const val DEFAULT_POW_BITS = 8
  const val DEFAULT_FANOUT = 8
  const val DEFAULT_MIN_ACKS = 2

  val DEFAULT_NOSTR_RELAYS = listOf(
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://nostr.mom",
    "wss://offchain.pub",
    "ws://gpatxsm6gqqehe4i7ibqihhtannmhzxrj3zcp7vxrresj4hpeypdrdyd.onion",
  )

  private val random = SecureRandom()
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  fun isOnionUrl(rawUrl: String): Boolean {
    return try {
      URI(rawUrl.trim()).host?.lowercase(Locale.US)?.endsWith(".onion") == true
    } catch (_: Exception) {
      false
    }
  }

  fun isLoopbackUrl(rawUrl: String): Boolean {
    return try {
      val host = URI(rawUrl.trim()).host?.lowercase(Locale.US).orEmpty()
      TransportClient.isLoopbackHost(host)
    } catch (_: Exception) {
      false
    }
  }

  fun validateNostrRelayUrl(rawUrl: String, hasProxy: Boolean): String {
    val clean = rawUrl.trim().trimEnd('/')
    if (clean.isEmpty()) return ""
    val uri = URI(clean)
    val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
    val host = uri.host?.lowercase(Locale.US).orEmpty()
    require(host.isNotEmpty()) { "Invalid Nostr relay host: '$rawUrl'" }
    return when (scheme) {
      "wss" -> {
        if (host.endsWith(".onion") && !hasProxy) {
          throw IllegalArgumentException("Refusing .onion Nostr relay without active Tor proxy (fail-closed)")
        }
        clean
      }
      "ws" -> {
        if (TransportClient.isLoopbackHost(host)) {
          clean
        } else if (host.endsWith(".onion")) {
          require(hasProxy) { "Refusing .onion Nostr relay without active Tor proxy (fail-closed)" }
          clean
        } else {
          throw IllegalArgumentException("Refusing cleartext ws:// Nostr relay '$clean' — wss:// or .onion required")
        }
      }
      else -> throw IllegalArgumentException("Unsupported Nostr relay scheme '$scheme' — expected wss:// or .onion")
    }
  }

  fun normalizeRelayPool(rawRelays: List<String>?, hasProxy: Boolean): List<String> {
    val candidates = (rawRelays ?: emptyList()).map { it.trim() }.filter { it.isNotEmpty() }
      .ifEmpty { DEFAULT_NOSTR_RELAYS }
    val out = ArrayList<String>(candidates.size)
    val seen = HashSet<String>()
    for (raw in candidates) {
      if (isOnionUrl(raw) && !hasProxy) continue
      val clean = validateNostrRelayUrl(raw, hasProxy)
      if (clean.isNotEmpty() && seen.add(clean)) {
        out.add(clean)
      }
    }
    require(out.isNotEmpty()) { "No usable Nostr relays configured" }
    return out
  }

  fun getUtcDayBucket(nowMs: Long = System.currentTimeMillis()): Long =
    Math.floorDiv(nowMs, 86_400_000L)

  fun deriveNostrBlindedTag(tagKeyBytes: ByteArray, dayBucket: Long): String {
    val msg = "openbit:nostr:tag:v1:$dayBucket".toByteArray(Charsets.UTF_8)
    return CryptoEngine.toHex(CryptoEngine.hmacSha256(tagKeyBytes, msg))
  }

  fun getSubscriptionDayTags(
    tagKeyBytes: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
  ): List<String> {
    val today = getUtcDayBucket(nowMs)
    val buckets = ArrayList<Long>(3)
    buckets.add(today - 1L)
    buckets.add(today)
    if (Math.floorMod(nowMs, 86_400_000L) >= 85_500_000L) {
      buckets.add(today + 1L)
    }
    return buckets.map { deriveNostrBlindedTag(tagKeyBytes, it) }
  }

  fun computeInnerPayloadHash(ciphertext: String, iv: String): String =
    CryptoEngine.sha256Hex("$ciphertext|$iv")

  private fun countLeadingZeroBits(bytes: ByteArray): Int {
    var bits = 0
    for (b in bytes) {
      val v = b.toInt() and 0xFF
      if (v == 0) {
        bits += 8
      } else {
        bits += Integer.numberOfLeadingZeros(v) - 24
        break
      }
    }
    return bits
  }

  private fun generateEphemeralPrivateKey(): ByteArray {
    repeat(32) {
      val candidate = ByteArray(32)
      random.nextBytes(candidate)
      if (Secp256k1.secKeyVerify(candidate)) {
        return candidate
      }
      Arrays.fill(candidate, 0.toByte())
    }
    throw IllegalStateException("Failed to generate valid secp256k1 ephemeral key")
  }

  fun createEphemeralNostrEvent(
    ciphertext: String,
    iv: String,
    tagKeyBytes: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
    jitterWindowSec: Int = DEFAULT_JITTER_SEC,
    powBits: Int = DEFAULT_POW_BITS,
    kind: Int = NOSTR_EVENT_KIND,
  ): JsonObject {
    require(ciphertext.isNotEmpty() && iv.isNotEmpty()) { "Sealed ciphertext and iv are required" }
    val dayBucket = getUtcDayBucket(nowMs)
    val blindedTag = deriveNostrBlindedTag(tagKeyBytes, dayBucket)
    val baseSec = nowMs / 1000L
    val jitter = if (jitterWindowSec > 0) {
      random.nextInt(jitterWindowSec * 2 + 1) - jitterWindowSec
    } else {
      0
    }
    val createdAt = maxOf(0L, baseSec + jitter.toLong())
    val content = json.encodeToString(
      JsonObject.serializer(),
      buildJsonObject {
        put("v", JsonPrimitive(1))
        put("ct", JsonPrimitive(ciphertext))
        put("iv", JsonPrimitive(iv))
      },
    )

    val privBytes = generateEphemeralPrivateKey()
    try {
      val uncompressed = Secp256k1.pubkeyCreate(privBytes)
      val pubkey = CryptoEngine.toHex(uncompressed.copyOfRange(1, 33))
      var finalTags: JsonArray = buildJsonArray {
        add(buildJsonArray { add(JsonPrimitive("d")); add(JsonPrimitive(blindedTag)) })
      }
      var idBytes: ByteArray

      if (powBits > 0) {
        var nonce = 0L
        val targetStr = powBits.toString()
        val encodedContent = json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(content))
        val prefixBytes = "[0,\"$pubkey\",$createdAt,$kind,[[\"d\",\"$blindedTag\"],[\"nonce\",\"".toByteArray(Charsets.UTF_8)
        val suffixBytes = "\",\"$targetStr\"]],$encodedContent]".toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256")
        while (true) {
          val nonceBytes = nonce.toString().toByteArray(Charsets.US_ASCII)
          digest.reset()
          digest.update(prefixBytes)
          digest.update(nonceBytes)
          digest.update(suffixBytes)
          val idCandidate = digest.digest()
          if (countLeadingZeroBits(idCandidate) >= powBits) {
            finalTags = buildJsonArray {
              add(buildJsonArray { add(JsonPrimitive("d")); add(JsonPrimitive(blindedTag)) })
              add(
                buildJsonArray {
                  add(JsonPrimitive("nonce"))
                  add(JsonPrimitive(nonce.toString()))
                  add(JsonPrimitive(targetStr))
                },
              )
            }
            idBytes = idCandidate
            break
          }
          nonce += 1L
          if (nonce > 2_000_000L) {
            throw IllegalStateException("NIP-13 PoW exceeded safety bound")
          }
        }
      } else {
        val arr = buildJsonArray {
          add(JsonPrimitive(0))
          add(JsonPrimitive(pubkey))
          add(JsonPrimitive(createdAt))
          add(JsonPrimitive(kind))
          add(finalTags)
          add(JsonPrimitive(content))
        }
        val serialized = json.encodeToString(JsonElement.serializer(), arr)
        idBytes = CryptoEngine.sha256Bytes(serialized)
      }

      val sigBytes = NwcClient.signSchnorr(idBytes, privBytes)
      return buildJsonObject {
        put("id", JsonPrimitive(CryptoEngine.toHex(idBytes)))
        put("pubkey", JsonPrimitive(pubkey))
        put("created_at", JsonPrimitive(createdAt))
        put("kind", JsonPrimitive(kind))
        put("tags", finalTags)
        put("content", JsonPrimitive(content))
        put("sig", JsonPrimitive(CryptoEngine.toHex(sigBytes)))
      }
    } finally {
      Arrays.fill(privBytes, 0.toByte())
    }
  }

  fun parseNostrWrappedBlock(event: JsonObject): NostrWrappedBlock? {
    if (!NwcClient.verifyNostrEvent(event)) return null
    val kind = event["kind"]?.jsonPrimitive?.intOrNull ?: return null
    if (kind != NOSTR_EVENT_KIND && kind != NOSTR_EPHEMERAL_KIND) return null
    val content = event["content"]?.jsonPrimitive?.contentOrNull ?: return null
    if (content.toByteArray(Charsets.UTF_8).size > NOSTR_MAX_EVENT_BYTES) return null

    val parsed = try {
      json.parseToJsonElement(content).jsonObject
    } catch (_: Exception) {
      return null
    }
    if (parsed["v"]?.jsonPrimitive?.intOrNull != 1) return null
    val ct = parsed["ct"]?.jsonPrimitive?.contentOrNull ?: return null
    val iv = parsed["iv"]?.jsonPrimitive?.contentOrNull ?: return null
    if (ct.isEmpty() || iv.isEmpty()) return null

    val createdAtSec = event["created_at"]?.jsonPrimitive?.longOrNull ?: return null
    val eventId = event["id"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US) ?: return null
    val outerPubkey = event["pubkey"]?.jsonPrimitive?.contentOrNull?.lowercase(Locale.US) ?: return null
    return NostrWrappedBlock(
      innerHash = computeInnerPayloadHash(ct, iv),
      ciphertext = ct,
      iv = iv,
      createdAtSec = createdAtSec,
      eventId = eventId,
      outerPubkey = outerPubkey,
    )
  }
}

private fun sanitizeRelayText(raw: String, maxChars: Int = 160): String =
  raw
    .replace(Regex("[\\u0000-\\u001F\\u007F]+"), " ")
    .trim()
    .take(maxChars)

private class MeshWebSocket(
  private val socket: Socket,
  private val input: InputStream,
  private val output: OutputStream,
) {
  private val random = SecureRandom()
  private val closing = AtomicBoolean(false)
  private val writeLock = ReentrantLock()
  @Volatile var closed = false
  @Volatile var closeReason: String? = null

  fun setSoTimeout(timeoutMs: Int) {
    try {
      socket.soTimeout = timeoutMs
    } catch (_: Exception) {
    }
  }

  fun sendText(text: String) {
    sendFrame(0x1, text.toByteArray(Charsets.UTF_8))
  }

  fun sendFrame(opcode: Int, payload: ByteArray, allowWhenClosing: Boolean = false) {
    writeLock.lock()
    try {
      sendFrameLocked(opcode, payload, allowWhenClosing)
    } finally {
      writeLock.unlock()
    }
  }

  private fun sendFrameLocked(opcode: Int, payload: ByteArray, allowWhenClosing: Boolean = false) {
    if (closed && !allowWhenClosing) throw EOFException("WebSocket closed")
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
      val maxBytes = NostrMeshProtocol.NOSTR_MAX_EVENT_BYTES.toLong() * 2L
      require(len in 0..maxBytes) { "WebSocket frame exceeds max size" }

      val isControl = opcode >= 0x8
      if (isControl) {
        require(fin && len <= 125L) { "RFC 6455 violation: invalid control frame" }
      } else {
        if (opcode == 0x0) {
          require(expectingContinuation) { "Unexpected WebSocket continuation frame" }
        } else {
          require(!expectingContinuation) { "Expected WebSocket continuation frame" }
        }
        require(frag.size().toLong() + len <= maxBytes) {
          "Accumulated WebSocket message exceeds max size"
        }
      }

      val payload = readExact(len.toInt())
      when (opcode) {
        0x8 -> {
          if (payload.size >= 2) {
            val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            val reason = if (payload.size > 2) {
              sanitizeRelayText(String(payload, 2, payload.size - 2, Charsets.UTF_8))
            } else {
              ""
            }
            closeReason = if (reason.isNotEmpty()) "close $code: $reason" else "close $code"
          }
          return null
        }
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
    if (!closing.compareAndSet(false, true)) return
    closed = true
    if (writeLock.tryLock()) {
      try {
        sendFrameLocked(0x8, ByteArray(0), allowWhenClosing = true)
      } catch (_: Exception) {
      } finally {
        writeLock.unlock()
      }
    }
    try {
      socket.close()
    } catch (_: Exception) {
    }
  }
}

private class SubscriptionClosedException(message: String) : IllegalStateException(message)

private sealed interface RelaySubMessage {
  data class Event(val event: JsonObject) : RelaySubMessage
  data object Eose : RelaySubMessage
  data class Closed(val reason: String) : RelaySubMessage
  data class Disconnected(val reason: String) : RelaySubMessage
}

private class PooledRelayConnection(
  val url: String,
  private val ws: MeshWebSocket,
  private val json: Json,
  scope: CoroutineScope,
  private val onClosed: (PooledRelayConnection) -> Unit,
) {
  private data class NoticeRecord(
    val seq: Int,
    val timestampMs: Long,
    val text: String,
  )

  private val stateLock = Any()
  private val closed = AtomicBoolean(false)
  private val okWaiters = ConcurrentHashMap<String, CompletableDeferred<Result<Unit>>>()
  private val subWaiters = ConcurrentHashMap<String, Channel<RelaySubMessage>>()
  private val noticeSeq = AtomicInteger(0)
  @Volatile private var lastNotice: NoticeRecord? = null
  @Volatile private var lastCloseReason: String? = null

  fun currentNoticeSeq(): Int = noticeSeq.get()

  fun latestNoticeSince(
    seqAtStart: Int,
    maxAgeMs: Long = 15_000L,
    nowMs: Long = System.currentTimeMillis(),
  ): String? {
    val rec = lastNotice ?: return null
    return if (rec.seq > seqAtStart && (nowMs - rec.timestampMs) <= maxAgeMs) rec.text else null
  }

  fun closeReasonOrNull(): String? = lastCloseReason

  init {
    scope.launch(Dispatchers.IO) {
      readLoop()
    }
  }

  fun isOpen(): Boolean = !closed.get() && !ws.closed

  fun sendText(text: String) {
    if (closed.get() || ws.closed) throw EOFException("WebSocket closed ($url)")
    ws.sendText(text)
  }

  fun registerOkWaiter(eventId: String): CompletableDeferred<Result<Unit>>? {
    val deferred = CompletableDeferred<Result<Unit>>()
    synchronized(stateLock) {
      if (closed.get() || ws.closed) return null
      okWaiters[eventId] = deferred
    }
    return deferred
  }

  fun unregisterOkWaiter(eventId: String, deferred: CompletableDeferred<Result<Unit>>) {
    synchronized(stateLock) {
      okWaiters.remove(eventId, deferred)
    }
  }

  fun registerSubWaiter(subId: String): Channel<RelaySubMessage>? {
    val ch = Channel<RelaySubMessage>(Channel.UNLIMITED)
    synchronized(stateLock) {
      if (closed.get() || ws.closed) return null
      subWaiters[subId] = ch
    }
    return ch
  }

  fun unregisterSubWaiter(subId: String, ch: Channel<RelaySubMessage>) {
    synchronized(stateLock) {
      subWaiters.remove(subId, ch)
    }
    ch.close()
  }

  private fun readLoop() {
    var closeReason = "Relay $url closed"
    val initialNoticeSeq = noticeSeq.get()
    try {
      while (!closed.get() && !ws.closed) {
        val raw = ws.readTextMessage() ?: run {
          val recentNotice = latestNoticeSince(initialNoticeSeq, maxAgeMs = 5_000L)
          val wsReason = ws.closeReason
          val detail = when {
            !wsReason.isNullOrBlank() && !recentNotice.isNullOrBlank() -> "$wsReason; notice: $recentNotice"
            !wsReason.isNullOrBlank() -> wsReason
            !recentNotice.isNullOrBlank() -> "notice: $recentNotice"
            else -> null
          }
          if (!detail.isNullOrBlank()) {
            closeReason = "Relay $url closed ($detail)"
          }
          break
        }
        val msg = try {
          json.parseToJsonElement(raw) as? JsonArray ?: continue
        } catch (_: Exception) {
          continue
        }
        val msgType = (msg.getOrNull(0) as? JsonPrimitive)?.contentOrNull ?: continue
        when (msgType) {
          "OK" -> {
            val evId = (msg.getOrNull(1) as? JsonPrimitive)?.contentOrNull?.lowercase(Locale.US) ?: continue
            val waiter = synchronized(stateLock) { okWaiters.remove(evId) } ?: continue
            val accepted = (msg.getOrNull(2) as? JsonPrimitive)?.booleanOrNull == true
            if (accepted) {
              waiter.complete(Result.success(Unit))
            } else {
              val rawReason = (msg.getOrNull(3) as? JsonPrimitive)?.contentOrNull ?: "rejected"
              val reason = sanitizeRelayText(rawReason).ifEmpty { "rejected" }
              waiter.complete(Result.failure(IllegalStateException("Relay $url rejected event: $reason")))
            }
          }
          "NOTICE" -> {
            val rawNote = (msg.getOrNull(1) as? JsonPrimitive)?.contentOrNull.orEmpty()
            val note = sanitizeRelayText(rawNote)
            if (note.isNotEmpty()) {
              lastNotice = NoticeRecord(
                seq = noticeSeq.incrementAndGet(),
                timestampMs = System.currentTimeMillis(),
                text = note,
              )
            }
          }
          "EVENT" -> {
            val subId = (msg.getOrNull(1) as? JsonPrimitive)?.contentOrNull ?: continue
            val ev = msg.getOrNull(2) as? JsonObject ?: continue
            val ch = synchronized(stateLock) { subWaiters[subId] }
            ch?.trySend(RelaySubMessage.Event(ev))
          }
          "EOSE" -> {
            val subId = (msg.getOrNull(1) as? JsonPrimitive)?.contentOrNull ?: continue
            val ch = synchronized(stateLock) { subWaiters[subId] }
            ch?.trySend(RelaySubMessage.Eose)
          }
          "CLOSED" -> {
            val subId = (msg.getOrNull(1) as? JsonPrimitive)?.contentOrNull ?: continue
            val reason = sanitizeRelayText((msg.getOrNull(2) as? JsonPrimitive)?.contentOrNull ?: "closed")
              .ifEmpty { "closed" }
            val ch = synchronized(stateLock) { subWaiters[subId] }
            ch?.trySend(RelaySubMessage.Closed(reason))
          }
        }
      }
    } catch (e: Exception) {
      val recentNotice = latestNoticeSince(initialNoticeSeq, maxAgeMs = 5_000L)
      closeReason = when {
        !recentNotice.isNullOrBlank() -> "Relay $url closed (notice: $recentNotice)"
        e is EOFException -> "Relay $url closed"
        else -> e.message ?: "Relay $url closed"
      }
    } finally {
      close(closeReason)
    }
  }

  fun close(reason: String = "Relay $url closed") {
    if (!closed.compareAndSet(false, true)) return
    lastCloseReason = reason
    val pendingOk: List<CompletableDeferred<Result<Unit>>>
    val pendingSubs: List<Channel<RelaySubMessage>>
    synchronized(stateLock) {
      pendingOk = okWaiters.values.toList()
      okWaiters.clear()
      pendingSubs = subWaiters.values.toList()
      subWaiters.clear()
    }
    ws.close()
    onClosed(this)
    val err = IllegalStateException(reason)
    for (d in pendingOk) {
      d.complete(Result.failure(err))
    }
    for (ch in pendingSubs) {
      ch.trySend(RelaySubMessage.Disconnected(reason))
      ch.close()
    }
  }
}

class NostrMeshTransport(
  rawRelays: List<String>? = null,
  val proxyUrl: String = "",
  val allowDirect: Boolean = false,
  private val minAcks: Int = NostrMeshProtocol.DEFAULT_MIN_ACKS,
  private val fanout: Int = NostrMeshProtocol.DEFAULT_FANOUT,
  private val powBits: Int = NostrMeshProtocol.DEFAULT_POW_BITS,
  private val jitterWindowSec: Int = NostrMeshProtocol.DEFAULT_JITTER_SEC,
  private val opTimeoutMs: Long = 8_000L,
  private val onlineCheck: (() -> Boolean)? = null,
) {
  private val proxyEndpoint: ProxyEndpoint? = Socks5HttpClient.parseProxyUrl(proxyUrl)
  val hasProxy: Boolean = proxyEndpoint != null
  val relays: List<String> = NostrMeshProtocol.normalizeRelayPool(rawRelays, hasProxy)
  val health = RelayHealthTracker(relays)
  val modeLabel: String get() = if (hasProxy) "nostr+tor" else "nostr-mesh"

  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }
  private val random = SecureRandom()
  private val bgScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val transportClosed = AtomicBoolean(false)
  private val connections = ConcurrentHashMap<String, PooledRelayConnection>()
  private val connecting = ConcurrentHashMap<String, CompletableDeferred<PooledRelayConnection>>()
  private val connectLock = Any()

  init {
    for (r in relays) {
      assertRoutingAllowed(r)
    }
  }

  val pooledConnectionCount: Int
    get() = connections.values.count { it.isOpen() }

  fun close() {
    val inFlight: List<CompletableDeferred<PooledRelayConnection>>
    val activeConns: List<PooledRelayConnection>
    synchronized(connectLock) {
      if (!transportClosed.compareAndSet(false, true)) return
      inFlight = connecting.values.toList()
      connecting.clear()
      activeConns = connections.values.toList()
      connections.clear()
    }
    val err = IllegalStateException("NostrMeshTransport closed")
    for (d in inFlight) {
      d.completeExceptionally(err)
    }
    for (conn in activeConns) {
      conn.close("NostrMeshTransport closed")
    }
    bgScope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
  }

  private suspend fun getConnection(url: String): Pair<PooledRelayConnection, Boolean> {
    if (transportClosed.get()) throw IllegalStateException("NostrMeshTransport closed")
    connections[url]?.let { existing ->
      if (existing.isOpen()) return existing to true
      connections.remove(url, existing)
    }

    var isOwner = false
    val deferred: CompletableDeferred<PooledRelayConnection>
    synchronized(connectLock) {
      if (transportClosed.get()) throw IllegalStateException("NostrMeshTransport closed")
      connections[url]?.let { existing ->
        if (existing.isOpen()) return existing to true
        connections.remove(url, existing)
      }
      val existingFuture = connecting[url]
      if (existingFuture != null) {
        deferred = existingFuture
      } else {
        deferred = CompletableDeferred()
        connecting[url] = deferred
        isOwner = true
      }
    }

    if (!isOwner) {
      return deferred.await() to true
    }

    var rawWs: MeshWebSocket? = null
    try {
      val conn = withContext(Dispatchers.IO) {
        val handshakeTimeoutMs = if (hasProxy) maxOf(opTimeoutMs.toInt(), 14_000) else opTimeoutMs.toInt()
        val ws = openWebSocket(url, handshakeTimeoutMs)
        rawWs = ws
        if (transportClosed.get()) {
          ws.close()
          throw IllegalStateException("NostrMeshTransport closed")
        }
        ws.setSoTimeout(maxOf(120_000, handshakeTimeoutMs * 2))
        PooledRelayConnection(
          url = url,
          ws = ws,
          json = json,
          scope = bgScope,
          onClosed = { closedConn -> connections.remove(url, closedConn) },
        )
      }
      val closedNow = synchronized(connectLock) {
        if (transportClosed.get()) {
          true
        } else {
          connections[url] = conn
          deferred.complete(conn)
          false
        }
      }
      if (closedNow) {
        conn.close("NostrMeshTransport closed")
        throw IllegalStateException("NostrMeshTransport closed")
      }
      return conn to false
    } catch (t: Throwable) {
      rawWs?.close()
      deferred.completeExceptionally(t)
      throw t
    } finally {
      synchronized(connectLock) {
        connecting.remove(url, deferred)
      }
    }
  }

  private fun assertRoutingAllowed(relayUrl: String) {
    if (NostrMeshProtocol.isLoopbackUrl(relayUrl)) return
    if (NostrMeshProtocol.isOnionUrl(relayUrl) && !hasProxy) {
      throw IllegalStateException("Refusing .onion Nostr relay without active Tor proxy (fail-closed)")
    }
    if (!hasProxy && !allowDirect) {
      throw IllegalStateException(
        "Fail-closed: refusing direct WebSocket to $relayUrl without active Tor proxy",
      )
    }
  }

  private fun openWebSocket(relayUrl: String, soTimeoutMs: Int = 12_000): MeshWebSocket {
    assertRoutingAllowed(relayUrl)
    if (!NostrMeshProtocol.isLoopbackUrl(relayUrl) && onlineCheck?.invoke() == false) {
      throw OfflineException("Offline — no validated internet connection")
    }
    val uri = URI(relayUrl)
    val isWss = uri.scheme.equals("wss", ignoreCase = true)
    val host = uri.host ?: throw IllegalArgumentException("Invalid relay host: $relayUrl")
    val port = if (uri.port > 0) uri.port else if (isWss) 443 else 80
    val proxy = proxyEndpoint
    val socket: Socket = if (proxy != null && !NostrMeshProtocol.isLoopbackUrl(relayUrl)) {
      Socks5HttpClient.openSocks5Socket(proxy, host, port, isWss, soTimeoutMs, connectTimeoutMs = 10_000)
    } else {
      val raw = Socket()
      try {
        raw.connect(InetSocketAddress(host, port), 8_000)
        raw.soTimeout = soTimeoutMs
      } catch (e: Exception) {
        try {
          raw.close()
        } catch (_: Exception) {
        }
        throw e
      }
      if (!isWss) {
        raw
      } else {
        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
          .createSocket(raw, host, port, true) as SSLSocket
        try {
          val params = ssl.sslParameters
          params.endpointIdentificationAlgorithm = "HTTPS"
          ssl.sslParameters = params
          ssl.startHandshake()
          if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ssl.session)) {
            throw IllegalStateException("TLS hostname verification failed for $host")
          }
          ssl
        } catch (e: Exception) {
          try {
            ssl.close()
          } catch (_: Exception) {
          }
          throw e
        }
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
    val inp = BufferedInputStream(socket.getInputStream(), 16_384)
    try {
      out.write(handshakeReq.toByteArray(Charsets.ISO_8859_1))
      out.flush()

      val headBuf = ByteArrayOutputStream(512)
      var foundEnd = false
      var h0 = -1
      var h1 = -1
      var h2 = -1
      while (headBuf.size() < 16_384) {
        val b = inp.read()
        if (b == -1) throw EOFException("Relay closed during WebSocket handshake")
        headBuf.write(b)
        if (h0 == '\r'.code && h1 == '\n'.code && h2 == '\r'.code && b == '\n'.code) {
          foundEnd = true
          break
        }
        h0 = h1
        h1 = h2
        h2 = b
      }
      if (!foundEnd) {
        throw IllegalStateException("WebSocket handshake headers too large")
      }
      val headLines = String(headBuf.toByteArray(), Charsets.ISO_8859_1).split("\r\n")
      require(Regex("^HTTP/\\d\\.\\d\\s+101\\b", RegexOption.IGNORE_CASE).containsMatchIn(headLines.firstOrNull().orEmpty())) {
        "WebSocket upgrade failed: ${headLines.firstOrNull().orEmpty()}"
      }
      val serverAccept = headLines
        .firstOrNull { it.lowercase(Locale.US).startsWith("sec-websocket-accept:") }
        ?.substringAfter(':')
        ?.trim()
      require(serverAccept == expectedAccept) { "Invalid Sec-WebSocket-Accept from relay" }

      return MeshWebSocket(socket, inp, out)
    } catch (e: Exception) {
      try {
        socket.close()
      } catch (_: Exception) {
      }
      throw e
    }
  }

  private fun isDeterministicPublishRejection(message: String): Boolean =
    message.contains("rejected event:") ||
      Regex("\\bclose\\s+(1003|1007|1008|1009)\\b", RegexOption.IGNORE_CASE).containsMatchIn(message) ||
      message.contains("notice:", ignoreCase = true)

  private suspend fun publishToSingleRelay(url: String, event: JsonObject, eventId: String): String =
    withContext(Dispatchers.IO) {
      val startedAt = System.currentTimeMillis()
      val publishTimeoutMs = if (hasProxy) maxOf(opTimeoutMs, 15_000L) else opTimeoutMs
      var attempt = 0
      while (true) {
        attempt += 1
        var activeConn: PooledRelayConnection? = null
        var waiter: CompletableDeferred<Result<Unit>>? = null
        var wasReused = false
        var noticeSeqAtStart = 0
        try {
          wasReused = false
          withTimeout(publishTimeoutMs) {
            val (conn, reused) = getConnection(url)
            activeConn = conn
            wasReused = reused
            noticeSeqAtStart = conn.currentNoticeSeq()
            val okDeferred = conn.registerOkWaiter(eventId)
              ?: throw EOFException(conn.closeReasonOrNull() ?: "Relay $url closed")
            waiter = okDeferred
            conn.sendText(
              json.encodeToString(
                JsonArray.serializer(),
                buildJsonArray {
                  add(JsonPrimitive("EVENT"))
                  add(event)
                },
              ),
            )
            okDeferred.await().getOrThrow()
          }
          health.recordSuccess(url, System.currentTimeMillis() - startedAt)
          return@withContext url
        } catch (e: Exception) {
          if (waiter != null) {
            activeConn?.unregisterOkWaiter(eventId, waiter)
          }
          if (e is TimeoutCancellationException) {
            val note = activeConn?.latestNoticeSince(noticeSeqAtStart, maxAgeMs = publishTimeoutMs + 2_000L)
            activeConn?.close("Publish timeout on $url")
            health.recordFailure(url)
            if (!note.isNullOrEmpty()) {
              throw IllegalStateException("Publish timeout on $url (notice: $note)", e)
            }
            throw e
          }
          if (e is CancellationException) throw e
          if (e is OfflineException) throw e
          val errMsg = e.message.orEmpty()
          val isRejection = isDeterministicPublishRejection(errMsg)
          if (wasReused && attempt == 1 && !isRejection && !transportClosed.get()) {
            activeConn?.close("Stale pooled connection on $url")
            continue
          }
          if (!errMsg.contains("rejected event:")) {
            activeConn?.close(errMsg.ifEmpty { "Publish error on $url" })
          }
          health.recordFailure(url)
          throw e
        }
      }
      @Suppress("UNREACHABLE_CODE")
      url
    }

  private suspend fun fetchFromSingleRelay(
    url: String,
    blindedTags: List<String>,
    sinceSec: Long,
  ): List<Pair<NostrWrappedBlock, String>> = withContext(Dispatchers.IO) {
    val startedAt = System.currentTimeMillis()
    var attempt = 0
    while (true) {
      attempt += 1
      val subId = "ob_${CryptoEngine.randomHex(6)}"
      val collected = ArrayList<Pair<NostrWrappedBlock, String>>()
      var activeConn: PooledRelayConnection? = null
      var subChannel: Channel<RelaySubMessage>? = null
      var wasReused = false
      var sentReq = false
      var serverClosedSub = false
      try {
        wasReused = false
        withTimeout(opTimeoutMs) {
          val (conn, reused) = getConnection(url)
          activeConn = conn
          wasReused = reused
          val ch = conn.registerSubWaiter(subId)
            ?: throw EOFException("Relay $url closed")
          subChannel = ch
          val filter = buildJsonObject {
            put(
              "kinds",
              buildJsonArray {
                add(JsonPrimitive(NostrMeshProtocol.NOSTR_EVENT_KIND))
                add(JsonPrimitive(NostrMeshProtocol.NOSTR_EPHEMERAL_KIND))
              },
            )
            put("#d", buildJsonArray { blindedTags.forEach { add(JsonPrimitive(it)) } })
            put("limit", JsonPrimitive(500))
            if (sinceSec > 0L) {
              put("since", JsonPrimitive(sinceSec))
            }
          }
          conn.sendText(
            json.encodeToString(
              JsonArray.serializer(),
              buildJsonArray {
                add(JsonPrimitive("REQ"))
                add(JsonPrimitive(subId))
                add(filter)
              },
            ),
          )
          sentReq = true
          while (true) {
            val msg = ch.receiveCatching().getOrNull()
              ?: throw IllegalStateException("Relay $url closed")
            when (msg) {
              is RelaySubMessage.Eose -> break
              is RelaySubMessage.Closed -> {
                serverClosedSub = true
                if (collected.isEmpty()) {
                  throw SubscriptionClosedException("Relay $url closed subscription: ${msg.reason}")
                }
                break
              }
              is RelaySubMessage.Disconnected -> {
                serverClosedSub = true
                if (collected.isEmpty()) {
                  throw IllegalStateException(msg.reason)
                }
                break
              }
              is RelaySubMessage.Event -> {
                val parsed = NostrMeshProtocol.parseNostrWrappedBlock(msg.event) ?: continue
                collected.add(parsed to url)
                if (collected.size >= 1000) break
              }
            }
          }
        }
        health.recordSuccess(url, System.currentTimeMillis() - startedAt)
        return@withContext collected
      } catch (e: Exception) {
        if (e is CancellationException && e !is TimeoutCancellationException) throw e
        if (e is OfflineException) throw e
        if (collected.isNotEmpty()) {
          health.recordSuccess(url, System.currentTimeMillis() - startedAt)
          return@withContext collected
        }
        if (e is TimeoutCancellationException) {
          activeConn?.close("Fetch timeout on $url")
          health.recordFailure(url)
          throw e
        }
        val isSubClosed = e is SubscriptionClosedException
        if (wasReused && attempt == 1 && !isSubClosed && !transportClosed.get()) {
          activeConn?.close("Stale pooled connection on $url")
          continue
        }
        if (!isSubClosed) {
          activeConn?.close(e.message ?: "Fetch error on $url")
        }
        health.recordFailure(url)
        throw e
      } finally {
        if (subChannel != null) {
          activeConn?.unregisterSubWaiter(subId, subChannel)
        }
        val conn = activeConn
        if (sentReq && !serverClosedSub && conn != null && conn.isOpen()) {
          try {
            conn.sendText(
              json.encodeToString(
                JsonArray.serializer(),
                buildJsonArray {
                  add(JsonPrimitive("CLOSE"))
                  add(JsonPrimitive(subId))
                },
              ),
            )
          } catch (_: Exception) {
          }
        }
      }
    }
    @Suppress("UNREACHABLE_CODE")
    emptyList()
  }

  suspend fun publishSealedBlock(
    ciphertext: String,
    iv: String,
    tagKeyBytes: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
  ): NostrPublishResult {
    if (transportClosed.get()) throw IllegalStateException("NostrMeshTransport closed")
    if (relays.none { NostrMeshProtocol.isLoopbackUrl(it) } && onlineCheck?.invoke() == false) {
      throw OfflineException("Offline — no validated internet connection")
    }
    val event = withContext(Dispatchers.Default) {
      NostrMeshProtocol.createEphemeralNostrEvent(
        ciphertext = ciphertext,
        iv = iv,
        tagKeyBytes = tagKeyBytes,
        nowMs = nowMs,
        jitterWindowSec = jitterWindowSec,
        powBits = powBits,
      )
    }
    val eventId = event["id"]!!.jsonPrimitive.content.lowercase(Locale.US)
    val outerPubkey = event["pubkey"]!!.jsonPrimitive.content
    val createdAtSec = event["created_at"]!!.jsonPrimitive.longOrNull ?: (nowMs / 1000L)
    val blindedTag = NostrMeshProtocol.deriveNostrBlindedTag(
      tagKeyBytes,
      NostrMeshProtocol.getUtcDayBucket(nowMs),
    )
    val innerHash = NostrMeshProtocol.computeInnerPayloadHash(ciphertext, iv)

    val targetCount = minOf(relays.size, maxOf(5, fanout))
    val targets = health.selectRelays(relays, limit = targetCount, nowMs = nowMs, hasProxy = hasProxy)
    val required = minOf(minAcks, targets.size)
    if (targets.isEmpty()) throw IllegalStateException("No Nostr relays available")

    val acked = java.util.Collections.synchronizedList(ArrayList<String>())
    val errors = java.util.Collections.synchronizedList(ArrayList<String>())
    val done = CompletableDeferred<Unit>()
    val remaining = AtomicInteger(targets.size)
    val scopeJob = bgScope.coroutineContext[kotlinx.coroutines.Job]
    val closeHandle = scopeJob?.invokeOnCompletion {
      done.completeExceptionally(IllegalStateException("NostrMeshTransport closed"))
    }

    try {
      for (url in targets) {
        val job = bgScope.launch {
          try {
            val okUrl = publishToSingleRelay(url, event, eventId)
            acked.add(okUrl)
            if (acked.size >= required) {
              done.complete(Unit)
            }
          } catch (e: Exception) {
            errors.add("$url: ${e.message ?: "error"}")
          } finally {
            if (remaining.decrementAndGet() == 0 && !done.isCompleted) {
              val count = synchronized(acked) { acked.size }
              if (count >= required) {
                done.complete(Unit)
              } else {
                val errSummary = synchronized(errors) { errors.joinToString("; ") }
                done.completeExceptionally(
                  IllegalStateException(
                    "Nostr quorum failed ($count/$required ACKs): $errSummary",
                  ),
                )
              }
            }
          }
        }
        job.invokeOnCompletion { cause ->
          if (cause != null && remaining.get() > 0 && transportClosed.get()) {
            done.completeExceptionally(IllegalStateException("NostrMeshTransport closed"))
          }
        }
      }

      done.await()
    } finally {
      closeHandle?.dispose()
    }
    val ackedSnapshot = synchronized(acked) { acked.toList() }

    return NostrPublishResult(
      eventId = eventId,
      outerPubkey = outerPubkey,
      createdAtSec = createdAtSec,
      blindedTag = blindedTag,
      innerHash = innerHash,
      ackedRelays = ackedSnapshot,
      attemptedRelays = targets,
    )
  }

  suspend fun fetchSealedBlocks(
    tagKeyBytes: ByteArray,
    sinceSec: Long = 0L,
    nowMs: Long = System.currentTimeMillis(),
  ): NostrFetchResult = coroutineScope {
    if (transportClosed.get()) throw IllegalStateException("NostrMeshTransport closed")
    if (relays.none { NostrMeshProtocol.isLoopbackUrl(it) } && onlineCheck?.invoke() == false) {
      throw OfflineException("Offline — no validated internet connection")
    }
    val blindedTags = NostrMeshProtocol.getSubscriptionDayTags(tagKeyBytes, nowMs)
    val targets = health.selectRelays(
      relays,
      limit = minOf(relays.size, 8),
      nowMs = nowMs,
      hasProxy = hasProxy,
    )
    val results = targets.map { url ->
      async {
        try {
          Result.success(fetchFromSingleRelay(url, blindedTags, sinceSec))
        } catch (e: Exception) {
          Result.failure(e)
        }
      }
    }.awaitAll()

    val dedup = LinkedHashMap<String, NostrWrappedBlock>()
    val relayLists = LinkedHashMap<String, MutableList<String>>()
    var healthy = 0
    for (res in results) {
      if (res.isSuccess) {
        healthy += 1
        for ((block, relayUrl) in res.getOrThrow()) {
          val list = relayLists.getOrPut(block.innerHash) { ArrayList() }
          if (!list.contains(relayUrl)) list.add(relayUrl)
          if (!dedup.containsKey(block.innerHash)) {
            dedup[block.innerHash] = block
          }
        }
      }
    }

    val sorted = dedup.values
      .map { b -> b.copy(relays = relayLists[b.innerHash]?.toList() ?: emptyList()) }
      .sortedWith(compareBy<NostrWrappedBlock> { it.createdAtSec }.thenBy { it.innerHash })

    NostrFetchResult(
      blocks = sorted,
      queriedRelays = targets.size,
      healthyRelays = healthy,
      blindedTags = blindedTags,
    )
  }
}
