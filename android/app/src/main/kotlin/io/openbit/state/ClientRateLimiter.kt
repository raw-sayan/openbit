package io.openbit.state

sealed interface RateLimitResult {
  data object Allowed : RateLimitResult
  data class Throttled(val retryAfterMs: Long) : RateLimitResult {
    val retryAfterSeconds: Long get() = ((retryAfterMs + 999L) / 1000L).coerceAtLeast(1L)
  }
}

/**
 * Bounded insertion-order LRU set so dedup/completed trackers cannot grow without bound.
 */
class BoundedLruSet<T>(private val maxSize: Int) {
  init {
    require(maxSize > 0) { "maxSize must be positive" }
  }

  private val map = LinkedHashMap<T, Boolean>(minOf(maxSize, 64), 0.75f, true)

  @Synchronized
  fun add(item: T): Boolean {
    if (map.containsKey(item)) {
      map[item] = true
      return false
    }
    while (map.size >= maxSize) {
      val iter = map.entries.iterator()
      if (iter.hasNext()) {
        iter.next()
        iter.remove()
      } else {
        break
      }
    }
    map[item] = true
    return true
  }

  @Synchronized
  fun contains(item: T): Boolean = map.containsKey(item)

  @Synchronized
  fun size(): Int = map.size

  @Synchronized
  fun clear() {
    map.clear()
  }
}

/**
 * Per-peer sliding-window limiter with bounded tracked peers to avoid RAM growth.
 */
class PeerRateLimiter(
  private val maxPerWindow: Int,
  private val windowMs: Long,
  private val maxTrackedPeers: Int = 128,
) {
  private val windows = LinkedHashMap<String, ArrayDeque<Long>>()

  init {
    require(maxPerWindow > 0 && windowMs > 0L && maxTrackedPeers > 0)
  }

  @Synchronized
  fun tryAcquire(peerKey: String, nowMs: Long = System.currentTimeMillis()): Boolean {
    val key = peerKey.trim()
    if (key.isEmpty()) return true
    var q = windows.remove(key)
    if (q == null) {
      while (windows.size >= maxTrackedPeers) {
        val iter = windows.entries.iterator()
        if (iter.hasNext()) {
          iter.next()
          iter.remove()
        } else {
          break
        }
      }
      q = ArrayDeque()
    }
    val cutoff = nowMs - windowMs
    while (q.isNotEmpty() && q.first() <= cutoff) {
      q.removeFirst()
    }
    // Re-insert at tail (most recently active)
    windows[key] = q
    if (q.size >= maxPerWindow) {
      return false
    }
    q.addLast(nowMs)
    return true
  }

  @Synchronized
  fun clear() {
    windows.clear()
  }
}

/**
 * Client-side outbound cooldowns and media defaults aligned with real-world messaging apps.
 */
class ClientRateLimiter {
  companion object {
    const val DEFAULT_MEDIA_TTL_SECONDS = 3_600 // 1 hour unless shorter /ttl or /drop set
    const val CALL_OUTGOING_COOLDOWN_MS = 10_000L
    const val CALL_DECLINE_MUTE_MS = 30_000L
    const val MEDIA_WINDOW_MS = 60_000L
    const val MEDIA_MAX_PER_WINDOW = 3
    const val MEDIA_MIN_GAP_MS = 2_000L
    const val REKEY_COOLDOWN_MS = 15_000L
    const val MESSAGE_SEND_DEBOUNCE_MS = 500L
    const val MAX_BLE_IMAGE_BYTES = 65_536
    const val MAX_BLE_VOICE_BYTES = 65_536
    const val MAX_BLE_CHUNKS_PER_SEC_PER_PEER = 32
  }

  private var lastCallAtMs: Long = Long.MIN_VALUE / 2
  private var lastManualRekeyAtMs: Long = Long.MIN_VALUE / 2
  private var lastMessageSendAtMs: Long = Long.MIN_VALUE / 2
  private val mediaTimestamps = ArrayDeque<Long>()

  @Synchronized
  fun tryAcquireCall(nowMs: Long = System.currentTimeMillis()): RateLimitResult {
    val elapsed = nowMs - lastCallAtMs
    if (elapsed in 0 until CALL_OUTGOING_COOLDOWN_MS) {
      return RateLimitResult.Throttled(CALL_OUTGOING_COOLDOWN_MS - elapsed)
    }
    lastCallAtMs = nowMs
    return RateLimitResult.Allowed
  }

  @Synchronized
  fun refundCall(acquiredAtMs: Long) {
    if (lastCallAtMs == acquiredAtMs) {
      lastCallAtMs = Long.MIN_VALUE / 2
    }
  }

  @Synchronized
  fun tryAcquireMediaUpload(nowMs: Long = System.currentTimeMillis()): RateLimitResult {
    val cutoff = nowMs - MEDIA_WINDOW_MS
    while (mediaTimestamps.isNotEmpty() && mediaTimestamps.first() <= cutoff) {
      mediaTimestamps.removeFirst()
    }
    val last = mediaTimestamps.lastOrNull()
    if (last != null) {
      val gap = nowMs - last
      if (gap in 0 until MEDIA_MIN_GAP_MS) {
        return RateLimitResult.Throttled(MEDIA_MIN_GAP_MS - gap)
      }
    }
    if (mediaTimestamps.size >= MEDIA_MAX_PER_WINDOW) {
      val waitMs = (mediaTimestamps.first() + MEDIA_WINDOW_MS - nowMs).coerceAtLeast(1L)
      return RateLimitResult.Throttled(waitMs)
    }
    mediaTimestamps.addLast(nowMs)
    return RateLimitResult.Allowed
  }

  @Synchronized
  fun refundMediaUpload(acquiredAtMs: Long) {
    val idx = mediaTimestamps.lastIndexOf(acquiredAtMs)
    if (idx >= 0) {
      mediaTimestamps.removeAt(idx)
    }
  }

  @Synchronized
  fun tryAcquireManualRekey(nowMs: Long = System.currentTimeMillis()): RateLimitResult {
    val elapsed = nowMs - lastManualRekeyAtMs
    if (elapsed in 0 until REKEY_COOLDOWN_MS) {
      return RateLimitResult.Throttled(REKEY_COOLDOWN_MS - elapsed)
    }
    lastManualRekeyAtMs = nowMs
    return RateLimitResult.Allowed
  }

  @Synchronized
  fun tryAcquireMessageSend(nowMs: Long = System.currentTimeMillis()): RateLimitResult {
    val elapsed = nowMs - lastMessageSendAtMs
    if (elapsed in 0 until MESSAGE_SEND_DEBOUNCE_MS) {
      return RateLimitResult.Throttled(MESSAGE_SEND_DEBOUNCE_MS - elapsed)
    }
    lastMessageSendAtMs = nowMs
    return RateLimitResult.Allowed
  }

  @Synchronized
  fun reset() {
    lastCallAtMs = Long.MIN_VALUE / 2
    lastManualRekeyAtMs = Long.MIN_VALUE / 2
    lastMessageSendAtMs = Long.MIN_VALUE / 2
    mediaTimestamps.clear()
  }
}
