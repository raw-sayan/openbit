package io.openbit.media

import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.MediaChunkBox
import io.openbit.state.MediaAssemblyEntry
import io.openbit.state.UploadPhase
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Arrays
import java.util.Locale

data class PreparedMediaUpload(
  val mediaId: String,
  val fileKeyBytes: ByteArray,
  val fileKeyB64: String,
  val plainSha256: String,
  val totalBytes: Int,
  val chunks: List<MediaChunkBox>,
) {
  fun wipe() {
    Arrays.fill(fileKeyBytes, 0)
  }
}

data class UploadProgressUiState(
  val uploadId: String = "",
  val label: String = "Media",
  val phase: UploadPhase = UploadPhase.PREPARING,
  val uploadedChunks: Int = 0,
  val totalChunks: Int = 0,
  val uploadedBytes: Int = 0,
  val totalBytes: Int = 0,
  val bytesPerSec: Long = 0L,
  val errorMessage: String? = null,
  val resumable: Boolean = false,
) {
  val fraction: Float
    get() = when {
      phase == UploadPhase.COMPLETED -> 1f
      totalBytes > 0 -> (uploadedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 0.99f)
      totalChunks > 0 -> (uploadedChunks.toFloat() / totalChunks.toFloat()).coerceIn(0f, 0.99f)
      else -> 0f
    }
}

class MediaUploadSpeedTracker(private val windowMs: Long = 5_000L) {
  private val samples = ArrayDeque<Pair<Long, Long>>()

  @Synchronized
  fun record(bytes: Long, nowMs: Long = System.currentTimeMillis()): Long {
    if (bytes > 0L) {
      samples.addLast(nowMs to bytes)
    }
    val cutoff = nowMs - windowMs
    while (samples.size > 1 && samples.first().first < cutoff) {
      samples.removeFirst()
    }
    if (samples.isEmpty()) return 0L
    val totalBytes = samples.sumOf { it.second }
    val oldest = samples.first().first
    val spanMs = maxOf(250L, nowMs - oldest)
    return (totalBytes * 1_000L) / spanMs
  }

  @Synchronized
  fun reset() {
    samples.clear()
  }
}

object MediaUploadPolicy {
  // Fits worst-case PayloadV4 media_chunk JSON inside the 4,096-byte padding bucket
  // (5,484 Base64 ciphertext chars / 5,523 Nostr content chars).
  const val COMPACT_MEDIA_CHUNK_BYTES = 2_048
  const val MAX_COMPACT_MEDIA_BYTES = COMPACT_MEDIA_CHUNK_BYTES * CryptoEngine.MAX_MEDIA_CHUNKS
  const val COMPACT_CHUNK_PACING_MS = 150L
  const val DIRECT_CHUNK_CONCURRENCY = 3
  const val TOR_CHUNK_CONCURRENCY = 2

  fun chooseChunkConcurrency(isTorMode: Boolean, isCompactMode: Boolean): Int = when {
    isCompactMode -> 1
    isTorMode -> TOR_CHUNK_CONCURRENCY
    else -> DIRECT_CHUNK_CONCURRENCY
  }

  fun formatBytes(bytes: Int): String = when {
    bytes >= 1024 * 1024 -> String.format(Locale.US, "%.1f MB", bytes / (1024f * 1024f))
    bytes >= 1024 -> String.format(Locale.US, "%.1f KB", bytes / 1024f)
    else -> "$bytes B"
  }

  fun formatSpeed(bytesPerSec: Long): String = when {
    bytesPerSec <= 0L -> ""
    bytesPerSec >= 1024L * 1024L -> String.format(Locale.US, "%.1f MB/s", bytesPerSec / (1024f * 1024f))
    bytesPerSec >= 1024L -> String.format(Locale.US, "%.1f KB/s", bytesPerSec / 1024f)
    else -> "$bytesPerSec B/s"
  }

  private val SIZE_REJECTION_RE = Regex(
    "too\\s+(big|large|long)|content.{0,20}\\b(long|large|size\\s+limit|length\\s+limit)\\b|event.{0,20}\\b(large|big|size\\s+limit|oversized?)\\b|\\b(?:event|content|msg|message|payload|frame)\\s+(?:size|len|length)\\b.{0,12}(?:>|limit|cap|maximum|exceed)|\\bmax(?:imum)?[_\\s-]*(?:message|msg|event|content|payload)?[_\\s-]*(?:size|len|length|bytes?)\\b|\\bpayload\\s+limit\\b|\\b(?:size|length|content|bytes?)\\b.{0,20}\\bexceed(?:s|ed)?\\b|\\bevent\\s+exceed(?:s|ed)?\\b|\\bexceed(?:s|ed)?\\s+(?:the\\s+)?(?:max|size|length|byte|\\d)|\\b(?:close|code|status)\\s+1009\\b|\\binvalid payload\\b",
    RegexOption.IGNORE_CASE,
  )
  private val BARE_RELAY_CLOSE_RE = Regex(
    "(?:Relay\\s+\\S+|WebSocket)\\s+closed\\b(?!\\s+subscription|\\s*\\()",
  )
  private val POLICY_REJECTION_RE = Regex(
    "rejected event:|\\bclose\\s+(?:1003|1007|1008)\\b",
    RegexOption.IGNORE_CASE,
  )
  private val RATE_LIMIT_RE = Regex(
    "\\b429\\b|rate[\\s_-]*limit|too\\s+many\\s+(?:requests|events|messages)|slow\\s*down|throttl",
    RegexOption.IGNORE_CASE,
  )
  private val TRANSIENT_RETRY_RE = Regex(
    "timeout|timed out|eof|reset|broken pipe|connection abort|temporar|\\bclose\\s+(?:1001|1006|1011|1012|1013)\\b",
    RegexOption.IGNORE_CASE,
  )
  private val PERMANENT_ABORT_RE = Regex(
    "NostrMeshTransport closed|Session closed",
    RegexOption.IGNORE_CASE,
  )
  private val QUORUM_ENTRY_SPLIT_RE = Regex(";\\s+(?=wss?://)", RegexOption.IGNORE_CASE)

  fun isSizeRejection(error: String): Boolean = SIZE_REJECTION_RE.containsMatchIn(error)

  fun isRateLimitError(error: String): Boolean = RATE_LIMIT_RE.containsMatchIn(error)

  fun shouldFallbackToCompact(error: String): Boolean {
    if (PERMANENT_ABORT_RE.containsMatchIn(error)) return false
    if (isSizeRejection(error)) return true
    if (RATE_LIMIT_RE.containsMatchIn(error)) return false
    if (error.startsWith("Nostr quorum failed") && error.contains("): ")) {
      val entries = error.substringAfter("): ").split(QUORUM_ENTRY_SPLIT_RE)
      val bareCloses = entries.count { BARE_RELAY_CLOSE_RE.containsMatchIn(it) }
      val policyRejections = entries.count { POLICY_REJECTION_RE.containsMatchIn(it) }
      return bareCloses > 0 && policyRejections <= bareCloses
    }
    return BARE_RELAY_CLOSE_RE.containsMatchIn(error)
  }

  fun shouldRetryTransient(error: String, allowCompactFallback: Boolean = false): Boolean {
    if (PERMANENT_ABORT_RE.containsMatchIn(error)) return false
    if (isSizeRejection(error)) return false
    if (allowCompactFallback && shouldFallbackToCompact(error)) return false
    if (RATE_LIMIT_RE.containsMatchIn(error) && !TRANSIENT_RETRY_RE.containsMatchIn(error)) return false
    return TRANSIENT_RETRY_RE.containsMatchIn(error) || BARE_RELAY_CLOSE_RE.containsMatchIn(error)
  }

  fun formatChunkError(label: String, chunkNumber: Int, totalChunks: Int, error: String?): String {
    val detail = error?.trim()?.takeIf { it.isNotEmpty() }
    return if (detail != null) {
      "$label upload interrupted at chunk $chunkNumber/$totalChunks: $detail"
    } else {
      "$label upload interrupted at chunk $chunkNumber/$totalChunks"
    }
  }

  fun summarizeError(error: String, maxChars: Int = 200): String {
    val clean = error.trim().replace(Regex("\\s+"), " ")
    return if (clean.length <= maxChars) clean else clean.take(maxChars - 1) + "…"
  }

  data class EnvelopeTiming(
    val tsMs: Long,
    val ttlSec: Int?,
    val expiresAtMs: Long?,
  )

  /**
   * Aligns envelope `ts` and `ttl` so that shared-expiry media chunks and their manifest
   * strictly satisfy the v4 protocol invariant: `expiresAtMs == ts + ttl * 1000L`.
   */
  fun resolveEnvelopeTiming(
    nowMs: Long,
    effectiveTtlSec: Int?,
    fixedExpiresAtMs: Long?,
  ): EnvelopeTiming {
    if (fixedExpiresAtMs != null) {
      check(nowMs < fixedExpiresAtMs) { "Media burn timer elapsed before upload completed" }
      val remainingTtlSec = (((fixedExpiresAtMs - nowMs) + 999L) / 1000L).toInt().coerceIn(1, 86_400)
      val alignedTsMs = fixedExpiresAtMs - remainingTtlSec.toLong() * 1000L
      check(alignedTsMs > 0L) { "Invalid media burn timestamp" }
      return EnvelopeTiming(
        tsMs = alignedTsMs,
        ttlSec = remainingTtlSec,
        expiresAtMs = fixedExpiresAtMs,
      )
    }
    val expiresAtMs = if (effectiveTtlSec != null && effectiveTtlSec > 0) {
      nowMs + effectiveTtlSec.toLong() * 1000L
    } else {
      null
    }
    return EnvelopeTiming(
      tsMs = nowMs,
      ttlSec = effectiveTtlSec,
      expiresAtMs = expiresAtMs,
    )
  }
}

sealed interface MediaReassemblyResult {
  data class Success(val bytes: ByteArray) : MediaReassemblyResult
  data class Failure(val reason: String) : MediaReassemblyResult
}

enum class MediaFetchPhase {
  DOWNLOADING,
  DECRYPTING,
  READY,
  MISSING_CHUNKS,
  FAILED,
}

data class MediaFetchUiState(
  val mediaId: String,
  val phase: MediaFetchPhase,
  val receivedChunks: Int = 0,
  val totalChunks: Int = 0,
  val reason: String? = null,
  val recoveryAttempted: Boolean = false,
  val lastProgressAtMs: Long = 0L,
)

data class MediaFetchReconcileResult(
  val states: Map<String, MediaFetchUiState>,
  val autoRecoverIds: List<String>,
)

class MediaFetchStateTracker(
  private val stallTimeoutMs: Long = DEFAULT_STALL_TIMEOUT_MS,
) {
  companion object {
    const val DEFAULT_STALL_TIMEOUT_MS = 25_000L
  }

  private val states = LinkedHashMap<String, MediaFetchUiState>()

  @Synchronized
  fun reconcile(
    items: Map<String, MediaAssemblyEntry>,
    readyIds: Set<String>,
    nowMs: Long = System.currentTimeMillis(),
  ): MediaFetchReconcileResult {
    val autoRecover = ArrayList<String>()
    val liveIds = HashSet<String>()

    for ((mediaId, entry) in items) {
      val manifest = entry.manifest ?: continue
      if (manifest.burned) continue
      liveIds.add(mediaId)
      val received = entry.receivedChunks
      val total = manifest.totalChunks
      val prev = states[mediaId]

      if (readyIds.contains(mediaId)) {
        states[mediaId] = MediaFetchUiState(
          mediaId = mediaId,
          phase = MediaFetchPhase.READY,
          receivedChunks = received,
          totalChunks = total,
          lastProgressAtMs = nowMs,
        )
        continue
      }

      if (prev != null && prev.phase == MediaFetchPhase.FAILED && received <= prev.receivedChunks) {
        continue
      }

      if (entry.isComplete) {
        states[mediaId] = MediaFetchUiState(
          mediaId = mediaId,
          phase = MediaFetchPhase.DECRYPTING,
          receivedChunks = received,
          totalChunks = total,
          recoveryAttempted = prev?.recoveryAttempted ?: false,
          lastProgressAtMs = nowMs,
        )
        continue
      }

      if (prev == null || received > prev.receivedChunks) {
        states[mediaId] = MediaFetchUiState(
          mediaId = mediaId,
          phase = MediaFetchPhase.DOWNLOADING,
          receivedChunks = received,
          totalChunks = total,
          recoveryAttempted = prev?.recoveryAttempted ?: false,
          lastProgressAtMs = nowMs,
        )
      } else if (prev.phase == MediaFetchPhase.MISSING_CHUNKS) {
        states[mediaId] = prev.copy(receivedChunks = received, totalChunks = total)
      } else if (nowMs - prev.lastProgressAtMs >= stallTimeoutMs) {
        if (!prev.recoveryAttempted) {
          states[mediaId] = MediaFetchUiState(
            mediaId = mediaId,
            phase = MediaFetchPhase.DOWNLOADING,
            receivedChunks = received,
            totalChunks = total,
            recoveryAttempted = true,
            lastProgressAtMs = nowMs,
          )
          autoRecover.add(mediaId)
        } else {
          states[mediaId] = MediaFetchUiState(
            mediaId = mediaId,
            phase = MediaFetchPhase.MISSING_CHUNKS,
            receivedChunks = received,
            totalChunks = total,
            reason = "Missing ${maxOf(0, total - received)} chunk(s)",
            recoveryAttempted = true,
            lastProgressAtMs = prev.lastProgressAtMs,
          )
        }
      }
    }

    val it = states.keys.iterator()
    while (it.hasNext()) {
      if (it.next() !in liveIds) it.remove()
    }
    return MediaFetchReconcileResult(
      states = states.toMap(),
      autoRecoverIds = autoRecover,
    )
  }

  @Synchronized
  fun markDecryptFailed(
    mediaId: String,
    reason: String,
    receivedChunks: Int,
    totalChunks: Int,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val prev = states[mediaId]
    states[mediaId] = MediaFetchUiState(
      mediaId = mediaId,
      phase = MediaFetchPhase.FAILED,
      receivedChunks = receivedChunks,
      totalChunks = totalChunks,
      reason = reason,
      recoveryAttempted = prev?.recoveryAttempted ?: false,
      lastProgressAtMs = nowMs,
    )
  }

  @Synchronized
  fun markDecryptSucceeded(
    mediaId: String,
    receivedChunks: Int,
    totalChunks: Int,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    states[mediaId] = MediaFetchUiState(
      mediaId = mediaId,
      phase = MediaFetchPhase.READY,
      receivedChunks = receivedChunks,
      totalChunks = totalChunks,
      lastProgressAtMs = nowMs,
    )
  }

  @Synchronized
  fun resetForManualRetry(
    mediaId: String,
    receivedChunks: Int = 0,
    totalChunks: Int = 0,
    nowMs: Long = System.currentTimeMillis(),
    markRecoveryAttempted: Boolean = false,
  ) {
    val prev = states[mediaId]
    val rec = maxOf(receivedChunks, prev?.receivedChunks ?: 0)
    val tot = maxOf(totalChunks, prev?.totalChunks ?: 0)
    states[mediaId] = MediaFetchUiState(
      mediaId = mediaId,
      phase = if (tot > 0 && rec >= tot) MediaFetchPhase.DECRYPTING else MediaFetchPhase.DOWNLOADING,
      receivedChunks = rec,
      totalChunks = tot,
      reason = null,
      recoveryAttempted = markRecoveryAttempted,
      lastProgressAtMs = nowMs,
    )
  }

  @Synchronized
  fun markMissingChunks(
    mediaId: String,
    receivedChunks: Int,
    totalChunks: Int,
    reason: String,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val prev = states[mediaId]
    states[mediaId] = MediaFetchUiState(
      mediaId = mediaId,
      phase = MediaFetchPhase.MISSING_CHUNKS,
      receivedChunks = receivedChunks,
      totalChunks = totalChunks,
      reason = reason,
      recoveryAttempted = true,
      lastProgressAtMs = prev?.lastProgressAtMs ?: nowMs,
    )
  }

  @Synchronized
  fun markRecoveryFinished(
    baselineReceivedById: Map<String, Int>,
    items: Map<String, MediaAssemblyEntry>,
    nowMs: Long = System.currentTimeMillis(),
    reasonOverride: String? = null,
  ): Boolean {
    var changed = false
    for ((mediaId, baselineReceived) in baselineReceivedById) {
      val entry = items[mediaId] ?: continue
      val manifest = entry.manifest ?: continue
      if (manifest.burned || entry.isComplete) continue
      val prev = states[mediaId] ?: continue
      if (prev.phase == MediaFetchPhase.READY || prev.phase == MediaFetchPhase.FAILED) continue
      val received = entry.receivedChunks
      if (received > baselineReceived) {
        states[mediaId] = prev.copy(
          phase = MediaFetchPhase.DOWNLOADING,
          receivedChunks = received,
          totalChunks = manifest.totalChunks,
          reason = null,
          lastProgressAtMs = nowMs,
        )
        changed = true
      } else if (prev.recoveryAttempted) {
        val nextReason = reasonOverride ?: "Missing ${maxOf(0, manifest.totalChunks - received)} chunk(s)"
        val next = MediaFetchUiState(
          mediaId = mediaId,
          phase = MediaFetchPhase.MISSING_CHUNKS,
          receivedChunks = received,
          totalChunks = manifest.totalChunks,
          reason = nextReason,
          recoveryAttempted = true,
          lastProgressAtMs = prev.lastProgressAtMs,
        )
        if (next != prev) {
          states[mediaId] = next
          changed = true
        }
      }
    }
    return changed
  }

  @Synchronized
  fun shouldSkipDecrypt(mediaId: String, receivedChunks: Int): Boolean {
    val st = states[mediaId] ?: return false
    return st.phase == MediaFetchPhase.FAILED && receivedChunks <= st.receivedChunks
  }

  @Synchronized
  fun snapshot(): Map<String, MediaFetchUiState> = states.toMap()

  @Synchronized
  fun clear() {
    states.clear()
  }
}

object MediaAssembler {
  fun prepareEncryptedChunks(
    rawBytes: ByteArray,
    roomFp: String,
    maxBytes: Int,
    chunkSize: Int = CryptoEngine.MEDIA_CHUNK_BYTES,
  ): PreparedMediaUpload {
    require(rawBytes.isNotEmpty() && rawBytes.size <= maxBytes) {
      "Media payload (${rawBytes.size} B) exceeds max size ($maxBytes B)"
    }
    require(chunkSize in 1024..CryptoEngine.MAX_MEDIA_CHUNK_BYTES) {
      "Invalid media chunk size ($chunkSize)"
    }
    val mediaId = CryptoEngine.randomHex(16)
    val fileKeyBytes = CryptoEngine.fromHex(CryptoEngine.randomHex(32))
    val totalChunks = (rawBytes.size + chunkSize - 1) / chunkSize
    require(totalChunks in 1..CryptoEngine.MAX_MEDIA_CHUNKS) {
      "Media requires too many chunks ($totalChunks)"
    }
    val chunks = ArrayList<MediaChunkBox>(totalChunks)
    for (i in 0 until totalChunks) {
      val from = i * chunkSize
      val to = minOf(rawBytes.size, from + chunkSize)
      val slice = rawBytes.copyOfRange(from, to)
      chunks.add(
        CryptoEngine.encryptMediaChunk(
          fileKeyBytes = fileKeyBytes,
          chunkBytes = slice,
          roomFp = roomFp,
          mediaId = mediaId,
          chunkIndex = i,
          totalChunks = totalChunks,
        ),
      )
    }
    return PreparedMediaUpload(
      mediaId = mediaId,
      fileKeyBytes = fileKeyBytes,
      fileKeyB64 = CryptoEngine.b64(fileKeyBytes),
      plainSha256 = CryptoEngine.sha256Hex(rawBytes),
      totalBytes = rawBytes.size,
      chunks = chunks,
    )
  }

  fun reassembleMedia(entry: MediaAssemblyEntry, roomFp: String): ByteArray? =
    (reassembleMediaDetailed(entry, roomFp) as? MediaReassemblyResult.Success)?.bytes

  fun reassembleMediaDetailed(entry: MediaAssemblyEntry, roomFp: String): MediaReassemblyResult {
    val manifest = entry.manifest ?: return MediaReassemblyResult.Failure("Missing media manifest")
    if (manifest.burned) return MediaReassemblyResult.Failure("Media expired or burned")
    if (!entry.isComplete) {
      return MediaReassemblyResult.Failure("Missing chunks (${entry.receivedChunks}/${manifest.totalChunks})")
    }
    val keyBytes = try {
      CryptoEngine.unb64(manifest.fileKeyB64)
    } catch (_: Exception) {
      return MediaReassemblyResult.Failure("Invalid media key encoding")
    }
    if (keyBytes.size != 32) {
      Arrays.fill(keyBytes, 0)
      return MediaReassemblyResult.Failure("Invalid media key length")
    }
    return try {
      val out = ByteArrayOutputStream(manifest.totalBytes)
      for (i in 0 until manifest.totalChunks) {
        val ref = entry.chunks[i]
          ?: return MediaReassemblyResult.Failure("Missing chunk ${i + 1}/${manifest.totalChunks}")
        if (!ref.senderPubFp.equals(manifest.senderPubFp, ignoreCase = true)) {
          return MediaReassemblyResult.Failure("Sender mismatch on chunk ${i + 1}")
        }
        if (ref.totalChunks != manifest.totalChunks) {
          return MediaReassemblyResult.Failure("Chunk count mismatch on chunk ${i + 1}")
        }
        val plainChunk = CryptoEngine.decryptMediaChunk(
          fileKeyBytes = keyBytes,
          ctB64 = ref.ctB64,
          ivB64 = ref.ivB64,
          roomFp = roomFp,
          mediaId = manifest.mediaId,
          chunkIndex = i,
          totalChunks = manifest.totalChunks,
          expectedCipherSha256 = ref.cipherSha256,
        ) ?: return MediaReassemblyResult.Failure("Chunk ${i + 1} failed decryption or checksum")
        out.write(plainChunk)
        if (out.size() > manifest.totalBytes) {
          return MediaReassemblyResult.Failure("Decoded size exceeds manifest")
        }
      }
      val assembled = out.toByteArray()
      if (assembled.size != manifest.totalBytes) {
        return MediaReassemblyResult.Failure("Decoded size mismatch (${assembled.size}/${manifest.totalBytes} B)")
      }
      val actualSha = CryptoEngine.sha256Hex(assembled)
      if (!actualSha.equals(manifest.plainSha256, ignoreCase = true)) {
        return MediaReassemblyResult.Failure("SHA-256 mismatch")
      }
      MediaReassemblyResult.Success(assembled)
    } finally {
      Arrays.fill(keyBytes, 0)
    }
  }

  /**
   * Checks whether raw JPEG or RIFF/WebP bytes contain EXIF/XMP metadata segments.
   * Clean re-encoded bitmaps must return false.
   */
  fun containsExifOrXmpMarkers(bytes: ByteArray): Boolean {
    if (bytes.size >= 4 && bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte()) {
      var pos = 2
      while (pos + 4 <= bytes.size) {
        if (bytes[pos] != 0xFF.toByte()) break
        val marker = bytes[pos + 1].toInt() and 0xFF
        pos += 2
        if (marker == 0xD9 || marker == 0xDA) break // EOI or SOS
        if (marker == 0x00 || marker == 0x01 || marker in 0xD0..0xD7) continue
        if (pos + 2 > bytes.size) break
        val segLen = ((bytes[pos].toInt() and 0xFF) shl 8) or (bytes[pos + 1].toInt() and 0xFF)
        if (segLen < 2 || pos + segLen > bytes.size) break
        if (marker in 0xE1..0xEF) {
          val headLen = minOf(segLen - 2, 16)
          val head = String(bytes, pos + 2, headLen, Charsets.US_ASCII)
          if (head.startsWith("Exif") || head.startsWith("http://ns.adobe") || head.startsWith("XMP")) {
            return true
          }
        }
        pos += segLen
      }
    }
    if (bytes.size >= 12 &&
      bytes[0] == 'R'.code.toByte() &&
      bytes[1] == 'I'.code.toByte() &&
      bytes[2] == 'F'.code.toByte() &&
      bytes[3] == 'F'.code.toByte() &&
      bytes[8] == 'W'.code.toByte() &&
      bytes[9] == 'E'.code.toByte() &&
      bytes[10] == 'B'.code.toByte() &&
      bytes[11] == 'P'.code.toByte()
    ) {
      var pos = 12
      while (pos + 8 <= bytes.size) {
        val fourCc = String(bytes, pos, 4, Charsets.US_ASCII)
        val chunkLen = (bytes[pos + 4].toInt() and 0xFF) or
          ((bytes[pos + 5].toInt() and 0xFF) shl 8) or
          ((bytes[pos + 6].toInt() and 0xFF) shl 16) or
          ((bytes[pos + 7].toInt() and 0xFF) shl 24)
        if (fourCc == "EXIF" || fourCc == "XMP ") return true
        val paddedLen = chunkLen + (chunkLen and 1)
        if (chunkLen < 0 || pos + 8L + paddedLen > bytes.size) break
        pos += 8 + paddedLen
      }
    }
    return false
  }
}

class MediaTempCache(private val cacheRoot: File) {
  private val decryptedDir = File(cacheRoot, "decrypted_media")
  private val cameraDir = File(cacheRoot, "camera")
  private val voiceRecDir = File(cacheRoot, "voice_rec")

  fun createCameraTempFile(): File {
    cameraDir.mkdirs()
    return File(cameraDir, "cap_${CryptoEngine.randomHex(8)}.jpg")
  }

  fun createVoiceTempFile(): File {
    voiceRecDir.mkdirs()
    return File(voiceRecDir, "rec_${CryptoEngine.randomHex(8)}.m4a")
  }

  fun writeDecryptedVoiceFile(mediaId: String, bytes: ByteArray): File {
    decryptedDir.mkdirs()
    val safeId = mediaId.lowercase(Locale.US).replace(Regex("[^0-9a-f]"), "").ifEmpty { "voice" }
    val out = File(decryptedDir, "$safeId.m4a")
    out.writeBytes(bytes)
    return out
  }

  fun wipeDecryptedVoiceFile(mediaId: String) {
    val safeId = mediaId.lowercase(Locale.US).replace(Regex("[^0-9a-f]"), "").ifEmpty { "voice" }
    wipeFile(File(decryptedDir, "$safeId.m4a"))
  }

  fun wipeDecryptedDir() {
    wipeDir(decryptedDir)
  }

  fun wipeAll() {
    listOf(decryptedDir, cameraDir, voiceRecDir).forEach { wipeDir(it) }
  }

  private fun wipeFile(f: File) {
    try {
      if (f.exists() && f.isFile) {
        val len = f.length().toInt().coerceIn(0, 512 * 1024)
        if (len > 0) f.writeBytes(ByteArray(len))
        f.delete()
      }
    } catch (_: Exception) {
    }
  }

  private fun wipeDir(dir: File) {
    try {
      if (dir.exists()) {
        dir.walkBottomUp().forEach { f ->
          if (f.isFile) {
            wipeFile(f)
          } else {
            f.delete()
          }
        }
      }
    } catch (_: Exception) {
    }
  }
}
