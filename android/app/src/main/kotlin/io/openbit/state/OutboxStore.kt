package io.openbit.state

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Serializable
enum class DeliveryState(val label: String) {
  PENDING("Pending"),
  SENDING("Sending"),
  RETRYING("Retrying"),
  SENT("Sent"),
  DELIVERED("Delivered"),
  FAILED("Failed"),
}

@Serializable
enum class UploadPhase(val label: String) {
  PREPARING("Preparing"),
  UPLOADING("Uploading"),
  PAUSED_OFFLINE("Paused — waiting for internet"),
  RETRYING("Retrying"),
  FINALIZING("Finalizing"),
  COMPLETED("Completed"),
  FAILED("Failed"),
  CANCELLED("Cancelled"),
}

/**
 * Already end-to-end-encrypted envelope queued for transmission.
 * Retrying replays the exact same ciphertext, iv, clientSeq, and blockId so receivers
 * and relays deduplicate identically (no duplicate messages or duplicate payments).
 */
@Serializable
data class PendingEnvelopeRecord(
  val queueId: String,
  val roomFp: String,
  val epoch: Int,
  val clientSeq: String,
  val innerHash: String,
  val blockId: String? = null,
  val kind: String,
  val ciphertext: String,
  val iv: String,
  val ttlSec: Int? = null,
  val expiresAtMs: Long? = null,
  val createdAtMs: Long,
  val state: DeliveryState = DeliveryState.PENDING,
  val attempts: Int = 0,
  val nextRetryAtMs: Long = 0L,
  val lastError: String? = null,
  val ackedRelays: List<String> = emptyList(),
  val sentAtMs: Long? = null,
  val deliveredAtMs: Long? = null,
  val isRelayCommit: Boolean = false,
)

@Serializable
data class SealedUploadChunk(
  val idx: Int,
  val ciphertext: String,
  val iv: String,
  val innerHash: String,
  val payloadBytes: Int,
  val expiresAtMs: Long? = null,
)

/**
 * Resumable encrypted media upload checkpoint. Every chunk and the manifest are
 * already sealed with the room's AES-256-GCM key and the file's per-media key,
 * then persisted under Android Keystore AES-256-GCM encryption.
 */
@Serializable
data class ResumableUploadRecord(
  val uploadId: String,
  val roomFp: String,
  val epoch: Int,
  val mediaId: String,
  val label: String,
  val manifestKind: String,
  val totalBytes: Int,
  val chunkSize: Int,
  val totalChunks: Int,
  val expiresAtMs: Long? = null,
  val createdAtMs: Long,
  val phase: UploadPhase = UploadPhase.PAUSED_OFFLINE,
  val uploadedChunkIndices: Set<Int> = emptySet(),
  val ackedBytes: Int = 0,
  val manifestSent: Boolean = false,
  val attempts: Int = 0,
  val lastError: String? = null,
  val chunks: List<SealedUploadChunk> = emptyList(),
  val manifest: SealedUploadChunk,
)

/**
 * Cached already-encrypted room block so rooms open immediately offline without
 * ever storing plaintext message content or room keys on disk.
 */
@Serializable
data class CachedSealedBlock(
  val roomFp: String,
  val innerHash: String,
  val ciphertext: String,
  val iv: String,
  val createdAtSec: Long,
  val expiresAtMs: Long? = null,
  val height: Long = 0L,
  val alias: String = "",
  val kind: String = "msg",
  val prevHash: String = "",
  val nonce: Long = 0L,
  val createdAtIso: String = "",
  val hashVersion: Int = 1,
  val shredded: Boolean = false,
)

@Serializable
data class OutboxSnapshot(
  val version: Int = 1,
  val envelopes: List<PendingEnvelopeRecord> = emptyList(),
  val uploads: List<ResumableUploadRecord> = emptyList(),
  val cachedBlocks: List<CachedSealedBlock> = emptyList(),
)

interface OutboxCipher {
  fun encrypt(plain: ByteArray): ByteArray
  fun decrypt(blob: ByteArray): ByteArray?
  fun deleteKey()
}

/**
 * Android Keystore AES-256-GCM cipher mirroring WalletVault conventions.
 * Wire format: [1 byte ivLen][iv][ciphertext+tag].
 */
class AndroidKeystoreOutboxCipher : OutboxCipher {
  companion object {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "openbit_outbox_key"
  }

  private fun getOrCreateKey(): SecretKey {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
    if (existing != null) return existing
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    gen.init(
      KeyGenParameterSpec.Builder(
        KEY_ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
      )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .build(),
    )
    return gen.generateKey()
  }

  override fun encrypt(plain: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    val iv = cipher.iv
    val ct = cipher.doFinal(plain)
    val out = ByteBuffer.allocate(1 + iv.size + ct.size)
    out.put(iv.size.toByte())
    out.put(iv)
    out.put(ct)
    return out.array()
  }

  override fun decrypt(blob: ByteArray): ByteArray? {
    if (blob.size < 18) return null
    return try {
      val ivLen = blob[0].toInt() and 0xFF
      if (ivLen !in 12..16 || blob.size <= 1 + ivLen + 16) return null
      val iv = blob.copyOfRange(1, 1 + ivLen)
      val ct = blob.copyOfRange(1 + ivLen, blob.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
      cipher.doFinal(ct)
    } catch (_: Exception) {
      null
    }
  }

  override fun deleteKey() {
    try {
      val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
      if (ks.containsAlias(KEY_ALIAS)) {
        ks.deleteEntry(KEY_ALIAS)
      }
    } catch (_: Exception) {
    }
  }
}

interface OutboxPersistence {
  fun load(): OutboxSnapshot
  fun save(snapshot: OutboxSnapshot)
  fun saveOutbox(envelopes: List<PendingEnvelopeRecord>, uploads: List<ResumableUploadRecord>) {
    val cur = load()
    save(OutboxSnapshot(version = 1, envelopes = envelopes, uploads = uploads, cachedBlocks = cur.cachedBlocks))
  }
  fun saveCache(cachedBlocks: List<CachedSealedBlock>) {
    val cur = load()
    save(OutboxSnapshot(version = 1, envelopes = cur.envelopes, uploads = cur.uploads, cachedBlocks = cachedBlocks))
  }
  fun clear()
}

class EncryptedFileOutboxPersistence(
  private val file: File,
  private val cipher: OutboxCipher,
) : OutboxPersistence {
  private val cacheFile = File(file.parentFile, "openbit_cache.enc")
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
  }
  private val ioLock = Any()

  @Serializable
  private data class UploadPayloadBlob(
    val chunks: List<SealedUploadChunk> = emptyList(),
    val manifest: SealedUploadChunk,
  )

  private fun payloadFile(uploadId: String): File {
    val safe = uploadId.replace(Regex("[^A-Za-z0-9_-]"), "").take(48).ifEmpty { "u" }
    return File(file.parentFile, "openbit_up_$safe.enc")
  }

  private fun writeAtomic(target: File, bytes: ByteArray) {
    val parent = target.parentFile
    if (parent != null && !parent.exists()) {
      parent.mkdirs()
    }
    val tmp = File(parent, "${target.name}.tmp")
    tmp.outputStream().use { out ->
      out.write(bytes)
      out.flush()
      try {
        out.fd.sync()
      } catch (_: Exception) {
      }
    }
    if (!tmp.renameTo(target)) {
      if (target.exists()) target.delete()
      if (!tmp.renameTo(target)) {
        tmp.copyTo(target, overwrite = true)
        tmp.delete()
      }
    }
  }

  private fun wipeFile(target: File) {
    try {
      if (target.exists() && target.isFile) {
        val len = target.length().coerceAtMost(32L * 1024L * 1024L)
        if (len > 0L) {
          val zeros = ByteArray(minOf(len, 65_536L).toInt())
          target.outputStream().use { out ->
            var remaining = len
            while (remaining > 0L) {
              val n = minOf(remaining, zeros.size.toLong()).toInt()
              out.write(zeros, 0, n)
              remaining -= n.toLong()
            }
          }
        }
        target.delete()
      }
      val tmp = File(target.parentFile, "${target.name}.tmp")
      if (tmp.exists()) tmp.delete()
    } catch (_: Exception) {
    }
  }

  override fun load(): OutboxSnapshot = synchronized(ioLock) {
    val metaSnap = if (file.exists() && file.isFile) {
      try {
        val plain = cipher.decrypt(file.readBytes())
        if (plain != null) {
          val raw = String(plain, Charsets.UTF_8)
          java.util.Arrays.fill(plain, 0.toByte())
          json.decodeFromString<OutboxSnapshot>(raw)
        } else {
          OutboxSnapshot()
        }
      } catch (_: Exception) {
        OutboxSnapshot()
      }
    } else {
      OutboxSnapshot()
    }

    val hydratedUploads = metaSnap.uploads.mapNotNull { up ->
      if (up.chunks.isNotEmpty()) {
        up
      } else {
        try {
          val pf = payloadFile(up.uploadId)
          if (!pf.exists()) return@mapNotNull null
          val pb = cipher.decrypt(pf.readBytes()) ?: return@mapNotNull null
          val pRaw = String(pb, Charsets.UTF_8)
          java.util.Arrays.fill(pb, 0.toByte())
          val payload = json.decodeFromString<UploadPayloadBlob>(pRaw)
          up.copy(chunks = payload.chunks, manifest = payload.manifest)
        } catch (_: Exception) {
          null
        }
      }
    }

    // Read cached sealed blocks from the dedicated sidecar file, migrating legacy inline cache if present.
    val separateCache: List<CachedSealedBlock> = if (cacheFile.exists() && cacheFile.isFile) {
      try {
        val plain = cipher.decrypt(cacheFile.readBytes())
        if (plain != null) {
          val raw = String(plain, Charsets.UTF_8)
          java.util.Arrays.fill(plain, 0.toByte())
          json.decodeFromString<List<CachedSealedBlock>>(raw)
        } else {
          emptyList()
        }
      } catch (_: Exception) {
        emptyList()
      }
    } else {
      emptyList()
    }
    val mergedCache = if (metaSnap.cachedBlocks.isNotEmpty()) {
      val byKey = LinkedHashMap<String, CachedSealedBlock>()
      for (b in metaSnap.cachedBlocks) byKey["${b.roomFp}:${b.innerHash}"] = b
      for (b in separateCache) byKey["${b.roomFp}:${b.innerHash}"] = b
      byKey.values.toList()
    } else {
      separateCache
    }

    return metaSnap.copy(uploads = hydratedUploads, cachedBlocks = mergedCache)
  }

  override fun save(snapshot: OutboxSnapshot) = synchronized(ioLock) {
    saveOutboxLocked(snapshot.envelopes, snapshot.uploads)
    saveCacheLocked(snapshot.cachedBlocks)
  }

  override fun saveOutbox(
    envelopes: List<PendingEnvelopeRecord>,
    uploads: List<ResumableUploadRecord>,
  ) = synchronized(ioLock) {
    saveOutboxLocked(envelopes, uploads)
  }

  override fun saveCache(cachedBlocks: List<CachedSealedBlock>) = synchronized(ioLock) {
    saveCacheLocked(cachedBlocks)
  }

  private fun saveOutboxLocked(
    envelopes: List<PendingEnvelopeRecord>,
    uploads: List<ResumableUploadRecord>,
  ) {
    val activeUploadIds = HashSet<String>(uploads.size)
    // Write large sealed upload chunk blobs once per upload; checkpoint metadata stays tiny.
    val slimUploads = uploads.map { up ->
      activeUploadIds.add(up.uploadId)
      val pf = payloadFile(up.uploadId)
      if (up.chunks.isNotEmpty() && !pf.exists()) {
        val payloadPlain = json.encodeToString(
          UploadPayloadBlob(chunks = up.chunks, manifest = up.manifest),
        ).toByteArray(Charsets.UTF_8)
        val payloadEnc = try {
          cipher.encrypt(payloadPlain)
        } finally {
          java.util.Arrays.fill(payloadPlain, 0.toByte())
        }
        writeAtomic(pf, payloadEnc)
      }
      up.copy(chunks = emptyList())
    }
    // Clean up orphaned payload blob files for completed/cancelled/expired uploads.
    file.parentFile?.listFiles { _, name ->
      name.startsWith("openbit_up_") && name.endsWith(".enc")
    }?.forEach { pf ->
      val idPart = pf.name.removePrefix("openbit_up_").removeSuffix(".enc")
      if (activeUploadIds.none { it.replace(Regex("[^A-Za-z0-9_-]"), "").take(48).ifEmpty { "u" } == idPart }) {
        wipeFile(pf)
      }
    }

    val slimSnap = OutboxSnapshot(version = 2, envelopes = envelopes, uploads = slimUploads, cachedBlocks = emptyList())
    val plain = json.encodeToString(slimSnap).toByteArray(Charsets.UTF_8)
    val enc = try {
      cipher.encrypt(plain)
    } finally {
      java.util.Arrays.fill(plain, 0.toByte())
    }
    writeAtomic(file, enc)
  }

  private fun saveCacheLocked(cachedBlocks: List<CachedSealedBlock>) {
    if (cachedBlocks.isEmpty()) {
      if (cacheFile.exists()) wipeFile(cacheFile)
      return
    }
    val plain = json.encodeToString(cachedBlocks).toByteArray(Charsets.UTF_8)
    val enc = try {
      cipher.encrypt(plain)
    } finally {
      java.util.Arrays.fill(plain, 0.toByte())
    }
    writeAtomic(cacheFile, enc)
  }

  override fun clear() = synchronized(ioLock) {
    file.parentFile?.listFiles { _, name ->
      name.startsWith("openbit_up_") && (name.endsWith(".enc") || name.endsWith(".enc.tmp"))
    }?.forEach { wipeFile(it) }
    wipeFile(cacheFile)
    wipeFile(file)
    cipher.deleteKey()
  }
}

class InMemoryOutboxPersistence : OutboxPersistence {
  @Volatile private var snapshot = OutboxSnapshot()

  override fun load(): OutboxSnapshot = snapshot

  override fun save(snapshot: OutboxSnapshot) {
    this.snapshot = snapshot
  }

  override fun saveOutbox(envelopes: List<PendingEnvelopeRecord>, uploads: List<ResumableUploadRecord>) {
    snapshot = snapshot.copy(envelopes = envelopes, uploads = uploads)
  }

  override fun saveCache(cachedBlocks: List<CachedSealedBlock>) {
    snapshot = snapshot.copy(cachedBlocks = cachedBlocks)
  }

  override fun clear() {
    snapshot = OutboxSnapshot()
  }
}

/**
 * Thread-safe persistent outbox, delivery state machine, upload checkpoint store,
 * and encrypted block cache.
 */
class OutboxManager(
  private val persistence: OutboxPersistence,
  private val maxEnvelopes: Int = 250,
  private val maxSentRetained: Int = 100,
  private val maxUploads: Int = 4,
  private val maxCachedBlocksPerRoom: Int = 200,
  private val maxCachedRooms: Int = 6,
  autoLoad: Boolean = true,
) {
  companion object {
    const val MAX_AUTO_RETRIES = 6

    fun computeRetryBackoffMs(attempts: Int): Long {
      val shift = (attempts - 1).coerceIn(0, 4)
      return minOf(30_000L, 2_000L shl shift)
    }

    fun isPermanentFailureMessage(message: String): Boolean =
      Regex(
        "rejected event:|burn timer elapsed|expired|invalid|unauthorized|forbidden|\\bclose\\s+(1003|1007|1008|1009)\\b|too\\s+(big|large|long)|content.{0,20}(long|large)|exceed",
        RegexOption.IGNORE_CASE,
      ).containsMatchIn(message)

    fun createAndroidDefault(context: Context, autoLoad: Boolean = true): OutboxManager {
      val file = File(context.noBackupFilesDir ?: context.filesDir, "openbit_outbox.enc")
      return OutboxManager(
        persistence = EncryptedFileOutboxPersistence(file, AndroidKeystoreOutboxCipher()),
        autoLoad = autoLoad,
      )
    }
  }

  private val lock = Any()
  private val envelopes = LinkedHashMap<String, PendingEnvelopeRecord>()
  private val uploads = LinkedHashMap<String, ResumableUploadRecord>()
  private val cachedBlocks = LinkedHashMap<String, LinkedHashMap<String, CachedSealedBlock>>()

  init {
    if (autoLoad) {
      reloadAndRecover()
    }
  }

  fun reloadAndRecover(nowMs: Long = System.currentTimeMillis()) = synchronized(lock) {
    envelopes.clear()
    uploads.clear()
    cachedBlocks.clear()
    val snap = persistence.load()
    var outboxDirty = snap.version < 2 && snap.cachedBlocks.isNotEmpty()
    var cacheDirty = snap.version < 2 && snap.cachedBlocks.isNotEmpty()

    for (rec in snap.envelopes) {
      if (rec.expiresAtMs != null && nowMs >= rec.expiresAtMs) {
        outboxDirty = true
        continue
      }
      val recovered = when (rec.state) {
        DeliveryState.SENDING, DeliveryState.RETRYING -> {
          outboxDirty = true
          rec.copy(state = DeliveryState.PENDING, nextRetryAtMs = 0L)
        }
        else -> rec
      }
      envelopes[recovered.queueId] = recovered
    }

    for (up in snap.uploads) {
      if (up.expiresAtMs != null && nowMs >= up.expiresAtMs) {
        outboxDirty = true
        continue
      }
      if (up.phase == UploadPhase.COMPLETED || up.phase == UploadPhase.CANCELLED) {
        outboxDirty = true
        continue
      }
      val recovered = when (up.phase) {
        UploadPhase.PREPARING, UploadPhase.UPLOADING, UploadPhase.RETRYING, UploadPhase.FINALIZING -> {
          outboxDirty = true
          up.copy(phase = UploadPhase.PAUSED_OFFLINE, lastError = "Paused when app closed — ready to resume")
        }
        else -> up
      }
      uploads[recovered.uploadId] = recovered
    }

    for (blk in snap.cachedBlocks) {
      if (blk.expiresAtMs != null && nowMs >= blk.expiresAtMs) {
        cacheDirty = true
        continue
      }
      val roomMap = cachedBlocks.getOrPut(blk.roomFp) { LinkedHashMap() }
      roomMap[blk.innerHash] = blk
    }

    if (outboxDirty) {
      persistOutboxLocked()
    }
    if (cacheDirty) {
      persistCacheLocked()
    }
  }

  fun enqueueEnvelope(record: PendingEnvelopeRecord): PendingEnvelopeRecord = synchronized(lock) {
    // Idempotent dedup by clientSeq or innerHash within the same room.
    val existing = envelopes.values.firstOrNull {
      it.roomFp == record.roomFp && (it.clientSeq == record.clientSeq || it.innerHash == record.innerHash)
    }
    if (existing != null) return existing

    trimEnvelopesLocked()
    envelopes[record.queueId] = record
    persistLocked()
    record
  }

  fun updateEnvelope(
    queueId: String,
    transform: (PendingEnvelopeRecord) -> PendingEnvelopeRecord,
  ): PendingEnvelopeRecord? = synchronized(lock) {
    val cur = envelopes[queueId] ?: return null
    val next = transform(cur)
    envelopes[queueId] = next
    persistLocked()
    next
  }

  fun markSending(queueId: String, isRetry: Boolean = false): PendingEnvelopeRecord? =
    updateEnvelope(queueId) { cur ->
      cur.copy(
        state = if (isRetry || cur.attempts > 0) DeliveryState.RETRYING else DeliveryState.SENDING,
        attempts = cur.attempts + 1,
        lastError = null,
      )
    }

  fun markPendingOffline(queueId: String, reason: String): PendingEnvelopeRecord? =
    updateEnvelope(queueId) { cur ->
      cur.copy(
        state = DeliveryState.PENDING,
        nextRetryAtMs = 0L,
        lastError = reason,
      )
    }

  fun markSent(
    queueId: String,
    ackedRelays: List<String>,
    nowMs: Long = System.currentTimeMillis(),
  ): PendingEnvelopeRecord? = updateEnvelope(queueId) { cur ->
    if (cur.state == DeliveryState.DELIVERED) return@updateEnvelope cur
    cur.copy(
      state = DeliveryState.SENT,
      ackedRelays = ackedRelays,
      sentAtMs = nowMs,
      lastError = null,
      nextRetryAtMs = 0L,
    )
  }

  fun markDeliveredByPeerAck(
    roomFp: String,
    innerHashOrBlockId: String,
    nowMs: Long = System.currentTimeMillis(),
  ): Boolean = synchronized(lock) {
    val match = envelopes.values.firstOrNull {
      it.roomFp == roomFp && (it.innerHash == innerHashOrBlockId || it.blockId == innerHashOrBlockId)
    } ?: return false
    if (match.state == DeliveryState.DELIVERED) return false
    envelopes[match.queueId] = match.copy(
      state = DeliveryState.DELIVERED,
      deliveredAtMs = nowMs,
      lastError = null,
      nextRetryAtMs = 0L,
    )
    persistLocked()
    true
  }

  fun markFailedOrRetry(
    queueId: String,
    error: String,
    nowMs: Long = System.currentTimeMillis(),
    forcePermanent: Boolean = false,
  ): PendingEnvelopeRecord? = updateEnvelope(queueId) { cur ->
    val permanent = forcePermanent ||
      cur.attempts >= MAX_AUTO_RETRIES ||
      isPermanentFailureMessage(error)
    if (permanent) {
      cur.copy(
        state = DeliveryState.FAILED,
        lastError = error,
        nextRetryAtMs = 0L,
      )
    } else {
      cur.copy(
        state = DeliveryState.RETRYING,
        lastError = error,
        nextRetryAtMs = nowMs + computeRetryBackoffMs(cur.attempts),
      )
    }
  }

  fun resetRetryableForOnline(roomFp: String) = synchronized(lock) {
    var dirty = false
    for ((id, rec) in envelopes) {
      if (
        rec.roomFp == roomFp &&
        (rec.state == DeliveryState.PENDING || rec.state == DeliveryState.RETRYING) &&
        rec.nextRetryAtMs != 0L
      ) {
        envelopes[id] = rec.copy(nextRetryAtMs = 0L)
        dirty = true
      }
    }
    if (dirty) persistLocked()
  }

  fun resetForManualRetry(queueId: String): PendingEnvelopeRecord? = updateEnvelope(queueId) { cur ->
    if (cur.state == DeliveryState.SENT || cur.state == DeliveryState.DELIVERED) return@updateEnvelope cur
    cur.copy(
      state = DeliveryState.PENDING,
      attempts = 0,
      nextRetryAtMs = 0L,
      lastError = null,
    )
  }

  fun getEnvelope(queueId: String): PendingEnvelopeRecord? = synchronized(lock) {
    envelopes[queueId]
  }

  /**
   * Marks any unsent older-epoch envelopes as FAILED after a room epoch rotation so they
   * are never silently stranded as "Pending" forever and never leak stale-epoch ciphertext.
   */
  fun failStaleEpochItems(roomFp: String, currentEpoch: Int): Int = synchronized(lock) {
    var changed = 0
    for ((id, rec) in envelopes) {
      if (
        rec.roomFp == roomFp &&
        rec.epoch < currentEpoch &&
        (rec.state == DeliveryState.PENDING || rec.state == DeliveryState.RETRYING)
      ) {
        envelopes[id] = rec.copy(
          state = DeliveryState.FAILED,
          nextRetryAtMs = 0L,
          lastError = "Room key rotated to e$currentEpoch before sending (was e${rec.epoch}) — please re-send",
        )
        changed += 1
      }
    }
    for ((id, up) in uploads) {
      if (
        up.roomFp == roomFp &&
        up.epoch < currentEpoch &&
        up.phase != UploadPhase.COMPLETED &&
        up.phase != UploadPhase.CANCELLED &&
        up.phase != UploadPhase.FAILED
      ) {
        uploads[id] = up.copy(
          phase = UploadPhase.FAILED,
          lastError = "Room key rotated to e$currentEpoch before upload finished (was e${up.epoch}) — please re-send",
        )
        changed += 1
      }
    }
    if (changed > 0) persistOutboxLocked()
    changed
  }

  fun removeEnvelope(queueId: String): Boolean = synchronized(lock) {
    val removed = envelopes.remove(queueId) != null
    if (removed) persistOutboxLocked()
    removed
  }

  fun getEnvelopesForRoom(roomFp: String): List<PendingEnvelopeRecord> = synchronized(lock) {
    envelopes.values.filter { it.roomFp == roomFp }.sortedBy { it.createdAtMs }
  }

  fun getEligibleEnvelopes(roomFp: String, epoch: Int, nowMs: Long = System.currentTimeMillis()): List<PendingEnvelopeRecord> =
    synchronized(lock) {
      envelopes.values
        .filter { rec ->
          rec.roomFp == roomFp &&
            rec.epoch == epoch &&
            (rec.expiresAtMs == null || nowMs < rec.expiresAtMs) &&
            (rec.state == DeliveryState.PENDING || rec.state == DeliveryState.RETRYING) &&
            rec.nextRetryAtMs <= nowMs
        }
        .sortedBy { it.createdAtMs }
    }

  fun getPendingCountAllRooms(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
    envelopes.values.count {
      (it.expiresAtMs == null || nowMs < it.expiresAtMs) &&
        (it.state == DeliveryState.PENDING || it.state == DeliveryState.SENDING || it.state == DeliveryState.RETRYING || it.state == DeliveryState.FAILED)
    } + uploads.values.count {
      (it.expiresAtMs == null || nowMs < it.expiresAtMs) &&
        it.phase != UploadPhase.COMPLETED && it.phase != UploadPhase.CANCELLED
    }
  }

  fun saveUpload(record: ResumableUploadRecord) = synchronized(lock) {
    while (uploads.size >= maxUploads && !uploads.containsKey(record.uploadId)) {
      val oldestKey = uploads.keys.firstOrNull() ?: break
      uploads.remove(oldestKey)
    }
    uploads[record.uploadId] = record
    persistLocked()
  }

  fun markUploadChunkDone(
    uploadId: String,
    chunkIndex: Int,
    chunkPayloadBytes: Int,
  ): ResumableUploadRecord? = synchronized(lock) {
    val cur = uploads[uploadId] ?: return null
    if (cur.uploadedChunkIndices.contains(chunkIndex)) return cur
    val nextSet = cur.uploadedChunkIndices + chunkIndex
    val nextBytes = (cur.ackedBytes + chunkPayloadBytes).coerceAtMost(cur.totalBytes)
    val next = cur.copy(
      uploadedChunkIndices = nextSet,
      ackedBytes = nextBytes,
      lastError = null,
    )
    uploads[uploadId] = next
    persistLocked()
    next
  }

  fun updateUploadPhase(
    uploadId: String,
    phase: UploadPhase,
    error: String? = null,
    incrementAttempts: Boolean = false,
  ): ResumableUploadRecord? = synchronized(lock) {
    val cur = uploads[uploadId] ?: return null
    val next = cur.copy(
      phase = phase,
      lastError = error,
      attempts = if (incrementAttempts) cur.attempts + 1 else cur.attempts,
    )
    uploads[uploadId] = next
    persistLocked()
    next
  }

  fun removeUpload(uploadId: String): Boolean = synchronized(lock) {
    val removed = uploads.remove(uploadId) != null
    if (removed) persistLocked()
    removed
  }

  fun getUpload(uploadId: String): ResumableUploadRecord? = synchronized(lock) {
    uploads[uploadId]
  }

  fun getResumableUploadsForRoom(roomFp: String, nowMs: Long = System.currentTimeMillis()): List<ResumableUploadRecord> =
    synchronized(lock) {
      uploads.values
        .filter {
          it.roomFp == roomFp &&
            (it.expiresAtMs == null || nowMs < it.expiresAtMs) &&
            it.phase != UploadPhase.COMPLETED &&
            it.phase != UploadPhase.CANCELLED
        }
        .sortedBy { it.createdAtMs }
    }

  fun cacheSealedBlocks(
    roomFp: String,
    blocks: List<CachedSealedBlock>,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    synchronized(lock) {
      if (blocks.isEmpty()) return
      val roomMap = cachedBlocks.remove(roomFp) ?: LinkedHashMap()
      var changed = false
      for (blk in blocks) {
        if (blk.expiresAtMs != null && nowMs >= blk.expiresAtMs) continue
        if (blk.ciphertext.isEmpty() || blk.iv.isEmpty()) continue
        if (roomMap[blk.innerHash] != blk) {
          roomMap[blk.innerHash] = blk
          changed = true
        }
      }
      while (roomMap.size > maxCachedBlocksPerRoom) {
        val firstKey = roomMap.keys.firstOrNull() ?: break
        roomMap.remove(firstKey)
        changed = true
      }
      cachedBlocks[roomFp] = roomMap
      while (cachedBlocks.size > maxCachedRooms) {
        val oldestRoom = cachedBlocks.keys.firstOrNull() ?: break
        cachedBlocks.remove(oldestRoom)
        changed = true
      }
      if (changed) persistCacheLocked()
    }
  }

  fun loadCachedSealedBlocks(
    roomFp: String,
    nowMs: Long = System.currentTimeMillis(),
  ): List<CachedSealedBlock> = synchronized(lock) {
    val roomMap = cachedBlocks[roomFp] ?: return emptyList()
    val valid = ArrayList<CachedSealedBlock>(roomMap.size)
    val iter = roomMap.entries.iterator()
    var dirty = false
    while (iter.hasNext()) {
      val blk = iter.next().value
      if (blk.expiresAtMs != null && nowMs >= blk.expiresAtMs) {
        iter.remove()
        dirty = true
      } else {
        valid.add(blk)
      }
    }
    if (dirty) persistCacheLocked()
    valid
  }

  fun purgeExpired(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
    var outboxRemoved = 0
    var cacheRemoved = 0
    val envIter = envelopes.entries.iterator()
    while (envIter.hasNext()) {
      val exp = envIter.next().value.expiresAtMs
      if (exp != null && nowMs >= exp) {
        envIter.remove()
        outboxRemoved += 1
      }
    }
    val upIter = uploads.entries.iterator()
    while (upIter.hasNext()) {
      val exp = upIter.next().value.expiresAtMs
      if (exp != null && nowMs >= exp) {
        upIter.remove()
        outboxRemoved += 1
      }
    }
    for ((_, roomMap) in cachedBlocks) {
      val bIter = roomMap.entries.iterator()
      while (bIter.hasNext()) {
        val exp = bIter.next().value.expiresAtMs
        if (exp != null && nowMs >= exp) {
          bIter.remove()
          cacheRemoved += 1
        }
      }
    }
    if (outboxRemoved > 0) persistOutboxLocked()
    if (cacheRemoved > 0) persistCacheLocked()
    outboxRemoved + cacheRemoved
  }

  fun wipeAll() = synchronized(lock) {
    envelopes.clear()
    uploads.clear()
    cachedBlocks.clear()
    persistence.clear()
  }

  private fun trimEnvelopesLocked() {
    val sentIds = envelopes.values
      .filter { it.state == DeliveryState.SENT || it.state == DeliveryState.DELIVERED }
      .sortedBy { it.createdAtMs }
      .map { it.queueId }
    if (sentIds.size > maxSentRetained) {
      for (id in sentIds.take(sentIds.size - maxSentRetained)) {
        envelopes.remove(id)
      }
    }
    while (envelopes.size >= maxEnvelopes) {
      val removable = envelopes.values.firstOrNull {
        it.state == DeliveryState.SENT || it.state == DeliveryState.DELIVERED
      } ?: envelopes.values.firstOrNull() ?: break
      envelopes.remove(removable.queueId)
    }
  }

  private fun persistLocked() {
    persistOutboxLocked()
  }

  private fun persistOutboxLocked() {
    persistence.saveOutbox(
      envelopes = envelopes.values.toList(),
      uploads = uploads.values.toList(),
    )
  }

  private fun persistCacheLocked() {
    persistence.saveCache(cachedBlocks.values.flatMap { it.values })
  }
}
