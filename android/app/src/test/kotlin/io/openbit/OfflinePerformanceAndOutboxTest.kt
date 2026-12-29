package io.openbit

import io.openbit.crypto.CryptoEngine
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.MediaUploadSpeedTracker
import io.openbit.media.UploadProgressUiState
import io.openbit.net.BleMeshStatus
import io.openbit.net.ConnectivityClassifier
import io.openbit.net.ConnectivityStatus
import io.openbit.net.NetworkTransportType
import io.openbit.net.NostrMeshTransport
import io.openbit.net.OfflineException
import io.openbit.net.TorMode
import io.openbit.net.TorState
import io.openbit.net.TransportClient
import io.openbit.state.CachedSealedBlock
import io.openbit.state.DeliveryState
import io.openbit.state.EncryptedFileOutboxPersistence
import io.openbit.state.InMemoryOutboxPersistence
import io.openbit.state.OutboxCipher
import io.openbit.state.OutboxManager
import io.openbit.state.PendingEnvelopeRecord
import io.openbit.state.ResumableUploadRecord
import io.openbit.state.SealedUploadChunk
import io.openbit.state.UploadPhase
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class OfflinePerformanceAndOutboxTest {
  private class TestAesGcmOutboxCipher : OutboxCipher {
    private val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
    var deleteCalled = false

    override fun encrypt(plain: ByteArray): ByteArray {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
      val ct = cipher.doFinal(plain)
      return ByteBuffer.allocate(1 + iv.size + ct.size).put(iv.size.toByte()).put(iv).put(ct).array()
    }

    override fun decrypt(blob: ByteArray): ByteArray? {
      if (blob.size < 18) return null
      return try {
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.doFinal(ct)
      } catch (_: Exception) {
        null
      }
    }

    override fun deleteKey() {
      deleteCalled = true
      java.util.Arrays.fill(key, 0.toByte())
    }
  }

  @Test
  fun connectivityClassifierHandlesAllNetworkAndBluetoothStatesHonestly() {
    // 1. Online Wi-Fi validated
    val wifiOk = ConnectivityClassifier.classify(
      hasActiveNetwork = true,
      hasInternetCapability = true,
      isValidated = true,
      transport = NetworkTransportType.WIFI,
      bluetoothEnabled = false,
    )
    assertEquals(ConnectivityStatus.ONLINE, wifiOk.status)
    assertTrue(wifiOk.hasValidatedInternet)
    assertNull(
      ConnectivityClassifier.describeStatus(
        snapshot = wifiOk,
        bleMeshEnabled = false,
        bleStatus = BleMeshStatus.Disabled,
        torMode = TorMode.BUILTIN,
        torState = TorState.Ready("127.0.0.1", 9050),
        healthyRelays = 3,
        totalRelays = 6,
      ),
    )

    // 2. Online mobile data, temporary relay outage (Scenario F)
    val mobileOk = ConnectivityClassifier.classify(
      hasActiveNetwork = true,
      hasInternetCapability = true,
      isValidated = true,
      transport = NetworkTransportType.CELLULAR,
      bluetoothEnabled = false,
    )
    val relayDownMsg = ConnectivityClassifier.describeStatus(
      snapshot = mobileOk,
      bleMeshEnabled = false,
      bleStatus = BleMeshStatus.Disabled,
      torMode = TorMode.DIRECT,
      torState = TorState.Stopped,
      relaysUnreachable = true,
      healthyRelays = 0,
      totalRelays = 6,
    )
    assertTrue(relayDownMsg!!.contains("relays unreachable", ignoreCase = true))

    // 3. Connected to Wi-Fi with captive portal / no actual internet access
    val captive = ConnectivityClassifier.classify(
      hasActiveNetwork = true,
      hasInternetCapability = true,
      isValidated = false,
      transport = NetworkTransportType.WIFI,
      bluetoothEnabled = false,
    )
    assertEquals(ConnectivityStatus.NO_INTERNET_ACCESS, captive.status)
    assertFalse(captive.hasValidatedInternet)
    val captiveMsg = ConnectivityClassifier.describeStatus(
      captive, false, BleMeshStatus.Disabled, TorMode.BUILTIN, TorState.Stopped,
    )
    assertTrue(captiveMsg!!.contains("No internet access", ignoreCase = true))

    // 4. Internet OFF + Bluetooth ON + BLE Mesh OFF (Scenario C)
    val btOnlyOff = ConnectivityClassifier.classify(
      hasActiveNetwork = false,
      hasInternetCapability = false,
      isValidated = false,
      transport = NetworkTransportType.NONE,
      bluetoothEnabled = true,
    )
    assertEquals(ConnectivityStatus.OFFLINE, btOnlyOff.status)
    val btOffMsg = ConnectivityClassifier.describeStatus(
      btOnlyOff, false, BleMeshStatus.Disabled, TorMode.BUILTIN, TorState.Stopped,
    )
    assertTrue(btOffMsg!!.contains("Offline", ignoreCase = true))
    assertTrue(btOffMsg.contains("BLE Mesh is off", ignoreCase = true))

    // 5. Bluetooth PAN transport without validated internet still classifies OFFLINE
    val btPan = ConnectivityClassifier.classify(
      hasActiveNetwork = true,
      hasInternetCapability = false,
      isValidated = false,
      transport = NetworkTransportType.BLUETOOTH,
      bluetoothEnabled = true,
    )
    assertEquals(ConnectivityStatus.OFFLINE, btPan.status)
    val btPanMsg = ConnectivityClassifier.describeStatus(
      btPan, true, BleMeshStatus.Active(peerCount = 2, relayedCount = 1), TorMode.BUILTIN, TorState.Stopped,
    )
    assertTrue(btPanMsg!!.contains("2 nearby peers", ignoreCase = true))
    assertTrue(btPanMsg.contains("no internet", ignoreCase = true))

    // 6. Offline + BLE Mesh active with 0 peers reports 0 peers honestly
    val btZeroMsg = ConnectivityClassifier.describeStatus(
      btOnlyOff, true, BleMeshStatus.Active(peerCount = 0, relayedCount = 0), TorMode.BUILTIN, TorState.Stopped,
    )
    assertTrue(btZeroMsg!!.contains("0 nearby peers", ignoreCase = true))
  }

  @Test
  fun outboxQueueDedupStatesBackoffAndRestartRecovery() {
    val store = InMemoryOutboxPersistence()
    val mgr = OutboxManager(store)
    val roomA = "a".repeat(64)
    val roomB = "b".repeat(64)
    val now = System.currentTimeMillis()

    val payRec = PendingEnvelopeRecord(
      queueId = "q1",
      roomFp = roomA,
      epoch = 0,
      clientSeq = "seq_pay_1",
      innerHash = "ih_pay_1",
      blockId = "blk_pay_1",
      kind = "pay",
      ciphertext = "ct1",
      iv = "iv1",
      createdAtMs = now,
      expiresAtMs = now + 60_000L,
    )
    val inserted = mgr.enqueueEnvelope(payRec)
    assertEquals("q1", inserted.queueId)
    assertEquals(DeliveryState.PENDING, inserted.state)

    // Duplicate enqueue by same clientSeq or innerHash returns original record (no duplicate payment!)
    val dupSeq = mgr.enqueueEnvelope(payRec.copy(queueId = "q2", innerHash = "ih_other"))
    val dupHash = mgr.enqueueEnvelope(payRec.copy(queueId = "q3", clientSeq = "seq_other"))
    assertEquals("q1", dupSeq.queueId)
    assertEquals("q1", dupHash.queueId)
    assertEquals(1, mgr.getEnvelopesForRoom(roomA).size)
    assertEquals(0, mgr.getEnvelopesForRoom(roomB).size)

    // State transitions & exponential backoff
    val sending = mgr.markSending("q1")!!
    assertEquals(DeliveryState.SENDING, sending.state)
    assertEquals(1, sending.attempts)

    val retry1 = mgr.markFailedOrRetry("q1", "Socket timeout", nowMs = now)!!
    assertEquals(DeliveryState.RETRYING, retry1.state)
    assertEquals(now + 2_000L, retry1.nextRetryAtMs)
    assertEquals(0, mgr.getEligibleEnvelopes(roomA, 0, now + 1_000L).size)
    assertEquals(1, mgr.getEligibleEnvelopes(roomA, 0, now + 2_000L).size)

    assertEquals(4_000L, OutboxManager.computeRetryBackoffMs(2))
    assertEquals(8_000L, OutboxManager.computeRetryBackoffMs(3))
    assertEquals(16_000L, OutboxManager.computeRetryBackoffMs(4))
    assertEquals(30_000L, OutboxManager.computeRetryBackoffMs(5))
    assertEquals(30_000L, OutboxManager.computeRetryBackoffMs(9))

    // Simulate restart / device reboot while RETRYING -> recovered as PENDING with nextRetryAtMs = 0
    val mgrAfterRestart = OutboxManager(store)
    val recovered = mgrAfterRestart.getEnvelopesForRoom(roomA).single()
    assertEquals(DeliveryState.PENDING, recovered.state)
    assertEquals(0L, recovered.nextRetryAtMs)
    assertEquals(1, mgrAfterRestart.getEligibleEnvelopes(roomA, 0, now).size)

    // Sent vs Delivered distinction
    val sent = mgrAfterRestart.markSent("q1", listOf("wss://relay.damus.io"), nowMs = now + 5_000L)!!
    assertEquals(DeliveryState.SENT, sent.state)
    assertNull(sent.deliveredAtMs)
    assertTrue(mgrAfterRestart.markDeliveredByPeerAck(roomA, "blk_pay_1", nowMs = now + 6_000L))
    val delivered = mgrAfterRestart.getEnvelopesForRoom(roomA).single()
    assertEquals(DeliveryState.DELIVERED, delivered.state)
    assertNotNull(delivered.deliveredAtMs)

    // Permanent failure skips auto-retry and requires manual retry
    mgrAfterRestart.enqueueEnvelope(
      PendingEnvelopeRecord(
        queueId = "q_perm",
        roomFp = roomA,
        epoch = 0,
        clientSeq = "seq_perm",
        innerHash = "ih_perm",
        kind = "msg",
        ciphertext = "ct2",
        iv = "iv2",
        createdAtMs = now + 10L,
      ),
    )
    mgrAfterRestart.markSending("q_perm")
    val failed = mgrAfterRestart.markFailedOrRetry("q_perm", "Relay rejected event: blocked", nowMs = now)!!
    assertEquals(DeliveryState.FAILED, failed.state)
    assertEquals(0, mgrAfterRestart.getEligibleEnvelopes(roomA, 0, now + 999_999L).size)
    val reset = mgrAfterRestart.resetForManualRetry("q_perm")!!
    assertEquals(DeliveryState.PENDING, reset.state)
    assertEquals(0, reset.attempts)

    // Expiry purge removes burned/expired envelopes
    mgrAfterRestart.enqueueEnvelope(
      PendingEnvelopeRecord(
        queueId = "q_exp",
        roomFp = roomA,
        epoch = 0,
        clientSeq = "seq_exp",
        innerHash = "ih_exp",
        kind = "drop",
        ciphertext = "ct3",
        iv = "iv3",
        createdAtMs = now,
        expiresAtMs = now + 1_000L,
      ),
    )
    assertTrue(mgrAfterRestart.purgeExpired(now + 1_500L) >= 1)
    assertTrue(mgrAfterRestart.getEnvelopesForRoom(roomA).none { it.queueId == "q_exp" })
  }

  @Test
  fun encryptedFilePersistenceCheckpointsResumableUploadsAndWipesCleanly() {
    val tmpDir = Files.createTempDirectory("openbit-outbox-test").toFile()
    try {
      val mainFile = File(tmpDir, "openbit_outbox.enc")
      val cipher = TestAesGcmOutboxCipher()
      val persistence = EncryptedFileOutboxPersistence(mainFile, cipher)
      val mgr = OutboxManager(persistence)
      val roomFp = "c".repeat(64)
      val now = System.currentTimeMillis()

      val chunks = (0 until 3).map { idx ->
        SealedUploadChunk(
          idx = idx,
          ciphertext = "secret_ct_$idx",
          iv = "iv_$idx",
          innerHash = "ih_$idx",
          payloadBytes = 9_216,
          expiresAtMs = now + 3_600_000L,
        )
      }
      val manifest = SealedUploadChunk(
        idx = 3,
        ciphertext = "secret_manifest_ct",
        iv = "iv_m",
        innerHash = "ih_m",
        payloadBytes = 0,
        expiresAtMs = now + 3_600_000L,
      )
      mgr.saveUpload(
        ResumableUploadRecord(
          uploadId = "up_test123",
          roomFp = roomFp,
          epoch = 0,
          mediaId = "0123456789abcdef0123456789abcdef",
          label = "Photo",
          manifestKind = "image",
          totalBytes = 27_648,
          chunkSize = 9_216,
          totalChunks = 3,
          expiresAtMs = now + 3_600_000L,
          createdAtMs = now,
          phase = UploadPhase.UPLOADING,
          chunks = chunks,
          manifest = manifest,
        ),
      )

      // Verify data on disk is actually encrypted (no plaintext chunk strings present).
      val rawMain = String(mainFile.readBytes(), Charsets.ISO_8859_1)
      assertFalse(rawMain.contains("secret_ct_0"))
      val payloadFile = File(tmpDir, "openbit_up_up_test123.enc")
      assertTrue(payloadFile.exists())
      val rawPayload = String(payloadFile.readBytes(), Charsets.ISO_8859_1)
      assertFalse(rawPayload.contains("secret_ct_0"))

      // Checkpoint chunk 0 and chunk 1 complete
      mgr.markUploadChunkDone("up_test123", 0, 9_216)
      mgr.markUploadChunkDone("up_test123", 1, 9_216)

      // Simulate force-close & cold restart with fresh OutboxManager loading encrypted files
      val restarted = OutboxManager(EncryptedFileOutboxPersistence(mainFile, cipher))
      val resumed = restarted.getUpload("up_test123")
      assertNotNull(resumed)
      assertEquals(UploadPhase.PAUSED_OFFLINE, resumed!!.phase)
      assertEquals(setOf(0, 1), resumed.uploadedChunkIndices)
      assertEquals(18_432, resumed.ackedBytes)
      assertEquals(3, resumed.chunks.size)
      assertEquals("secret_ct_2", resumed.chunks[2].ciphertext)

      // Expired upload purged cleanly on restart recovery
      restarted.reloadAndRecover(nowMs = now + 4_000_000L)
      assertNull(restarted.getUpload("up_test123"))
      assertFalse(payloadFile.exists())

      // Cached encrypted blocks respect expiry and room scoping
      restarted.cacheSealedBlocks(
        roomFp,
        listOf(
          CachedSealedBlock(roomFp, "blk_live", "ct_live", "iv_live", now / 1000L, expiresAtMs = now + 60_000L),
          CachedSealedBlock(roomFp, "blk_dead", "ct_dead", "iv_dead", now / 1000L, expiresAtMs = now - 1L),
        ),
        nowMs = now,
      )
      val cached = restarted.loadCachedSealedBlocks(roomFp, nowMs = now)
      assertEquals(1, cached.size)
      assertEquals("blk_live", cached[0].innerHash)
      assertTrue(restarted.loadCachedSealedBlocks("d".repeat(64), nowMs = now).isEmpty())

      // Save another upload and verify removeUpload cleans up sibling payload blob file
      restarted.saveUpload(
        ResumableUploadRecord(
          uploadId = "up_rm",
          roomFp = roomFp,
          epoch = 0,
          mediaId = "fedcba9876543210fedcba9876543210",
          label = "Voice",
          manifestKind = "voice",
          totalBytes = 27_648,
          chunkSize = 9_216,
          totalChunks = 3,
          expiresAtMs = now + 3_600_000L,
          createdAtMs = now,
          phase = UploadPhase.PAUSED_OFFLINE,
          chunks = chunks,
          manifest = manifest,
        ),
      )
      val rmPayloadFile = File(tmpDir, "openbit_up_up_rm.enc")
      assertTrue(rmPayloadFile.exists())
      assertTrue(restarted.removeUpload("up_rm"))
      assertFalse(rmPayloadFile.exists())

      // wipeAll removes main encrypted store and triggers Keystore key deletion
      restarted.wipeAll()
      assertFalse(mainFile.exists())
      assertTrue(cipher.deleteCalled)
    } finally {
      tmpDir.deleteRecursively()
    }
  }

  @Test
  fun uploadPolicySpeedTrackerAndNeverReports100BeforeComplete() {
    assertEquals(1, MediaUploadPolicy.chooseChunkConcurrency(isTorMode = true, isCompactMode = true))
    assertEquals(1, MediaUploadPolicy.chooseChunkConcurrency(isTorMode = false, isCompactMode = true))
    assertEquals(2, MediaUploadPolicy.chooseChunkConcurrency(isTorMode = true, isCompactMode = false))
    assertEquals(3, MediaUploadPolicy.chooseChunkConcurrency(isTorMode = false, isCompactMode = false))

    val finalizing = UploadProgressUiState(
      label = "Photo",
      phase = UploadPhase.FINALIZING,
      uploadedChunks = 10,
      totalChunks = 10,
      uploadedBytes = 90_000,
      totalBytes = 90_000,
    )
    assertTrue(finalizing.fraction < 1.0f)
    assertEquals(1.0f, finalizing.copy(phase = UploadPhase.COMPLETED).fraction, 0.0001f)

    val tracker = MediaUploadSpeedTracker(windowMs = 5_000L)
    tracker.record(9_216L, nowMs = 1_000L)
    val bps = tracker.record(9_216L, nowMs = 2_000L)
    assertEquals(18_432L, bps)
    assertEquals("18.0 KB/s", MediaUploadPolicy.formatSpeed(bps))
    assertEquals("9.0 KB", MediaUploadPolicy.formatBytes(9_216))
  }

  @Test
  fun transportAndNostrMeshFailFastOfflineWithoutPoisoningRelayHealth() = runBlocking {
    val mesh = NostrMeshTransport(
      rawRelays = listOf("wss://relay.damus.io", "wss://nos.lol"),
      allowDirect = true,
      onlineCheck = { false },
    )
    val t0 = System.currentTimeMillis()
    var threwOfflineFetch = false
    try {
      mesh.fetchSealedBlocks(ByteArray(32) { 1 })
    } catch (_: OfflineException) {
      threwOfflineFetch = true
    }
    var threwOfflinePub = false
    try {
      mesh.publishSealedBlock("ct", "iv", ByteArray(32) { 1 })
    } catch (_: OfflineException) {
      threwOfflinePub = true
    }
    val elapsed = System.currentTimeMillis() - t0
    assertTrue(threwOfflineFetch)
    assertTrue(threwOfflinePub)
    assertTrue("Expected fast offline abort (<500ms), took ${elapsed}ms", elapsed < 500L)
    assertEquals(2, mesh.health.healthyCount(mesh.relays))
    mesh.close()

    val client = TransportClient(
      relayUrl = "https://relay.example.invalid",
      allowDirect = true,
      onlineCheck = { false },
    )
    var threwHttpOffline = false
    try {
      client.httpRequest("https://relay.example.invalid/rpc/probe_gate")
    } catch (_: OfflineException) {
      threwHttpOffline = true
    }
    assertTrue(threwHttpOffline)
    client.close()
  }

  @Test
  fun reusedDigestPowHelpersProduceValidCommitments() {
    val (ts, nonce) = CryptoEngine.mineGatePow("join_room", "ab".repeat(32), tsSec = 1_767_000_000L, difficulty = 2)
    assertEquals(1_767_000_000L, ts)
    val gateHash = CryptoEngine.sha256Hex("openbit:pow:v1|join_room|${"ab".repeat(32)}|$ts|$nonce")
    assertTrue(gateHash.startsWith("00"))

    val commit = CryptoEngine.mineClientCommitment("test_seed_123", difficulty = 2)
    val expected = CryptoEngine.sha256Hex("test_seed_123|${commit.nonce}")
    assertEquals(expected, commit.hash)
    assertTrue(commit.hash.startsWith("00"))
  }

  @Test
  fun sidecarCacheSeparationEpochRotationFailAndLanDetectionWork() {
    // 1. Outbox state mutations must NOT rewrite cached sealed blocks.
    var outboxSaves = 0
    var cacheSaves = 0
    val backing = InMemoryOutboxPersistence()
    val tracking = object : io.openbit.state.OutboxPersistence {
      override fun load() = backing.load()
      override fun save(snapshot: io.openbit.state.OutboxSnapshot) = backing.save(snapshot)
      override fun saveOutbox(envelopes: List<PendingEnvelopeRecord>, uploads: List<ResumableUploadRecord>) {
        outboxSaves += 1
        backing.saveOutbox(envelopes, uploads)
      }
      override fun saveCache(cachedBlocks: List<CachedSealedBlock>) {
        cacheSaves += 1
        backing.saveCache(cachedBlocks)
      }
      override fun clear() = backing.clear()
    }
    val mgr = OutboxManager(tracking)
    val room = "e".repeat(64)
    val now = System.currentTimeMillis()
    mgr.cacheSealedBlocks(room, listOf(CachedSealedBlock(room, "h1", "ct1", "iv1", now / 1000L)), nowMs = now)
    assertEquals(1, cacheSaves)
    assertEquals(0, outboxSaves)

    mgr.enqueueEnvelope(
      PendingEnvelopeRecord(
        queueId = "qe0",
        roomFp = room,
        epoch = 0,
        clientSeq = "seq_e0",
        innerHash = "ih_e0",
        kind = "msg",
        ciphertext = "ct_e0",
        iv = "iv_e0",
        createdAtMs = now,
      ),
    )
    mgr.markSending("qe0")
    mgr.markFailedOrRetry("qe0", "timeout", nowMs = now)
    assertEquals(1, cacheSaves)
    assertEquals(3, outboxSaves)

    // 2. Old-epoch pending envelope and paused upload fail cleanly on epoch rotation.
    mgr.saveUpload(
      ResumableUploadRecord(
        uploadId = "up_e0",
        roomFp = room,
        epoch = 0,
        mediaId = "11223344556677881122334455667788",
        label = "Photo",
        manifestKind = "image",
        totalBytes = 100,
        chunkSize = 100,
        totalChunks = 1,
        createdAtMs = now,
        phase = UploadPhase.PAUSED_OFFLINE,
        manifest = SealedUploadChunk(1, "ctm", "ivm", "ihm", 0),
      ),
    )
    assertEquals(2, mgr.failStaleEpochItems(room, currentEpoch = 1))
    val failedEnv = mgr.getEnvelope("qe0")!!
    assertEquals(DeliveryState.FAILED, failedEnv.state)
    assertTrue(failedEnv.lastError!!.contains("rotated to e1"))
    val failedUp = mgr.getUpload("up_e0")!!
    assertEquals(UploadPhase.FAILED, failedUp.phase)
    assertTrue(failedUp.lastError!!.contains("rotated to e1"))
    assertEquals(1, cacheSaves)

    // 3. Legacy encrypted sidecar file creation & wipeAll cleanup.
    val tmpDir = Files.createTempDirectory("openbit-cache-sidecar").toFile()
    try {
      val mainFile = File(tmpDir, "openbit_outbox.enc")
      val cacheFile = File(tmpDir, "openbit_cache.enc")
      val cipher = TestAesGcmOutboxCipher()
      val fileMgr = OutboxManager(EncryptedFileOutboxPersistence(mainFile, cipher))
      fileMgr.cacheSealedBlocks(room, listOf(CachedSealedBlock(room, "hc", "secret_cached_ct", "ivc", now / 1000L)), nowMs = now)
      assertTrue(cacheFile.exists())
      assertFalse(String(cacheFile.readBytes(), Charsets.ISO_8859_1).contains("secret_cached_ct"))
      val reloaded = OutboxManager(EncryptedFileOutboxPersistence(mainFile, cipher))
      assertEquals(1, reloaded.loadCachedSealedBlocks(room, nowMs = now).size)
      // 3b. Legacy v1 inline cachedBlocks migrates cleanly into openbit_cache.enc
      cacheFile.delete()
      val v1Json = kotlinx.serialization.json.Json.encodeToString(
        io.openbit.state.OutboxSnapshot.serializer(),
        io.openbit.state.OutboxSnapshot(
          version = 1,
          cachedBlocks = listOf(CachedSealedBlock(room, "h_v1", "secret_v1_ct", "iv_v1", now / 1000L)),
        ),
      ).toByteArray(Charsets.UTF_8)
      mainFile.writeBytes(cipher.encrypt(v1Json))
      assertFalse(cacheFile.exists())
      val migrated = OutboxManager(EncryptedFileOutboxPersistence(mainFile, cipher))
      assertTrue(cacheFile.exists())
      assertEquals(1, migrated.loadCachedSealedBlocks(room, nowMs = now).size)
      assertEquals("h_v1", migrated.loadCachedSealedBlocks(room, nowMs = now)[0].innerHash)
      // Verify legacy inline cache was stripped from openbit_outbox.enc on migration.
      val rawMigratedMain = String(cipher.decrypt(mainFile.readBytes())!!, Charsets.UTF_8)
      assertFalse(rawMigratedMain.contains("secret_v1_ct"))

      migrated.wipeAll()
      assertFalse(cacheFile.exists())
      assertFalse(mainFile.exists())
      assertTrue(cipher.deleteCalled)
    } finally {
      tmpDir.deleteRecursively()
    }

    // 4. Rate-limit detection & private LAN helper checks.
    assertTrue(MediaUploadPolicy.isRateLimitError("Relay rejected event: rate-limited (429)"))
    assertTrue(MediaUploadPolicy.isRateLimitError("too many events, slow down"))
    assertFalse(MediaUploadPolicy.isRateLimitError("payload too large"))
    assertTrue(TransportClient.isPrivateLanUrl("http://192.168.1.42:8787"))
    assertTrue(TransportClient.isPrivateLanUrl("http://10.0.0.5:8787"))
    assertTrue(TransportClient.isPrivateLanUrl("http://172.16.4.1:8787"))
    assertTrue(TransportClient.isPrivateLanUrl("http://relay.local:8787"))
    assertFalse(TransportClient.isPrivateLanUrl("https://relay.damus.io"))
    assertFalse(TransportClient.isPrivateLanUrl("http://172.32.0.1:8787"))
  }
}
