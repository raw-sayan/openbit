package io.openbit

import io.openbit.crypto.CryptoEngine
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.MediaUploadSpeedTracker
import io.openbit.media.UploadProgressUiState
import io.openbit.net.BleMeshStatus
import io.openbit.net.ConnectivityClassifier
import io.openbit.net.ConnectivityStatus
import io.openbit.net.FetchQuorumPolicy
import io.openbit.net.LiveRelayMessageParser
import io.openbit.net.NetworkTransportType
import io.openbit.net.NostrMeshProtocol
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

  @Test
  fun defaultRelaysTorTimeoutParityQuorumPolicyAndLiveParserWork() {
    // 1. Dead relay removed while preserving >= 5 clearnet + .onion & fanout coverage.
    assertFalse(NostrMeshProtocol.DEFAULT_NOSTR_RELAYS.any { it.contains("nostr.mom", ignoreCase = true) })
    assertTrue(NostrMeshProtocol.DEFAULT_FANOUT >= NostrMeshProtocol.DEFAULT_NOSTR_RELAYS.size)
    val directPool = NostrMeshProtocol.normalizeRelayPool(null, hasProxy = false)
    assertTrue(directPool.none { NostrMeshProtocol.isOnionUrl(it) })
    assertTrue(directPool.size >= 5)

    // 2. Tor fetch timeout parity (>= publish timeout over proxy).
    val torFetchMs = NostrMeshProtocol.computeFetchTimeoutMs(8_000L, hasProxy = true)
    val torPubMs = NostrMeshProtocol.computePublishTimeoutMs(8_000L, hasProxy = true)
    assertEquals(18_000L, torFetchMs)
    assertEquals(18_000L, torPubMs)
    assertTrue(torFetchMs >= torPubMs)
    assertEquals(8_000L, NostrMeshProtocol.computeFetchTimeoutMs(8_000L, hasProxy = false))

    // 3. Adaptive replication quorum for media chunks/manifests.
    assertEquals(3, NostrMeshProtocol.computeEffectiveMinAcks(2, targetCount = 5, healthyCount = 5, minAcksOverride = 3))
    assertEquals(3, NostrMeshProtocol.computeEffectiveMinAcks(2, targetCount = 5, healthyCount = 4, minAcksOverride = 3))
    assertEquals(2, NostrMeshProtocol.computeEffectiveMinAcks(2, targetCount = 5, healthyCount = 3, minAcksOverride = 3))
    assertEquals(2, NostrMeshProtocol.computeEffectiveMinAcks(2, targetCount = 5, healthyCount = 2, minAcksOverride = 3))
    assertEquals(1, NostrMeshProtocol.computeEffectiveMinAcks(2, targetCount = 1, healthyCount = 1, minAcksOverride = 3))

    // 4. Bounded quorum fetch window stops tail blocking on dead relays while recovery waits for all.
    assertEquals(
      0L,
      FetchQuorumPolicy.remainingWaitMs(
        targetCount = 5,
        completedCount = 5,
        healthyCount = 2,
        quorumTarget = 2,
        firstSuccessAtMs = 1_000L,
        quorumReachedAtMs = 1_200L,
        nowMs = 1_200L,
        graceMs = 1_500L,
        singleRelayGraceMs = 3_000L,
        maxWaitMs = 20_000L,
        startedAtMs = 0L,
        waitForAll = false,
      ),
    )
    assertEquals(
      1_500L,
      FetchQuorumPolicy.remainingWaitMs(
        targetCount = 5,
        completedCount = 2,
        healthyCount = 2,
        quorumTarget = 2,
        firstSuccessAtMs = 500L,
        quorumReachedAtMs = 1_000L,
        nowMs = 1_000L,
        graceMs = 1_500L,
        singleRelayGraceMs = 3_000L,
        maxWaitMs = 20_000L,
        startedAtMs = 0L,
        waitForAll = false,
      ),
    )
    assertEquals(
      0L,
      FetchQuorumPolicy.remainingWaitMs(
        targetCount = 5,
        completedCount = 2,
        healthyCount = 2,
        quorumTarget = 2,
        firstSuccessAtMs = 500L,
        quorumReachedAtMs = 1_000L,
        nowMs = 2_500L,
        graceMs = 1_500L,
        singleRelayGraceMs = 3_000L,
        maxWaitMs = 20_000L,
        startedAtMs = 0L,
        waitForAll = false,
      ),
    )
    assertEquals(
      2_500L,
      FetchQuorumPolicy.remainingWaitMs(
        targetCount = 5,
        completedCount = 1,
        healthyCount = 1,
        quorumTarget = 2,
        firstSuccessAtMs = 1_000L,
        quorumReachedAtMs = null,
        nowMs = 1_500L,
        graceMs = 1_500L,
        singleRelayGraceMs = 3_000L,
        maxWaitMs = 20_000L,
        startedAtMs = 0L,
        waitForAll = false,
      ),
    )
    assertEquals(
      17_500L,
      FetchQuorumPolicy.remainingWaitMs(
        targetCount = 5,
        completedCount = 2,
        healthyCount = 2,
        quorumTarget = 2,
        firstSuccessAtMs = 500L,
        quorumReachedAtMs = 1_000L,
        nowMs = 2_500L,
        graceMs = 1_500L,
        singleRelayGraceMs = 3_000L,
        maxWaitMs = 20_000L,
        startedAtMs = 0L,
        waitForAll = true,
      ),
    )

    // 5. Reconnect exponential backoff caps cleanly at 30s.
    assertEquals(1_500L, NostrMeshProtocol.computeLiveReconnectBackoffMs(1))
    assertEquals(3_000L, NostrMeshProtocol.computeLiveReconnectBackoffMs(2))
    assertEquals(6_000L, NostrMeshProtocol.computeLiveReconnectBackoffMs(3))
    assertEquals(24_000L, NostrMeshProtocol.computeLiveReconnectBackoffMs(5))
    assertEquals(30_000L, NostrMeshProtocol.computeLiveReconnectBackoffMs(10))

    // 6. Live relay message envelope parser handles EVENT, EOSE, CLOSED, OK, NOTICE, and junk.
    val parserJson = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
    val evFrame = LiveRelayMessageParser.parse("""["EVENT","live_abc",{"id":"123","kind":4004}]""", parserJson)
    assertNotNull(evFrame)
    assertEquals("EVENT", evFrame!!.type)
    assertEquals("live_abc", evFrame.subId)
    assertNotNull(evFrame.event)

    val eoseFrame = LiveRelayMessageParser.parse("""["EOSE","live_abc"]""", parserJson)
    assertEquals("EOSE", eoseFrame?.type)
    assertEquals("live_abc", eoseFrame?.subId)

    val closedFrame = LiveRelayMessageParser.parse("""["CLOSED","live_abc","rate-limited"]""", parserJson)
    assertEquals("CLOSED", closedFrame?.type)
    assertEquals("rate-limited", closedFrame?.reason)

    val okFrame = LiveRelayMessageParser.parse("""["OK","ABCDEF",false,"too big"]""", parserJson)
    assertEquals("OK", okFrame?.type)
    assertEquals("abcdef", okFrame?.eventId)
    assertEquals(false, okFrame?.accepted)
    assertEquals("too big", okFrame?.reason)

    val noticeFrame = LiveRelayMessageParser.parse("""["NOTICE","slow\n\tdown"]""", parserJson)
    assertEquals("NOTICE", noticeFrame?.type)
    assertEquals("slow down", noticeFrame?.reason)

    assertNull(LiveRelayMessageParser.parse("not json", parserJson))
    assertNull(LiveRelayMessageParser.parse("{}", parserJson))
    assertNull(LiveRelayMessageParser.parse("""["EVENT","sub_only"]""", parserJson))
  }

  @Test
  fun liveQuorumFetchSkipsHangingRelayAndSubscribeLiveHandlesEoseClosedAndPing() = runBlocking {
    val wsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    fun performWsHandshake(sock: java.net.Socket): Pair<java.io.BufferedInputStream, java.io.OutputStream> {
      val inp = java.io.BufferedInputStream(sock.getInputStream())
      val out = sock.getOutputStream()
      val headerBuf = java.io.ByteArrayOutputStream()
      var h0 = -1; var h1 = -1; var h2 = -1
      while (headerBuf.size() < 8192) {
        val b = inp.read()
        if (b == -1) throw java.io.EOFException("EOF in handshake")
        headerBuf.write(b)
        if (h0 == '\r'.code && h1 == '\n'.code && h2 == '\r'.code && b == '\n'.code) break
        h0 = h1; h1 = h2; h2 = b
      }
      val key = String(headerBuf.toByteArray(), Charsets.ISO_8859_1)
        .split("\r\n")
        .first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }
        .substringAfter(':')
        .trim()
      val accept = java.util.Base64.getEncoder().encodeToString(
        java.security.MessageDigest.getInstance("SHA-1")
          .digest((key + wsGuid).toByteArray(Charsets.US_ASCII)),
      )
      out.write(
        ("HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(Charsets.ISO_8859_1),
      )
      out.flush()
      return inp to out
    }

    fun readClientFrame(inp: java.io.InputStream): Pair<Int, String>? {
      val b0 = inp.read()
      if (b0 == -1) return null
      val b1 = inp.read()
      if (b1 == -1) return null
      val opcode = b0 and 0x0F
      val masked = (b1 and 0x80) != 0
      var len = (b1 and 0x7F).toLong()
      if (len == 126L) {
        val e0 = inp.read(); val e1 = inp.read()
        if (e0 == -1 || e1 == -1) return null
        len = (((e0 and 0xFF) shl 8) or (e1 and 0xFF)).toLong()
      }
      val mask = if (masked) ByteArray(4).also { arr ->
        var off = 0
        while (off < 4) { val r = inp.read(arr, off, 4 - off); if (r == -1) return null; off += r }
      } else ByteArray(0)
      val data = ByteArray(len.toInt())
      var off = 0
      while (off < data.size) { val r = inp.read(data, off, data.size - off); if (r == -1) return null; off += r }
      if (masked) for (i in data.indices) data[i] = (data[i].toInt() xor mask[i and 3].toInt()).toByte()
      return opcode to String(data, Charsets.UTF_8)
    }

    fun writeServerText(out: java.io.OutputStream, text: String) {
      val bytes = text.toByteArray(Charsets.UTF_8)
      synchronized(out) {
        out.write(0x81)
        if (bytes.size < 126) {
          out.write(bytes.size)
        } else {
          out.write(126)
          out.write((bytes.size ushr 8) and 0xFF)
          out.write(bytes.size and 0xFF)
        }
        out.write(bytes)
        out.flush()
      }
    }

    fun startRelayServer(mode: String, pingReceived: java.util.concurrent.atomic.AtomicBoolean): java.net.ServerSocket {
      val ss = java.net.ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))
      val parserJson = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
      Thread {
        while (!ss.isClosed) {
          val sock = try { ss.accept() } catch (_: Exception) { break }
          Thread {
            try {
              sock.soTimeout = 15_000
              val (inp, out) = performWsHandshake(sock)
              while (!sock.isClosed && !ss.isClosed) {
                val frame = readClientFrame(inp) ?: break
                val (opcode, text) = frame
                when (opcode) {
                  0x8 -> break
                  0x9 -> {
                    pingReceived.set(true)
                    synchronized(out) { out.write(byteArrayOf(0x8A.toByte(), 0x00)); out.flush() }
                  }
                  0x1 -> {
                    val arr = try {
                      parserJson.parseToJsonElement(text) as? kotlinx.serialization.json.JsonArray ?: continue
                    } catch (_: Exception) {
                      continue
                    }
                    val type = (arr.getOrNull(0) as? kotlinx.serialization.json.JsonPrimitive)?.content ?: continue
                    val subId = (arr.getOrNull(1) as? kotlinx.serialization.json.JsonPrimitive)?.content
                    if (type == "REQ" && subId != null) {
                      when (mode) {
                        "eose" -> writeServerText(out, """["EOSE","$subId"]""")
                        "closed" -> writeServerText(out, """["CLOSED","$subId","rate-limited"]""")
                        "hang" -> Thread.sleep(15_000L)
                      }
                    }
                  }
                }
              }
            } catch (_: Exception) {
            } finally {
              runCatching { sock.close() }
            }
          }.apply { isDaemon = true; start() }
        }
      }.apply { isDaemon = true; start() }
      return ss
    }

    val pingFast = java.util.concurrent.atomic.AtomicBoolean(false)
    val pingClosed = java.util.concurrent.atomic.AtomicBoolean(false)
    val fast1 = startRelayServer("eose", pingFast)
    val fast2 = startRelayServer("eose", java.util.concurrent.atomic.AtomicBoolean(false))
    val hanging = startRelayServer("hang", java.util.concurrent.atomic.AtomicBoolean(false))
    val closedRelay = startRelayServer("closed", pingClosed)

    val tagKey = ByteArray(32) { (it + 1).toByte() }
    val transport = NostrMeshTransport(
      rawRelays = listOf(
        "ws://127.0.0.1:${fast1.localPort}",
        "ws://127.0.0.1:${fast2.localPort}",
        "ws://127.0.0.1:${hanging.localPort}",
      ),
      allowDirect = true,
      minAcks = 2,
      opTimeoutMs = 10_000L,
    )
    try {
      // 1. Bounded quorum fetch returns early (~1.5s grace) instead of waiting 10s+ for hanging relay.
      val t0 = System.currentTimeMillis()
      val res = transport.fetchSealedBlocks(tagKeyBytes = tagKey, sinceSec = 0L)
      val elapsed = System.currentTimeMillis() - t0
      assertEquals(2, res.healthyRelays)
      assertEquals(3, res.queriedRelays)
      assertTrue("Expected bounded quorum fetch < 5000ms, got ${elapsed}ms", elapsed < 5_000L)
    } finally {
      transport.close()
    }

    // 2. subscribeLive ignores CLOSED (never marks connected) and marks connected on EOSE + sends Ping while idle.
    val liveTransport = NostrMeshTransport(
      rawRelays = listOf(
        "ws://127.0.0.1:${fast1.localPort}",
        "ws://127.0.0.1:${closedRelay.localPort}",
      ),
      allowDirect = true,
      minAcks = 1,
      opTimeoutMs = 5_000L,
    )
    val maxConnected = java.util.concurrent.atomic.AtomicInteger(0)
    val everTwoConnected = java.util.concurrent.atomic.AtomicBoolean(false)
    val sub = liveTransport.subscribeLive(
      tagKeyBytes = tagKey,
      sinceSec = 0L,
      onBlock = {},
      onStatus = { st ->
        maxConnected.updateAndGet { prev -> maxOf(prev, st.connectedRelays) }
        if (st.connectedRelays >= 2) everTwoConnected.set(true)
      },
    )
    try {
      val waitStart = System.currentTimeMillis()
      while (System.currentTimeMillis() - waitStart < 10_500L && (!pingFast.get() || maxConnected.get() < 1)) {
        Thread.sleep(100L)
      }
      assertEquals(1, maxConnected.get())
      assertFalse("CLOSED relay must not be counted as connected", everTwoConnected.get())
      assertTrue("Expected RFC 6455 Ping frame within 10.5s idle window", pingFast.get())
    } finally {
      sub.close()
      liveTransport.close()
      runCatching { fast1.close() }
      runCatching { fast2.close() }
      runCatching { hanging.close() }
      runCatching { closedRelay.close() }
    }
  }
}
