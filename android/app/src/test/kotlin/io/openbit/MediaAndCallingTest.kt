package io.openbit

import io.openbit.crypto.CryptoEngine
import io.openbit.media.MediaAssembler
import io.openbit.media.MediaFetchPhase
import io.openbit.media.MediaFetchStateTracker
import io.openbit.media.MediaReassemblyResult
import io.openbit.media.MediaTempCache
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.VoiceWaveform
import io.openbit.state.MediaAssemblyEntry
import io.openbit.state.MediaChunkRef
import io.openbit.state.MediaManifestInfo
import io.openbit.net.AudioMixer
import io.openbit.net.BleGossipEngine
import io.openbit.net.BleMeshProtocol
import io.openbit.net.CallCryptoSession
import io.openbit.net.CallEndpointBox
import io.openbit.net.CallEndpointCrypto
import io.openbit.net.CallFrameType
import io.openbit.net.CallNetworkUtils
import io.openbit.net.CallParticipantState
import io.openbit.net.CallParticipantUi
import io.openbit.net.CallRules
import io.openbit.net.CallSignalValidator
import io.openbit.net.ImaAdpcmCodec
import io.openbit.net.ParticipantRosterCodec
import io.openbit.net.PeerDeclineMuter
import io.openbit.net.ReplayWindow
import io.openbit.state.BoundedLruSet
import io.openbit.state.CallSignalEvent
import io.openbit.state.ChainEngine
import io.openbit.state.ClientRateLimiter
import io.openbit.state.DecodedBlock
import io.openbit.state.PayloadV4
import io.openbit.state.RateLimitResult
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import kotlin.concurrent.thread
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

class MediaAndCallingTest {

  @Test
  fun mediaChunkPreparationReassemblySpoofRejectionAndBurnIsolation() {
    val roomFp = CryptoEngine.sha256Hex("room-media-test")
    val sender = CryptoEngine.createIdentity()
    val attacker = CryptoEngine.createIdentity()
    val payload = ByteArray(25_000) { ((it * 31) and 0xFF).toByte() }

    val prepared = MediaAssembler.prepareEncryptedChunks(
      rawBytes = payload,
      roomFp = roomFp,
      maxBytes = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
    )
    assertEquals(3, prepared.chunks.size)
    assertEquals(payload.size, prepared.totalBytes)

    // Reverse chunk order + inject attacker spoofed chunk 0 with same mediaId
    val blocks = ArrayList<DecodedBlock>()
    blocks.add(
      DecodedBlock(
        id = "atk_chunk_0",
        height = 1L,
        alias = "evil",
        pubFp = attacker.pubFp,
        kind = "media_chunk",
        text = "",
        meta = buildJsonObject {
          put("mediaId", JsonPrimitive(prepared.mediaId))
          put("idx", JsonPrimitive(0))
          put("total", JsonPrimitive(prepared.chunks.size))
          put("iv", JsonPrimitive(CryptoEngine.b64(ByteArray(12))))
          put("ct", JsonPrimitive(CryptoEngine.b64(ByteArray(64))))
          put("sha256", JsonPrimitive("f".repeat(64)))
        },
        hash = "ha0",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = true,
      ),
    )

    for (i in prepared.chunks.indices.reversed()) {
      val box = prepared.chunks[i]
      blocks.add(
        DecodedBlock(
          id = "chunk_$i",
          height = (i + 2).toLong(),
          alias = "alice",
          pubFp = sender.pubFp,
          kind = "media_chunk",
          text = "",
          meta = buildJsonObject {
            put("mediaId", JsonPrimitive(prepared.mediaId))
            put("idx", JsonPrimitive(i))
            put("total", JsonPrimitive(prepared.chunks.size))
            put("iv", JsonPrimitive(box.iv))
            put("ct", JsonPrimitive(box.ct))
            put("sha256", JsonPrimitive(box.cipherSha256))
          },
          hash = "hc$i",
          prevHash = "ha0",
          nonce = 1L,
          createdAt = "2026-01-01T00:00:01Z",
          mine = true,
          sigValid = true,
        ),
      )
    }

    val manifestBlock = DecodedBlock(
      id = "manifest_img",
      height = 10L,
      alias = "alice",
      pubFp = sender.pubFp,
      kind = "image",
      text = "Photo",
      meta = buildJsonObject {
        put("mediaId", JsonPrimitive(prepared.mediaId))
        put("mediaType", JsonPrimitive("image"))
        put("mime", JsonPrimitive("image/webp"))
        put("fileKey", JsonPrimitive(prepared.fileKeyB64))
        put("totalBytes", JsonPrimitive(prepared.totalBytes))
        put("totalChunks", JsonPrimitive(prepared.chunks.size))
        put("plainSha256", JsonPrimitive(prepared.plainSha256))
        put("width", JsonPrimitive(640))
        put("height", JsonPrimitive(480))
      },
      hash = "hm1",
      prevHash = "hc0",
      nonce = 1L,
      createdAt = "2026-01-01T00:00:02Z",
      mine = true,
      sigValid = true,
    )
    blocks.add(manifestBlock)

    val folded = ChainEngine.foldBlocks(blocks, myPubFp = sender.pubFp, myAlias = "alice")
    // media_chunk is hidden; only image manifest appears in visibleBlocks
    assertEquals(1, folded.visibleBlocks.size)
    assertEquals("image", folded.visibleBlocks[0].kind)

    val entry = folded.mediaItems[prepared.mediaId]
    assertNotNull(entry)
    assertTrue(entry!!.isComplete)
    assertEquals(3, entry.receivedChunks)

    val assembled = MediaAssembler.reassembleMedia(entry, roomFp)
    assertNotNull(assembled)
    assertArrayEquals(payload, assembled)

    // Wrong roomFp fails decryption
    assertNull(MediaAssembler.reassembleMedia(entry, "b".repeat(64)))

    // Tampered chunk fails reassembly
    val badChunk = entry.chunks[1]!!.copy(cipherSha256 = "0".repeat(64))
    val tamperedEntry = entry.copy(chunks = entry.chunks + (1 to badChunk))
    assertNull(MediaAssembler.reassembleMedia(tamperedEntry, roomFp))

    // Attacker cannot hijack/overwrite Alice's media manifest by reusing mediaId
    val attackerManifest = manifestBlock.copy(
      id = "atk_manifest",
      height = 11L,
      alias = "evil",
      pubFp = attacker.pubFp,
    )
    val hijackFolded = ChainEngine.foldBlocks(
      blocks + attackerManifest,
      myPubFp = sender.pubFp,
      myAlias = "alice",
    )
    val nonHijacked = hijackFolded.mediaItems[prepared.mediaId]
    assertNotNull(nonHijacked)
    assertEquals(sender.pubFp.lowercase(), nonHijacked!!.manifest!!.senderPubFp)
    assertArrayEquals(payload, MediaAssembler.reassembleMedia(nonHijacked, roomFp))

    // Burned/expired manifest wipes key material and prevents reassembly
    val burnedManifest = manifestBlock.copy(ttl = 5)
    val burnedFolded = ChainEngine.foldBlocks(
      blocks.dropLast(1) + burnedManifest,
      myPubFp = sender.pubFp,
      myAlias = "alice",
      nowMs = ChainEngine.parseIsoMillis(manifestBlock.createdAt)!! + 10_000L,
    )
    val burnedEntry = burnedFolded.mediaItems[prepared.mediaId]
    assertNotNull(burnedEntry)
    assertTrue(burnedEntry!!.manifest!!.burned)
    assertEquals("", burnedEntry.manifest.fileKeyB64)
    assertFalse(burnedEntry.isComplete)
    assertNull(MediaAssembler.reassembleMedia(burnedEntry, roomFp))

    prepared.wipe()
  }

  @Test
  fun mediaBoundsAndExifMarkerDetection() {
    val roomFp = "c".repeat(64)
    try {
      MediaAssembler.prepareEncryptedChunks(
        rawBytes = ByteArray(CryptoEngine.MAX_MEDIA_IMAGE_BYTES + 1),
        roomFp = roomFp,
        maxBytes = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
      )
      throw AssertionError("Expected oversize image payload to fail")
    } catch (_: IllegalArgumentException) {
    }

    // JPEG with APP1 Exif marker detected
    val jpegWithExif = byteArrayOf(
      0xFF.toByte(), 0xD8.toByte(),
      0xFF.toByte(), 0xE1.toByte(), 0x00, 0x0A,
      'E'.code.toByte(), 'x'.code.toByte(), 'i'.code.toByte(), 'f'.code.toByte(), 0, 0, 0, 0,
      0xFF.toByte(), 0xD9.toByte(),
    )
    assertTrue(MediaAssembler.containsExifOrXmpMarkers(jpegWithExif))

    // Clean JPEG without EXIF/XMP passes
    val cleanJpeg = byteArrayOf(
      0xFF.toByte(), 0xD8.toByte(),
      0xFF.toByte(), 0xE0.toByte(), 0x00, 0x06, 'J'.code.toByte(), 'F'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(),
      0xFF.toByte(), 0xD9.toByte(),
    )
    assertFalse(MediaAssembler.containsExifOrXmpMarkers(cleanJpeg))

    // Clean WebP vs WebP with EXIF chunk
    val cleanWebp = byteArrayOf(
      'R'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(), 'F'.code.toByte(),
      12, 0, 0, 0,
      'W'.code.toByte(), 'E'.code.toByte(), 'B'.code.toByte(), 'P'.code.toByte(),
      'V'.code.toByte(), 'P'.code.toByte(), '8'.code.toByte(), ' '.code.toByte(),
      0, 0, 0, 0,
    )
    assertFalse(MediaAssembler.containsExifOrXmpMarkers(cleanWebp))

    val exifWebp = byteArrayOf(
      'R'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(), 'F'.code.toByte(),
      12, 0, 0, 0,
      'W'.code.toByte(), 'E'.code.toByte(), 'B'.code.toByte(), 'P'.code.toByte(),
      'E'.code.toByte(), 'X'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(),
      0, 0, 0, 0,
    )
    assertTrue(MediaAssembler.containsExifOrXmpMarkers(exifWebp))

    // Voice waveform normalization
    val emptyWf = VoiceWaveform.normalize(emptyList(), 32)
    assertEquals(32, emptyWf.size)
    val wf = VoiceWaveform.normalize(listOf(0, 5000, 10000, 20000), 32)
    assertEquals(32, wf.size)
    assertTrue(wf.all { it in 8..100 })
    assertEquals(100, wf.last())
  }

  @Test
  fun callCryptoSessionReplayWindowAdpcmAndLoopbackStream() {
    val roomFp = CryptoEngine.sha256Hex("call-room")
    val callId = "00112233445566778899aabbccddeeff"
    val callerId = CryptoEngine.createIdentity()
    val calleeId = CryptoEngine.createIdentity()
    val callerEph = CryptoEngine.generateX25519Keypair()
    val calleeEph = CryptoEngine.generateX25519Keypair()

    val callerCrypto = CallCryptoSession.establish(
      myEphemeralPriv = callerEph.privBytes,
      peerEphemeralPubB64 = calleeEph.pubB64,
      roomFp = roomFp,
      callIdHex = callId,
      callerPubFp = callerId.pubFp,
      calleePubFp = calleeId.pubFp,
      isCaller = true,
    )
    val calleeCrypto = CallCryptoSession.establish(
      myEphemeralPriv = calleeEph.privBytes,
      peerEphemeralPubB64 = callerEph.pubB64,
      roomFp = roomFp,
      callIdHex = callId,
      callerPubFp = callerId.pubFp,
      calleePubFp = calleeId.pubFp,
      isCaller = false,
    )

    // Bidirectional encryption & decryption
    val p1 = callerCrypto.encryptFrame(CallFrameType.AUDIO, byteArrayOf(1, 2, 3, 4))
    val p2 = callerCrypto.encryptFrame(CallFrameType.AUDIO, byteArrayOf(5, 6, 7, 8))
    val p3 = callerCrypto.encryptFrame(CallFrameType.PTT_START, ByteArray(0))

    // Out-of-order delivery accepted within 64-frame window
    val d3 = calleeCrypto.decryptFrame(p3)
    assertNotNull(d3)
    assertEquals(CallFrameType.PTT_START, d3!!.frameType)

    val d1 = calleeCrypto.decryptFrame(p1)
    assertNotNull(d1)
    assertArrayEquals(byteArrayOf(1, 2, 3, 4), d1!!.payload)

    // Replay rejected
    assertNull(calleeCrypto.decryptFrame(p1))

    // Tampered frame does NOT advance replay window or decrypt
    val tampered = p2.copyOf()
    tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0xFF).toByte()
    assertNull(calleeCrypto.decryptFrame(tampered))
    val d2 = calleeCrypto.decryptFrame(p2)
    assertNotNull(d2)
    assertArrayEquals(byteArrayOf(5, 6, 7, 8), d2!!.payload)

    // Reverse direction
    val reply = calleeCrypto.encryptFrame(CallFrameType.AUDIO, byteArrayOf(9, 10))
    val decReply = callerCrypto.decryptFrame(reply)
    assertNotNull(decReply)
    assertArrayEquals(byteArrayOf(9, 10), decReply!!.payload)

    // ReplayWindow boundary checks
    val rw = ReplayWindow(64)
    assertFalse(rw.canAccept(0L))
    assertFalse(rw.canAccept(-1L))
    assertTrue(rw.canAccept(1L))
    rw.commit(1L)
    assertFalse(rw.canAccept(1L))
    assertTrue(rw.canAccept(100L))
    rw.commit(100L)
    assertFalse(rw.canAccept(36L)) // 100 - 36 = 64 -> outside window
    assertTrue(rw.canAccept(37L)) // 100 - 37 = 63 -> inside window
    rw.commit(37L)
    assertFalse(rw.canAccept(37L))

    // IMA-ADPCM 4x compression & signal round-trip
    val pcm = ShortArray(640) { idx ->
      (sin(2.0 * PI * 440.0 * idx / 16000.0) * 12000.0).roundToInt().toShort()
    }
    val adpcm = ImaAdpcmCodec.encode(pcm)
    assertTrue(adpcm.size < pcm.size) // 324 bytes vs 1280 bytes PCM
    val decodedPcm = ImaAdpcmCodec.decode(adpcm)
    assertEquals(pcm.size, decodedPcm.size)
    // Verify steady-state accuracy after initial step-size ramp (first 24 samples)
    var maxSteadyDiff = 0
    for (i in 24 until pcm.size) {
      val diff = kotlin.math.abs(pcm[i] - decodedPcm[i])
      if (diff > maxSteadyDiff) maxSteadyDiff = diff
    }
    assertTrue("Expected steady-state ADPCM diff < 1500, got $maxSteadyDiff", maxSteadyDiff < 1500)
    // Verify odd sample count round-trip
    val oddPcm = ShortArray(639) { pcm[it] }
    assertEquals(639, ImaAdpcmCodec.decode(ImaAdpcmCodec.encode(oddPcm)).size)

    // LAN IPv4 privacy validation
    assertTrue(CallNetworkUtils.isPrivateLanIpv4("192.168.1.42"))
    assertTrue(CallNetworkUtils.isPrivateLanIpv4("10.0.0.5"))
    assertTrue(CallNetworkUtils.isPrivateLanIpv4("172.16.0.1"))
    assertFalse(CallNetworkUtils.isPrivateLanIpv4("172.32.0.1"))
    assertFalse(CallNetworkUtils.isPrivateLanIpv4("8.8.8.8"))
    assertFalse(CallNetworkUtils.isPrivateLanIpv4("127.0.0.1"))
    assertTrue(CallNetworkUtils.isPrivateLanIpv4("127.0.0.1", allowLoopback = true))

    // Loopback TCP encrypted frame stream round-trip
    val ss = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))
    var receivedAudio: ByteArray? = null
    val serverThread = thread(start = true) {
      ss.accept().use { sock ->
        val pkt = CallNetworkUtils.readFramedPacket(sock.getInputStream())
        if (pkt != null) {
          receivedAudio = calleeCrypto.decryptFrame(pkt)?.payload
        }
      }
    }
    Socket("127.0.0.1", ss.localPort).use { client ->
      val wire = callerCrypto.encryptFrame(CallFrameType.AUDIO, adpcm)
      CallNetworkUtils.writeFramedPacket(client.getOutputStream(), wire)
    }
    serverThread.join(3000)
    ss.close()
    assertNotNull(receivedAudio)
    assertArrayEquals(adpcm, receivedAudio)

    callerCrypto.wipe()
    calleeCrypto.wipe()
    assertNull(calleeCrypto.decryptFrame(p1))
    try {
      callerCrypto.encryptFrame(CallFrameType.AUDIO, byteArrayOf(1))
      throw AssertionError("Expected wiped CallCryptoSession to reject encryptFrame")
    } catch (_: IllegalStateException) {
    }
    callerEph.wipe()
    calleeEph.wipe()
  }

  @Test
  fun callSignalFoldingIgnoresForgedAndHiddenFromStream() {
    val alice = CryptoEngine.createIdentity()
    val bob = CryptoEngine.createIdentity()
    val bobEph = CryptoEngine.generateX25519Keypair()
    val callId = "0123456789abcdef0123456789abcdef"

    val validOffer = DecodedBlock(
      id = "sig1",
      height = 1L,
      alias = "bob",
      pubFp = bob.pubFp,
      kind = "call_signal",
      text = "call offer",
      meta = buildJsonObject {
        put("callId", JsonPrimitive(callId))
        put("action", JsonPrimitive("offer"))
        put("mode", JsonPrimitive("tor_onion"))
        put("epk", JsonPrimitive(bobEph.pubB64))
        put("onionHost", JsonPrimitive("a".repeat(56)))
        put("port", JsonPrimitive(8788))
      },
      hash = "hs1",
      prevHash = "g",
      nonce = 1L,
      createdAt = "2026-01-01T00:00:00Z",
      mine = false,
      sigValid = true,
    )
    val forgedOffer = validOffer.copy(id = "sig2", height = 2L, sigValid = false)

    val folded = ChainEngine.foldBlocks(
      listOf(validOffer, forgedOffer),
      myPubFp = alice.pubFp,
      myAlias = "alice",
    )
    assertEquals(0, folded.visibleBlocks.size)
    assertEquals(1, folded.hiddenInvalidCount)
    assertEquals(1, folded.callSignals.size)
    assertEquals(callId, folded.callSignals[0].callId)
    assertEquals(ChainEngine.computePeerSafetyNumber(bob.pubFp), folded.callSignals[0].safetyNumber)
    bobEph.wipe()
  }

  @Test
  fun mediaTempCacheWipeAndFullChunkEnvelopeCeiling() {
    val tmpRoot = Files.createTempDirectory("openbit-media-cache-test").toFile()
    try {
      val cache = MediaTempCache(tmpRoot)
      val voiceA = cache.writeDecryptedVoiceFile("00112233445566778899aabbccddeeff", byteArrayOf(1, 2, 3, 4))
      val voiceB = cache.writeDecryptedVoiceFile("ffeeddccbbaa99887766554433221100", byteArrayOf(5, 6, 7, 8))
      assertTrue(voiceA.exists())
      assertTrue(voiceB.exists())

      cache.wipeDecryptedVoiceFile("00112233445566778899aabbccddeeff")
      assertFalse(voiceA.exists())
      assertTrue(voiceB.exists())

      val camTmp = cache.createCameraTempFile()
      camTmp.writeBytes(byteArrayOf(9, 10))
      assertTrue(camTmp.exists())

      cache.wipeAll()
      assertFalse(voiceB.exists())
      assertFalse(camTmp.exists())
    } finally {
      tmpRoot.deleteRecursively()
    }

    // Verify worst-case full 9216-byte media_chunk PayloadV4 stays within 14400-byte padding bucket & <= 32768 relay ceiling
    val bundle = CryptoEngine.deriveRoomBundle("amber-anchor-atlas-aura", "1234", version = "v4", saltHex = "00".repeat(16))
    val sender = CryptoEngine.createIdentity()
    val rawChunk = ByteArray(CryptoEngine.MEDIA_CHUNK_BYTES) { it.toByte() }
    val mediaId = "0123456789abcdef0123456789abcdef"
    val box = CryptoEngine.encryptMediaChunk(
      fileKeyBytes = ByteArray(32) { 7 },
      chunkBytes = rawChunk,
      roomFp = bundle.fingerprint,
      mediaId = mediaId,
      chunkIndex = 63,
      totalChunks = 64,
    )
    val maxAlias = "a".repeat(24)
    val parents = List(4) { "a".repeat(64) }
    val clientSeq = CryptoEngine.randomHex(12)
    val ts = System.currentTimeMillis()
    val meta = buildJsonObject {
      put("mediaId", JsonPrimitive(mediaId))
      put("idx", JsonPrimitive(63))
      put("total", JsonPrimitive(64))
      put("iv", JsonPrimitive(box.iv))
      put("ct", JsonPrimitive(box.ct))
      put("sha256", JsonPrimitive(box.cipherSha256))
    }
    val canonical = CryptoEngine.canonicalEnvelopeV4(
      version = 4,
      kind = "media_chunk",
      alias = maxAlias,
      pubFp = sender.pubFp,
      clientSeq = clientSeq,
      t = "",
      meta = meta,
      ttl = 86400,
      expiresAtMs = ts + 86_400_000L,
      epoch = 12,
      parentHashes = parents,
      ts = ts,
      encPub = sender.encPub,
      roomFp = bundle.fingerprint,
    )
    val sig = CryptoEngine.signEnvelope(sender.privateKey, canonical)
    val env = PayloadV4(
      v = 4,
      kind = "media_chunk",
      t = "",
      alias = maxAlias,
      pub = sender.pub,
      pubFp = sender.pubFp,
      encPub = sender.encPub,
      sig = sig,
      clientSeq = clientSeq,
      clientNonce = 999999,
      clientPow = "00" + "f".repeat(62),
      ts = ts,
      parentHashes = parents,
      ttl = 86400,
      expiresAtMs = ts + 86_400_000L,
      epoch = 12,
      meta = meta,
    )
    val jsonCodec = Json { encodeDefaults = true; explicitNulls = false }
    val envObj = jsonCodec.parseToJsonElement(jsonCodec.encodeToString(env)).jsonObject
    val blockId = CryptoEngine.computeBlockIdV4(envObj)
    val fullJson = jsonCodec.encodeToString(JsonObject.serializer(), JsonObject(envObj + ("blockId" to JsonPrimitive(blockId))))
    assertTrue("Expected worst-case media_chunk JSON <= 14400 bytes, got ${fullJson.length}", fullJson.length <= 14400)
    val sealed = CryptoEngine.sealRaw(bundle.aesKeyBytes, fullJson, CryptoEngine.epochAad(bundle))
    assertTrue("Expected sealed media_chunk <= 32768 chars, got ${sealed.ciphertext.length}", sealed.ciphertext.length <= 32768)
    bundle.wipe()
    sender.wipe()
  }

  @Test
  fun compactMediaChunkFitsMiddleBucketReassemblesAndPolicyMatchesCorrectly() {
    val bundle = CryptoEngine.deriveRoomBundle("amber-anchor-atlas-aura", "1234", version = "v4", saltHex = "00".repeat(16))
    val sender = CryptoEngine.createIdentity()
    val rawChunk = ByteArray(MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES) { it.toByte() }
    val mediaId = "0123456789abcdef0123456789abcdef"
    val box = CryptoEngine.encryptMediaChunk(
      fileKeyBytes = ByteArray(32) { 9 },
      chunkBytes = rawChunk,
      roomFp = bundle.fingerprint,
      mediaId = mediaId,
      chunkIndex = 63,
      totalChunks = 64,
    )
    val maxAlias = "a".repeat(24)
    val parents = List(4) { "a".repeat(64) }
    val clientSeq = CryptoEngine.randomHex(12)
    val ts = System.currentTimeMillis()
    val meta = buildJsonObject {
      put("mediaId", JsonPrimitive(mediaId))
      put("idx", JsonPrimitive(63))
      put("total", JsonPrimitive(64))
      put("iv", JsonPrimitive(box.iv))
      put("ct", JsonPrimitive(box.ct))
      put("sha256", JsonPrimitive(box.cipherSha256))
    }
    val canonical = CryptoEngine.canonicalEnvelopeV4(
      version = 4,
      kind = "media_chunk",
      alias = maxAlias,
      pubFp = sender.pubFp,
      clientSeq = clientSeq,
      t = "",
      meta = meta,
      ttl = 86400,
      expiresAtMs = ts + 86_400_000L,
      epoch = 999,
      parentHashes = parents,
      ts = ts,
      encPub = sender.encPub,
      roomFp = bundle.fingerprint,
    )
    val sig = CryptoEngine.signEnvelope(sender.privateKey, canonical)
    val env = PayloadV4(
      v = 4,
      kind = "media_chunk",
      t = "",
      alias = maxAlias,
      pub = sender.pub,
      pubFp = sender.pubFp,
      encPub = sender.encPub,
      sig = sig,
      clientSeq = clientSeq,
      clientNonce = 999999,
      clientPow = "00" + "f".repeat(62),
      ts = ts,
      parentHashes = parents,
      ttl = 86400,
      expiresAtMs = ts + 86_400_000L,
      epoch = 999,
      meta = meta,
    )
    val jsonCodec = Json { encodeDefaults = true; explicitNulls = false }
    val envObj = jsonCodec.parseToJsonElement(jsonCodec.encodeToString(env)).jsonObject
    val blockId = CryptoEngine.computeBlockIdV4(envObj)
    val fullJson = jsonCodec.encodeToString(JsonObject.serializer(), JsonObject(envObj + ("blockId" to JsonPrimitive(blockId))))
    assertTrue("Expected worst-case compact media_chunk JSON <= 4096 bytes, got ${fullJson.length}", fullJson.length <= 4096)
    val sealed = CryptoEngine.sealRaw(bundle.aesKeyBytes, fullJson, CryptoEngine.epochAad(bundle))
    assertEquals(5484, sealed.ciphertext.length)

    // Reassembly parity with 32 KB payload split into compact 2,048-byte chunks
    val payload = ByteArray(32_000) { ((it * 17) and 0xFF).toByte() }
    val prepared = MediaAssembler.prepareEncryptedChunks(
      rawBytes = payload,
      roomFp = bundle.fingerprint,
      maxBytes = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
      chunkSize = MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES,
    )
    assertEquals(16, prepared.chunks.size)
    val chunkMap = prepared.chunks.mapIndexed { idx, c ->
      idx to MediaChunkRef(
        mediaId = prepared.mediaId,
        chunkIndex = idx,
        totalChunks = prepared.chunks.size,
        ivB64 = c.iv,
        ctB64 = c.ct,
        cipherSha256 = c.cipherSha256,
        senderPubFp = sender.pubFp,
      )
    }.toMap()
    val entry = MediaAssemblyEntry(
      mediaId = prepared.mediaId,
      manifest = MediaManifestInfo(
        mediaId = prepared.mediaId,
        mediaType = "image",
        mime = "image/webp",
        senderPubFp = sender.pubFp,
        fileKeyB64 = prepared.fileKeyB64,
        totalBytes = prepared.totalBytes,
        totalChunks = prepared.chunks.size,
        plainSha256 = prepared.plainSha256,
      ),
      chunks = chunkMap,
    )
    assertArrayEquals(payload, MediaAssembler.reassembleMedia(entry, bundle.fingerprint))
    prepared.wipe()
    bundle.wipe()
    sender.wipe()

    // Upload policy classification & error formatting
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a rejected event: content too long"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a closed (close 1009: Message too big)"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a closed"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("WebSocket closed"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("NostrMeshTransport closed"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Session closed"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a closed subscription: rate-limited"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: rate-limited"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: rate limit exceeded"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: pow: insufficient"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Timed out waiting for 10000 ms"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Publish timeout on wss://a (notice: event too large)"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: content size exceeded"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: exceeds max event size"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: event oversized"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: event exceeds limit"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: maxEventSize"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("invalid payload"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: max rate limit"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("ws://127.0.0.1:1009 rejected event: blocked"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Timed out after 1009 ms"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a closed (close 1009)"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: event size 19600 > 16384"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: content length 19263 > 8196"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: maximum content length"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a rejected event: payload limit reached"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a rejected event: pow required; wss://b: Relay wss://b rejected event: pow required; wss://c: Relay wss://c closed"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a closed; wss://b: Relay wss://b rejected event: rate-limited"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a closed; wss://b: Relay wss://b closed"))
    assertTrue(MediaUploadPolicy.shouldFallbackToCompact("Nostr quorum failed (0/2 ACKs): wss://a: Relay wss://a rejected event: pow required; wss://b: Relay wss://b rejected event: content too long"))
    assertFalse(MediaUploadPolicy.shouldFallbackToCompact("Relay wss://a closed (close 1008: policy violation)"))

    assertFalse(MediaUploadPolicy.shouldRetryTransient("Relay wss://a rejected event: content too long", allowCompactFallback = true))
    assertFalse(MediaUploadPolicy.shouldRetryTransient("Relay wss://a closed", allowCompactFallback = true))
    assertTrue(MediaUploadPolicy.shouldRetryTransient("Relay wss://a closed", allowCompactFallback = false))
    assertTrue(MediaUploadPolicy.shouldRetryTransient("Relay wss://a closed (close 1006)", allowCompactFallback = true))
    assertTrue(MediaUploadPolicy.shouldRetryTransient("Relay wss://a closed (close 1012: restarting)", allowCompactFallback = true))
    assertFalse(MediaUploadPolicy.shouldRetryTransient("Relay wss://a closed (close 1008: policy violation)", allowCompactFallback = false))
    assertFalse(MediaUploadPolicy.shouldRetryTransient("Relay wss://a rejected event: rate-limited", allowCompactFallback = false))
    assertTrue(MediaUploadPolicy.shouldRetryTransient("Timed out waiting for 10000 ms", allowCompactFallback = true))
    assertFalse(MediaUploadPolicy.shouldRetryTransient("NostrMeshTransport closed", allowCompactFallback = false))
    assertFalse(MediaUploadPolicy.shouldRetryTransient("Relay wss://a rejected event: blocked", allowCompactFallback = true))

    assertEquals(
      "Photo upload interrupted at chunk 1/4: content too long",
      MediaUploadPolicy.formatChunkError("Photo", 1, 4, "content too long"),
    )
    assertEquals(
      "Voice upload interrupted at chunk 2/5",
      MediaUploadPolicy.formatChunkError("Voice", 2, 5, "  "),
    )
    val longErr = "x".repeat(250)
    assertEquals(200, MediaUploadPolicy.summarizeError(longErr, maxChars = 200).length)
    assertTrue(MediaUploadPolicy.summarizeError(longErr, maxChars = 200).endsWith("…"))
  }

  @Test
  fun callingRulesRejectSpoofedControlsUntargetedOffersAndBadTimestamps() {
    val alice = "a".repeat(64)
    val bob = "b".repeat(64)
    val carol = "c".repeat(64)
    val dave = "d".repeat(64)
    val callId = "0123456789abcdef0123456789abcdef"
    val nowMs = 1_700_000_000_000L

    // Timestamp checks: reject 0, negative, >45s stale, >60s future skew; accept boundaries
    assertFalse(CallSignalValidator.isValidOfferTimestamp(0L, nowMs))
    assertFalse(CallSignalValidator.isValidOfferTimestamp(-1000L, nowMs))
    assertFalse(CallSignalValidator.isValidOfferTimestamp(nowMs - CallRules.CALL_OFFER_MAX_AGE_MS - 1L, nowMs))
    assertTrue(CallSignalValidator.isValidOfferTimestamp(nowMs - CallRules.CALL_OFFER_MAX_AGE_MS, nowMs))
    assertFalse(CallSignalValidator.isValidOfferTimestamp(nowMs + CallRules.CALL_OFFER_MAX_FUTURE_SKEW_MS + 1L, nowMs))
    assertTrue(CallSignalValidator.isValidOfferTimestamp(nowMs + CallRules.CALL_OFFER_MAX_FUTURE_SKEW_MS, nowMs))
    assertFalse(CallSignalValidator.isValidControlTimestamp(0L, nowMs))
    assertFalse(CallSignalValidator.isValidControlTimestamp(nowMs + CallRules.CALL_OFFER_MAX_FUTURE_SKEW_MS + 1L, nowMs))
    assertTrue(CallSignalValidator.isValidControlTimestamp(nowMs - 300_000L, nowMs))

    // Strict targeting: untargeted broadcasts rejected; direct & group targets strictly enforced
    val untargeted = CallSignalEvent(
      signalId = "s0",
      callId = callId,
      action = "offer",
      senderPubFp = alice,
      senderAlias = "alice",
    )
    assertFalse(CallSignalValidator.isOfferTargetedTo(untargeted, bob))

    val directOffer = untargeted.copy(targetPubFp = bob)
    assertTrue(CallSignalValidator.isOfferTargetedTo(directOffer, bob))
    assertFalse(CallSignalValidator.isOfferTargetedTo(directOffer, carol))
    assertFalse(CallSignalValidator.isOfferTargetedTo(directOffer, alice))

    val groupOffer = untargeted.copy(callKind = "group", targetPubFps = listOf(bob, carol))
    assertTrue(CallSignalValidator.isOfferTargetedTo(groupOffer, bob))
    assertTrue(CallSignalValidator.isOfferTargetedTo(groupOffer, carol))
    assertFalse(CallSignalValidator.isOfferTargetedTo(groupOffer, dave))
    assertFalse(CallSignalValidator.isOfferTargetedTo(groupOffer, alice))

    // Group offers exceeding MAX_GROUP_INVITEES (5) or including sender rejected
    val oversizeGroup = untargeted.copy(
      callKind = "group",
      targetPubFps = listOf("1", "2", "3", "4", "5", "6").map { it.repeat(64) },
    )
    assertFalse(CallSignalValidator.isOfferTargetedTo(oversizeGroup, "1".repeat(64)))
    val selfInvitedGroup = untargeted.copy(
      callKind = "group",
      targetPubFps = listOf(alice, bob),
    )
    assertFalse(CallSignalValidator.isOfferTargetedTo(selfInvitedGroup, bob))

    // Control targeting: group "taken" for unanswered Carol must NOT disconnect live Bob
    val takenForCarol = untargeted.copy(action = "taken", callKind = "group", targetPubFps = listOf(carol))
    assertTrue(CallSignalValidator.isControlTargetedTo(takenForCarol, carol))
    assertFalse(CallSignalValidator.isControlTargetedTo(takenForCarol, bob))
    val untargetedTaken = untargeted.copy(action = "taken", callKind = "group")
    assertFalse(CallSignalValidator.isControlTargetedTo(untargetedTaken, bob))
    val hangupForGroup = untargeted.copy(action = "hangup", callKind = "group", targetPubFps = listOf(bob, carol))
    assertTrue(CallSignalValidator.isControlTargetedTo(hangupForGroup, bob))
    assertFalse(CallSignalValidator.isControlTargetedTo(hangupForGroup, dave))
    val legacyDirectHangup = untargeted.copy(action = "hangup")
    assertTrue(CallSignalValidator.isControlTargetedTo(legacyDirectHangup, bob))

    // Third-party spoofed reject / hangup / accept strictly blocked in 1-to-1 mode
    assertTrue(CallSignalValidator.canAcceptControlSignal("reject", bob, bob, isGroupHost = false))
    assertTrue(CallSignalValidator.canAcceptControlSignal("hangup", bob, bob, isGroupHost = false))
    assertFalse(CallSignalValidator.canAcceptControlSignal("reject", carol, bob, isGroupHost = false))
    assertFalse(CallSignalValidator.canAcceptControlSignal("hangup", carol, bob, isGroupHost = false))
    assertFalse(CallSignalValidator.canAcceptControlSignal("accept", carol, bob, isGroupHost = false))

    // Group host mode: only invitees can accept/reject/leave; uninvited third member blocked; already-connected cannot re-accept/reject
    val invited = setOf(bob, carol)
    val connected = setOf(bob)
    assertFalse(CallSignalValidator.canAcceptControlSignal("accept", dave, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = emptySet()))
    assertFalse(CallSignalValidator.canAcceptControlSignal("hangup", dave, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertTrue(CallSignalValidator.canAcceptControlSignal("accept", carol, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertTrue(CallSignalValidator.canAcceptControlSignal("reject", carol, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertFalse(CallSignalValidator.canAcceptControlSignal("accept", bob, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertFalse(CallSignalValidator.canAcceptControlSignal("reject", bob, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertTrue(CallSignalValidator.canAcceptControlSignal("leave", bob, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))
    assertTrue(CallSignalValidator.canAcceptControlSignal("hangup", bob, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected))

    // Group lifecycle: one decline/leave does NOT end call while others remain
    assertFalse(CallSignalValidator.shouldGroupHostEndAfterPeerChange(connectedCount = 1, connectingCount = 0, ringingCount = 0))
    assertFalse(CallSignalValidator.shouldGroupHostEndAfterPeerChange(connectedCount = 0, connectingCount = 1, ringingCount = 0))
    assertFalse(CallSignalValidator.shouldGroupHostEndAfterPeerChange(connectedCount = 0, connectingCount = 0, ringingCount = 1))
    assertTrue(CallSignalValidator.shouldGroupHostEndAfterPeerChange(connectedCount = 0, connectingCount = 0, ringingCount = 0))
  }

  @Test
  fun callEndpointCryptoMixerRosterAndBoundedSets() {
    val roomFp = CryptoEngine.sha256Hex("ep-room")
    val callId = "00112233445566778899aabbccddeeff"
    val alice = CryptoEngine.createIdentity()
    val bob = CryptoEngine.createIdentity()
    val eve = CryptoEngine.createIdentity()

    val wrap = CallEndpointCrypto.sealEndpoint(
      endpoint = CallEndpointBox(lanHost = "192.168.1.44", port = 43210),
      recipientEncPubB64 = bob.encPub,
      senderPubFp = alice.pubFp,
      recipientPubFp = bob.pubFp,
      callIdHex = callId,
      roomFp = roomFp,
    )
    // Intended recipient decrypts LAN host & port
    val opened = CallEndpointCrypto.openEndpoint(wrap, bob.encPrivBytes, alice.pubFp, bob.pubFp, callId, roomFp)
    assertNotNull(opened)
    assertEquals("192.168.1.44", opened!!.lanHost)
    assertEquals(43210, opened.port)

    // Third room member Eve cannot decrypt Alice's LAN IP
    assertNull(CallEndpointCrypto.openEndpoint(wrap, eve.encPrivBytes, alice.pubFp, eve.pubFp, callId, roomFp))
    // Wrong callId or roomFp fails AAD check
    assertNull(CallEndpointCrypto.openEndpoint(wrap, bob.encPrivBytes, alice.pubFp, bob.pubFp, "ff".repeat(16), roomFp))
    assertNull(CallEndpointCrypto.openEndpoint(wrap, bob.encPrivBytes, alice.pubFp, bob.pubFp, callId, "e".repeat(64)))
    alice.wipe()
    bob.wipe()
    eve.wipe()

    // AudioMixer: single speaker preserved, 5 loud speakers soft-limited without overflow wrap
    val single = ShortArray(640) { 10_000 }
    assertArrayEquals(single, AudioMixer.mixFrames(listOf(single), 640))
    val loudSpeakers = List(5) { ShortArray(640) { 20_000 } }
    val mixedLoud = AudioMixer.mixFrames(loudSpeakers, 640)
    assertTrue(mixedLoud.all { it in 24_001..32_767 })
    val negLoud = AudioMixer.mixFrames(List(5) { ShortArray(640) { -20_000 } }, 640)
    assertTrue(negLoud.all { it in -32_767..-24_001 })
    assertEquals(0.0, AudioMixer.computeRms(ShortArray(640)), 0.001)
    assertTrue(AudioMixer.computeRms(single) > AudioMixer.SPEAKING_RMS_THRESHOLD)

    // ParticipantRosterCodec round-trip & bounds
    val roster = listOf(
      CallParticipantUi(pubFp = "a".repeat(64), alias = "alice", state = CallParticipantState.CONNECTED, isHost = true, transmitting = true),
      CallParticipantUi(pubFp = "b".repeat(64), alias = "bob", state = CallParticipantState.RINGING),
    )
    val decodedRoster = ParticipantRosterCodec.decode(ParticipantRosterCodec.encode(roster))
    assertNotNull(decodedRoster)
    assertEquals(2, decodedRoster!!.size)
    assertTrue(decodedRoster[0].isHost && decodedRoster[0].transmitting)
    assertEquals(CallParticipantState.RINGING, decodedRoster[1].state)
    assertNull(ParticipantRosterCodec.decode(ByteArray(0)))
    assertEquals(CallRules.MAX_GROUP_CALL_PARTICIPANTS, ParticipantRosterCodec.decode(ParticipantRosterCodec.encode(List(8) { roster[0] }))!!.size)
    val oversizedRawRoster = Json.encodeToString(List(8) { roster[0] }).toByteArray(Charsets.UTF_8)
    assertNull(ParticipantRosterCodec.decode(oversizedRawRoster))

    // BoundedLruSet eviction for handledSignalIds (512) & completedCallIds (128)
    val lru = BoundedLruSet<String>(3)
    assertTrue(lru.add("a"))
    assertTrue(lru.add("b"))
    assertTrue(lru.add("c"))
    assertFalse(lru.add("a")) // touches "a"
    assertTrue(lru.add("d")) // evicts "b"
    assertEquals(3, lru.size())
    assertTrue(lru.contains("a"))
    assertFalse(lru.contains("b"))
    assertTrue(lru.contains("c"))
    assertTrue(lru.contains("d"))

    // PeerDeclineMuter 30s auto-mute
    val muter = PeerDeclineMuter(muteDurationMs = 30_000L, maxTrackedPeers = 2)
    val p1 = "1".repeat(64)
    val p2 = "2".repeat(64)
    val p3 = "3".repeat(64)
    muter.recordDecline(p1, nowMs = 1_000L)
    assertTrue(muter.isMuted(p1, nowMs = 30_999L))
    assertFalse(muter.isMuted(p1, nowMs = 31_000L))
    muter.recordDecline(p1, nowMs = 1_000L)
    muter.recordDecline(p2, nowMs = 1_000L)
    muter.recordDecline(p3, nowMs = 1_000L) // evicts p1
    assertFalse(muter.isMuted(p1, nowMs = 2_000L))
    assertTrue(muter.isMuted(p3, nowMs = 2_000L))
  }

  @Test
  fun clientRateLimiterCooldownsAndBlePerPeerRateCap() {
    val limiter = ClientRateLimiter()
    // Outgoing call: 10s cooldown + refund on local failure
    assertTrue(limiter.tryAcquireCall(1_000L) is RateLimitResult.Allowed)
    val callThrottled = limiter.tryAcquireCall(5_000L)
    assertTrue(callThrottled is RateLimitResult.Throttled && callThrottled.retryAfterMs == 6_000L)
    assertTrue(limiter.tryAcquireCall(11_000L) is RateLimitResult.Allowed)
    limiter.refundCall(11_000L)
    assertTrue(limiter.tryAcquireCall(11_100L) is RateLimitResult.Allowed)

    // Media uploads: max 3 per 60s, min 2s gap + refund
    assertTrue(limiter.tryAcquireMediaUpload(0L) is RateLimitResult.Allowed)
    assertTrue(limiter.tryAcquireMediaUpload(1_000L) is RateLimitResult.Throttled) // <2s gap
    assertTrue(limiter.tryAcquireMediaUpload(2_000L) is RateLimitResult.Allowed)
    assertTrue(limiter.tryAcquireMediaUpload(4_000L) is RateLimitResult.Allowed)
    val winFull = limiter.tryAcquireMediaUpload(10_000L)
    assertTrue(winFull is RateLimitResult.Throttled)
    assertTrue(limiter.tryAcquireMediaUpload(60_000L) is RateLimitResult.Allowed)
    limiter.refundMediaUpload(60_000L)
    assertTrue(limiter.tryAcquireMediaUpload(60_100L) is RateLimitResult.Allowed)

    // Manual /rekey: 15s cooldown
    assertTrue(limiter.tryAcquireManualRekey(0L) is RateLimitResult.Allowed)
    assertTrue(limiter.tryAcquireManualRekey(14_999L) is RateLimitResult.Throttled)
    assertTrue(limiter.tryAcquireManualRekey(15_000L) is RateLimitResult.Allowed)

    // Message send: 500ms debounce
    assertTrue(limiter.tryAcquireMessageSend(0L) is RateLimitResult.Allowed)
    assertTrue(limiter.tryAcquireMessageSend(499L) is RateLimitResult.Throttled)
    assertTrue(limiter.tryAcquireMessageSend(500L) is RateLimitResult.Allowed)

    // BLE per-peer ingest cap: 32 chunks / sec / peer
    val tagKey = ByteArray(32) { 0x42 }
    val ble = BleGossipEngine(tagKeyBytes = tagKey, maxChunksPerSecPerPeer = 32)
    val dummyFrame = BleMeshProtocol.chunkBlePacket("ct", "iv", tagKey, expiresAtMs = 999_999L)[0]
    for (i in 0 until 32) {
      val r = ble.ingestChunk(dummyFrame, fromPeer = "AA:BB:CC:DD:EE:01", nowMs = 10_000L)
      assertTrue("Chunk $i should not be rate_limited, got ${r.reason}", r.reason != "rate_limited")
    }
    val over = ble.ingestChunk(dummyFrame, fromPeer = "AA:BB:CC:DD:EE:01", nowMs = 10_500L)
    assertFalse(over.accepted)
    assertEquals("rate_limited", over.reason)
    // Different peer unaffected
    val other = ble.ingestChunk(dummyFrame, fromPeer = "AA:BB:CC:DD:EE:02", nowMs = 10_500L)
    assertTrue(other.reason != "rate_limited")
    // Same peer recovers after 1s window rolls over
    val recovered = ble.ingestChunk(dummyFrame, fromPeer = "AA:BB:CC:DD:EE:01", nowMs = 11_001L)
    assertTrue(recovered.reason != "rate_limited")
    ble.wipe()
  }

  @Test
  fun chainStateEnforcesMediaCapsMimeChunksCallSignalCapAndPollBounds() {
    val sender = CryptoEngine.createIdentity()
    val roomFp = CryptoEngine.sha256Hex("cap-room")

    // 1. Validate MIME allow-list & totalChunks consistency helper
    assertTrue(ChainEngine.isValidMediaMime("image/webp", "image"))
    assertTrue(ChainEngine.isValidMediaMime("image/jpeg", "image"))
    assertFalse(ChainEngine.isValidMediaMime("image/svg+xml", "image"))
    assertFalse(ChainEngine.isValidMediaMime("audio/mp4", "image"))
    assertTrue(ChainEngine.isValidMediaMime("audio/mp4", "voice"))
    assertTrue(ChainEngine.isValidMediaMime("audio/ogg", "voice"))
    assertFalse(ChainEngine.isValidMediaMime("text/html", "voice"))
    assertFalse(ChainEngine.isValidTotalChunksForBytes(25_000, 1))
    assertTrue(ChainEngine.isValidTotalChunksForBytes(25_000, 3))
    assertFalse(ChainEngine.isValidTotalChunksForBytes(25_000, 64))

    // 2. Per-sender cap (12 incomplete media IDs): feed 15 unmanifested media IDs with manifests checked at end
    val perSenderBlocks = ArrayList<DecodedBlock>()
    val ids = (0 until 15).map { String.format("%032x", it + 1) }
    val validKey = CryptoEngine.b64(ByteArray(32) { 1 })
    val validSha = "a".repeat(64)
    for (i in ids.indices) {
      perSenderBlocks.add(
        DecodedBlock(
          id = "chk_$i",
          height = (i + 1).toLong(),
          alias = "alice",
          pubFp = sender.pubFp,
          kind = "media_chunk",
          text = "",
          meta = buildJsonObject {
            put("mediaId", JsonPrimitive(ids[i]))
            put("idx", JsonPrimitive(0))
            put("total", JsonPrimitive(2))
            put("iv", JsonPrimitive("AAAAAAAAAAAAAAAA"))
            put("ct", JsonPrimitive("BBBBBBBBBBBBBBBBBBBBBBBB"))
            put("sha256", JsonPrimitive(validSha))
          },
          hash = "h$i",
          prevHash = "g",
          nonce = 1L,
          createdAt = "2026-01-01T00:00:00Z",
          mine = true,
          sigValid = true,
        ),
      )
    }
    // Add manifests at end for oldest (#0) and newest (#14): oldest chunk should have been evicted!
    for (idx in listOf(0, 14)) {
      perSenderBlocks.add(
        DecodedBlock(
          id = "man_$idx",
          height = 100L + idx,
          alias = "alice",
          pubFp = sender.pubFp,
          kind = "image",
          text = "img",
          meta = buildJsonObject {
            put("mediaId", JsonPrimitive(ids[idx]))
            put("mime", JsonPrimitive("image/webp"))
            put("fileKey", JsonPrimitive(validKey))
            put("totalBytes", JsonPrimitive(18_000))
            put("totalChunks", JsonPrimitive(2))
            put("plainSha256", JsonPrimitive(validSha))
          },
          hash = "hm$idx",
          prevHash = "g",
          nonce = 1L,
          createdAt = "2026-01-01T00:00:01Z",
          mine = true,
          sigValid = true,
        ),
      )
    }
    val senderFolded = ChainEngine.foldBlocks(perSenderBlocks, sender.pubFp, "alice")
    assertEquals(0, senderFolded.mediaItems[ids[0]]!!.receivedChunks)
    assertEquals(1, senderFolded.mediaItems[ids[14]]!!.receivedChunks)

    // 3. Room-wide cap (64 incomplete media IDs across 7 senders * 10 each = 70)
    val roomBlocks = ArrayList<DecodedBlock>()
    val roomMediaIds = ArrayList<Pair<String, String>>()
    var h = 1L
    for (s in 0 until 7) {
      val sFp = String.format("%064x", s + 100)
      for (m in 0 until 10) {
        val mId = String.format("%032x", s * 100 + m + 1)
        roomMediaIds.add(sFp to mId)
        roomBlocks.add(
          DecodedBlock(
            id = "rc_${s}_$m",
            height = h++,
            alias = "u$s",
            pubFp = sFp,
            kind = "media_chunk",
            text = "",
            meta = buildJsonObject {
              put("mediaId", JsonPrimitive(mId))
              put("idx", JsonPrimitive(0))
              put("total", JsonPrimitive(2))
              put("iv", JsonPrimitive("AAAAAAAAAAAAAAAA"))
              put("ct", JsonPrimitive("BBBBBBBBBBBBBBBBBBBBBBBB"))
              put("sha256", JsonPrimitive(validSha))
            },
            hash = "rh$h",
            prevHash = "g",
            nonce = 1L,
            createdAt = "2026-01-01T00:00:00Z",
            mine = false,
            sigValid = true,
          ),
        )
      }
    }
    // Check oldest (#0) evicted and newest (#69) retained
    for ((aliasName, pick) in listOf("u0" to roomMediaIds.first(), "u6" to roomMediaIds.last())) {
      roomBlocks.add(
        DecodedBlock(
          id = "rm_${pick.second}",
          height = h++,
          alias = aliasName,
          pubFp = pick.first,
          kind = "image",
          text = "img",
          meta = buildJsonObject {
            put("mediaId", JsonPrimitive(pick.second))
            put("mime", JsonPrimitive("image/jpeg"))
            put("fileKey", JsonPrimitive(validKey))
            put("totalBytes", JsonPrimitive(18_000))
            put("totalChunks", JsonPrimitive(2))
            put("plainSha256", JsonPrimitive(validSha))
          },
          hash = "rmh$h",
          prevHash = "g",
          nonce = 1L,
          createdAt = "2026-01-01T00:00:01Z",
          mine = false,
          sigValid = true,
        ),
      )
    }
    val roomFolded = ChainEngine.foldBlocks(roomBlocks, sender.pubFp, "alice")
    assertEquals(0, roomFolded.mediaItems[roomMediaIds.first().second]!!.receivedChunks)
    assertEquals(1, roomFolded.mediaItems[roomMediaIds.last().second]!!.receivedChunks)

    // 4. Reject invalid MIME, mismatched totalChunks, and oversized waveform
    val badManifests = listOf(
      DecodedBlock(
        id = "bad_mime",
        height = 1L,
        alias = "alice",
        pubFp = sender.pubFp,
        kind = "image",
        text = "bad",
        meta = buildJsonObject {
          put("mediaId", JsonPrimitive("11".repeat(16)))
          put("mime", JsonPrimitive("image/svg+xml"))
          put("fileKey", JsonPrimitive(validKey))
          put("totalBytes", JsonPrimitive(5000))
          put("totalChunks", JsonPrimitive(1))
          put("plainSha256", JsonPrimitive(validSha))
        },
        hash = "hbm",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = true,
        sigValid = true,
      ),
      DecodedBlock(
        id = "bad_chunks",
        height = 2L,
        alias = "alice",
        pubFp = sender.pubFp,
        kind = "voice",
        text = "bad",
        meta = buildJsonObject {
          put("mediaId", JsonPrimitive("22".repeat(16)))
          put("mime", JsonPrimitive("audio/mp4"))
          put("fileKey", JsonPrimitive(validKey))
          put("totalBytes", JsonPrimitive(50_000))
          put("totalChunks", JsonPrimitive(1))
          put("plainSha256", JsonPrimitive(validSha))
        },
        hash = "hbc",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = true,
        sigValid = true,
      ),
      DecodedBlock(
        id = "big_wf",
        height = 3L,
        alias = "alice",
        pubFp = sender.pubFp,
        kind = "voice",
        text = "wf",
        meta = buildJsonObject {
          put("mediaId", JsonPrimitive("33".repeat(16)))
          put("mime", JsonPrimitive("audio/ogg"))
          put("fileKey", JsonPrimitive(validKey))
          put("totalBytes", JsonPrimitive(5_000))
          put("totalChunks", JsonPrimitive(1))
          put("plainSha256", JsonPrimitive(validSha))
          put("waveform", buildJsonArray { repeat(100) { add(JsonPrimitive(50)) } })
        },
        hash = "hbw",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = true,
        sigValid = true,
      ),
    )
    val mfFolded = ChainEngine.foldBlocks(badManifests, sender.pubFp, "alice")
    assertNull(mfFolded.mediaItems["11".repeat(16)])
    assertNull(mfFolded.mediaItems["22".repeat(16)])
    assertNotNull(mfFolded.mediaItems["33".repeat(16)])
    assertTrue(mfFolded.mediaItems["33".repeat(16)]!!.manifest!!.waveform.isEmpty())

    // 5. Bounded callSignals (max 64, keeps most recent)
    val callBlocks = (0 until 80).map { i ->
      DecodedBlock(
        id = "cs_$i",
        height = (i + 1).toLong(),
        alias = "alice",
        pubFp = sender.pubFp,
        kind = "call_signal",
        text = "sig",
        meta = buildJsonObject {
          put("callId", JsonPrimitive(String.format("%032x", i + 1)))
          put("action", JsonPrimitive("leave"))
        },
        hash = "chs$i",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = true,
        sigValid = true,
      )
    }
    val csFolded = ChainEngine.foldBlocks(callBlocks, sender.pubFp, "alice")
    assertEquals(ChainEngine.MAX_RECENT_CALL_SIGNALS, csFolded.callSignals.size)
    assertEquals(String.format("%032x", 17), csFolded.callSignals.first().callId)
    assertEquals(String.format("%032x", 80), csFolded.callSignals.last().callId)

    // 5b. Oversized group offer (>5 distinct targetPubFps) must be dropped, not silently truncated
    val oversizeOfferBlock = DecodedBlock(
      id = "cs_oversize",
      height = 99L,
      alias = "alice",
      pubFp = sender.pubFp,
      kind = "call_signal",
      text = "offer",
      meta = buildJsonObject {
        put("callId", JsonPrimitive("ab".repeat(16)))
        put("callKind", JsonPrimitive("group"))
        put("action", JsonPrimitive("offer"))
        put("targetPubFps", buildJsonArray { (1..6).forEach { add(JsonPrimitive(it.toString().repeat(64))) } })
      },
      hash = "chs_over",
      prevHash = "g",
      nonce = 1L,
      createdAt = "2026-01-01T00:00:00Z",
      mine = true,
      sigValid = true,
    )
    assertTrue(ChainEngine.foldBlocks(listOf(oversizeOfferBlock), sender.pubFp, "alice").callSignals.isEmpty())

    // 6. Poll vote upper-bound & signature/replay validation (supports out-of-order vote before poll!)
    val pollBlocks = listOf(
      DecodedBlock(
        id = "v_unsigned",
        height = 0L,
        alias = "forger",
        pubFp = "d".repeat(64),
        kind = "vote",
        text = "0",
        meta = buildJsonObject {
          put("target", JsonPrimitive(10L))
          put("option", JsonPrimitive(0))
        },
        hash = "hv0",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = false,
      ),
      DecodedBlock(
        id = "v_replay",
        height = 4L,
        alias = "replayer",
        pubFp = "e".repeat(64),
        kind = "vote",
        text = "0",
        meta = buildJsonObject {
          put("target", JsonPrimitive(10L))
          put("option", JsonPrimitive(0))
        },
        hash = "hvr",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = true,
        replayAttack = true,
      ),
      DecodedBlock(
        id = "v_valid_ooo",
        height = 1L,
        alias = "bob",
        pubFp = "b".repeat(64),
        kind = "vote",
        text = "1",
        meta = buildJsonObject {
          put("target", JsonPrimitive(10L))
          put("option", JsonPrimitive(1))
        },
        hash = "hv1",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = true,
      ),
      DecodedBlock(
        id = "v_oob",
        height = 2L,
        alias = "evil",
        pubFp = "c".repeat(64),
        kind = "vote",
        text = "2",
        meta = buildJsonObject {
          put("target", JsonPrimitive(10L))
          put("option", JsonPrimitive(2)) // only 2 options: 0, 1!
        },
        hash = "hv2",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = true,
      ),
      DecodedBlock(
        id = "v_ghost_poll",
        height = 3L,
        alias = "evil",
        pubFp = "c".repeat(64),
        kind = "vote",
        text = "0",
        meta = buildJsonObject {
          put("target", JsonPrimitive(999L))
          put("option", JsonPrimitive(0))
        },
        hash = "hv3",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:00Z",
        mine = false,
        sigValid = true,
      ),
      DecodedBlock(
        id = "poll_10",
        height = 10L,
        alias = "alice",
        pubFp = sender.pubFp,
        kind = "poll",
        text = "Lunch?",
        meta = buildJsonObject {
          put("options", buildJsonArray { add(JsonPrimitive("Pizza")); add(JsonPrimitive("Sushi")) })
        },
        hash = "hp10",
        prevHash = "g",
        nonce = 1L,
        createdAt = "2026-01-01T00:00:01Z",
        mine = true,
        sigValid = true,
      ),
    )
    val pollFolded = ChainEngine.foldBlocks(pollBlocks, sender.pubFp, "alice")
    assertEquals(mapOf("b".repeat(64) to 1), pollFolded.pollVotes[10L])
    assertNull(pollFolded.pollVotes[999L])
    sender.wipe()
    assertEquals(64, roomFp.length)
  }

  @Test
  fun synchronizedMediaChunksPassV4EnvelopeVerificationWithoutUnauthenticatedBlocks() {
    val sender = CryptoEngine.createIdentity()
    val roomFp = CryptoEngine.sha256Hex("sync-media-expiry-room")
    val baseNowMs = 1_767_000_000_000L
    val mediaTtlSec = ClientRateLimiter.DEFAULT_MEDIA_TTL_SECONDS
    val synchronizedExpiresAtMs = baseNowMs + mediaTtlSec.toLong() * 1000L
    val payload = ByteArray(40_000) { idx -> (idx * 31).toByte() } // 5 chunks @ 9216 B + 1 manifest = 6 blocks
    val prepared = MediaAssembler.prepareEncryptedChunks(payload, roomFp, CryptoEngine.MAX_MEDIA_IMAGE_BYTES)
    assertEquals(5, prepared.chunks.size)

    val commitOffsetsMs = listOf(37L, 1_450L, 3_100L, 5_020L, 8_200L, 9_750L)
    val decodedRows = ArrayList<DecodedBlock>()
    val json = kotlinx.serialization.json.Json { encodeDefaults = true; explicitNulls = false }

    // 5 chunks + 1 manifest = 6 blocks sharing the exact same expiresAtMs
    for (step in 0..5) {
      val timing = MediaUploadPolicy.resolveEnvelopeTiming(
        nowMs = baseNowMs + commitOffsetsMs[step],
        effectiveTtlSec = mediaTtlSec,
        fixedExpiresAtMs = synchronizedExpiresAtMs,
      )
      assertEquals(synchronizedExpiresAtMs, timing.expiresAtMs)
      assertEquals(synchronizedExpiresAtMs, timing.tsMs + timing.ttlSec!!.toLong() * 1000L)

      val isManifest = step == 5
      val kind = if (isManifest) "image" else "media_chunk"
      val meta = if (isManifest) {
        buildJsonObject {
          put("mediaId", JsonPrimitive(prepared.mediaId))
          put("mediaType", JsonPrimitive("image"))
          put("mime", JsonPrimitive("image/webp"))
          put("fileKey", JsonPrimitive(prepared.fileKeyB64))
          put("totalBytes", JsonPrimitive(prepared.totalBytes))
          put("totalChunks", JsonPrimitive(prepared.chunks.size))
          put("plainSha256", JsonPrimitive(prepared.plainSha256))
          put("width", JsonPrimitive(800))
          put("height", JsonPrimitive(600))
        }
      } else {
        val box = prepared.chunks[step]
        buildJsonObject {
          put("mediaId", JsonPrimitive(prepared.mediaId))
          put("idx", JsonPrimitive(step))
          put("total", JsonPrimitive(prepared.chunks.size))
          put("iv", JsonPrimitive(box.iv))
          put("ct", JsonPrimitive(box.ct))
          put("sha256", JsonPrimitive(box.cipherSha256))
        }
      }
      val clientSeq = CryptoEngine.randomHex(12)
      val canonical = CryptoEngine.canonicalEnvelopeV4(
        version = 4,
        kind = kind,
        alias = "alice",
        pubFp = sender.pubFp,
        clientSeq = clientSeq,
        t = if (isManifest) "photo" else "",
        meta = meta,
        ttl = timing.ttlSec,
        expiresAtMs = timing.expiresAtMs,
        epoch = 0,
        parentHashes = emptyList(),
        ts = timing.tsMs,
        encPub = sender.encPub,
        roomFp = roomFp,
      )
      val sig = CryptoEngine.signEnvelope(sender.privateKey, canonical)
      val envObj = buildJsonObject {
        put("v", JsonPrimitive(4))
        put("kind", JsonPrimitive(kind))
        put("t", JsonPrimitive(if (isManifest) "photo" else ""))
        put("alias", JsonPrimitive("alice"))
        put("pub", JsonPrimitive(sender.pub))
        put("pubFp", JsonPrimitive(sender.pubFp))
        put("encPub", JsonPrimitive(sender.encPub))
        put("sig", JsonPrimitive(sig))
        put("clientSeq", JsonPrimitive(clientSeq))
        put("ts", JsonPrimitive(timing.tsMs))
        put("parentHashes", buildJsonArray {})
        put("ttl", JsonPrimitive(timing.ttlSec))
        put("expiresAtMs", JsonPrimitive(timing.expiresAtMs!!))
        put("epoch", JsonPrimitive(0))
        put("meta", meta)
      }
      val check = CryptoEngine.verifyPayloadEnvelope(envObj, roomFp, roomKdfVersion = 4)
      assertTrue("Block $step rejected: ${check.reason}", check.valid)
      assertEquals(synchronizedExpiresAtMs, check.expiresAtMs)

      decodedRows.add(
        DecodedBlock(
          id = check.blockId!!,
          height = (step + 1).toLong(),
          alias = "alice",
          pubFp = check.derivedPubFp,
          kind = kind,
          text = if (isManifest) "photo" else "",
          meta = meta,
          ttl = timing.ttlSec,
          expiresAtMs = check.expiresAtMs,
          hash = "h$step",
          prevHash = "g",
          nonce = 1L,
          createdAt = java.time.Instant.ofEpochMilli(timing.tsMs).toString(),
          mine = true,
          sigValid = check.valid,
          blockId = check.blockId,
        ),
      )
    }

    val folded = ChainEngine.foldBlocks(
      decodedRows,
      sender.pubFp,
      "alice",
      nowMs = baseNowMs + 10_000L,
    )
    assertEquals(0, folded.hiddenInvalidCount)
    val assembledEntry = folded.mediaItems[prepared.mediaId]
    assertNotNull(assembledEntry)
    assertTrue(assembledEntry!!.isComplete)
    assertArrayEquals(payload, MediaAssembler.reassembleMedia(assembledEntry, roomFp))

    // Edge case: < 1s remaining still aligns strictly
    val lastMoment = MediaUploadPolicy.resolveEnvelopeTiming(
      nowMs = synchronizedExpiresAtMs - 500L,
      effectiveTtlSec = mediaTtlSec,
      fixedExpiresAtMs = synchronizedExpiresAtMs,
    )
    assertEquals(1, lastMoment.ttlSec)
    assertEquals(synchronizedExpiresAtMs, lastMoment.tsMs + 1_000L)

    // Edge case: elapsed burn timer throws cleanly
    var elapsedThrew = false
    try {
      MediaUploadPolicy.resolveEnvelopeTiming(
        nowMs = synchronizedExpiresAtMs,
        effectiveTtlSec = mediaTtlSec,
        fixedExpiresAtMs = synchronizedExpiresAtMs,
      )
    } catch (_: IllegalStateException) {
      elapsedThrew = true
    }
    assertTrue(elapsedThrew)

    // Suppress unused local warning cleanly
    assertNotNull(json)
    prepared.wipe()
    sender.wipe()
  }

  @Test
  fun torCallTimeoutsRetryBehaviorAndErrorDiagnostics() = kotlinx.coroutines.runBlocking {
    assertEquals(20_000L, CallRules.CALL_LAN_CONNECT_TIMEOUT_MS)
    assertEquals(65_000L, CallRules.CALL_TOR_CONNECT_TIMEOUT_MS)
    assertEquals(24, CallRules.CALL_TOR_MAX_RETRY_ATTEMPTS)
    assertEquals(30_000L, CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS)
    assertEquals(60, CallRules.CALL_OFFER_TTL_SEC)
    assertEquals(60_000L, CallRules.CALL_OFFER_MAX_AGE_MS)
    assertEquals(65_000L, CallRules.connectTimeoutMsFor(io.openbit.net.CallTransportMode.TOR_ONION))
    assertEquals(20_000L, CallRules.connectTimeoutMsFor(io.openbit.net.CallTransportMode.LAN_DIRECT))

    // Retryable vs non-retryable Tor connect errors
    assertTrue(CallRules.isRetryableTorConnectError("SOCKS5 CONNECT failed (code 3)"))
    assertTrue(CallRules.isRetryableTorConnectError("SOCKS5 CONNECT failed (code 4)"))
    assertTrue(CallRules.isRetryableTorConnectError("SOCKS5 CONNECT failed (code 1)"))
    assertTrue(CallRules.isRetryableTorConnectError("SOCKS5 CONNECT failed (code 5)"))
    assertTrue(CallRules.isRetryableTorConnectError("SOCKS5 CONNECT failed (code 6)"))
    assertTrue(CallRules.isRetryableTorConnectError("Read timed out"))
    assertFalse(CallRules.isRetryableTorConnectError("Invalid Tor .onion endpoint"))
    assertFalse(CallRules.isRetryableTorConnectError("Tor proxy required for .onion call"))
    assertTrue(CallRules.describeTorConnectFailure("SOCKS5 CONNECT failed (code 3)", 2).contains("network unreachable"))

    // Retry succeeds on attempt 3 after SOCKS5 0x04 and 0x01
    var clock = 0L
    val seenAttempts = ArrayList<Int>()
    val delays = ArrayList<Long>()
    val okRes = CallRules.connectTorWithRetry(
      deadlineMs = 65_000L,
      retryDelayMs = 2_500L,
      clockFn = { clock },
      delayFn = { d ->
        delays.add(d)
        clock += d
      },
      onAttempt = { attempt, _ -> seenAttempts.add(attempt) },
      dialFn = { attempt, _ ->
        when (attempt) {
          1 -> throw IllegalStateException("SOCKS5 CONNECT failed (code 4)")
          2 -> throw IllegalStateException("SOCKS5 CONNECT failed (code 1)")
          else -> "socket-ok"
        }
      },
    )
    assertTrue(okRes.isSuccess)
    assertEquals("socket-ok" to 3, okRes.getOrThrow())
    assertEquals(listOf(1, 2, 3), seenAttempts)
    assertEquals(listOf(2_500L, 2_500L), delays)

    // Non-retryable error aborts immediately on attempt 1
    var nonRetryCount = 0
    val failImmediate = CallRules.connectTorWithRetry(
      deadlineMs = 65_000L,
      clockFn = { 0L },
      delayFn = { throw AssertionError("Should not delay on non-retryable error") },
      dialFn = { _, _ ->
        nonRetryCount += 1
        throw IllegalArgumentException("Invalid Tor .onion endpoint")
      },
    )
    assertTrue(failImmediate.isFailure)
    assertEquals(1, nonRetryCount)
    assertTrue(failImmediate.exceptionOrNull()!!.message!!.contains("Invalid Tor .onion"))

    // Exhausting deadline produces honest HSDir timeout failure
    var exhaustClock = 0L
    val exhaustRes = CallRules.connectTorWithRetry(
      deadlineMs = 6_000L,
      retryDelayMs = 2_500L,
      clockFn = { exhaustClock },
      delayFn = { d -> exhaustClock += d },
      dialFn = { _, _ -> throw IllegalStateException("SOCKS5 CONNECT failed (code 4)") },
    )
    assertTrue(exhaustRes.isFailure)
    val exhaustMsg = exhaustRes.exceptionOrNull()!!.message!!
    assertTrue("Expected HSDir timeout diagnostic, got: $exhaustMsg", exhaustMsg.contains("HSDir timeout"))
    assertTrue(exhaustMsg.contains("3 attempts"))

    // CancellationException propagates cleanly without retrying
    var cancelled = false
    try {
      CallRules.connectTorWithRetry(
        deadlineMs = 65_000L,
        clockFn = { 0L },
        delayFn = { throw AssertionError("Should not retry cancellation") },
        dialFn = { _, _ -> throw kotlinx.coroutines.CancellationException("hangup") },
      )
    } catch (_: kotlinx.coroutines.CancellationException) {
      cancelled = true
    }
    assertTrue(cancelled)

    // CallUiState.Connecting exposes statusDetail
    val connecting = io.openbit.net.CallUiState.Connecting(
      callId = "c1",
      peerAlias = "bob",
      peerPubFp = "b".repeat(64),
      safetyNumber = "1234",
      peerVerified = false,
      mode = io.openbit.net.CallTransportMode.TOR_ONION,
      statusDetail = "Connecting over Tor (attempt 2/12)…",
    )
    assertEquals("Connecting over Tor (attempt 2/12)…", connecting.statusDetail)
  }

  @Test
  fun mediaDetailedReassemblyAndFetchStateTrackerLifecycle() {
    val roomFp = CryptoEngine.sha256Hex("media-detail-room")
    val sender = CryptoEngine.createIdentity()
    val payload = ByteArray(20_000) { (it * 17 and 0xFF).toByte() }
    val prepared = MediaAssembler.prepareEncryptedChunks(
      rawBytes = payload,
      roomFp = roomFp,
      maxBytes = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
    )
    val manifest = MediaManifestInfo(
      mediaId = prepared.mediaId,
      mediaType = "image",
      mime = "image/webp",
      fileKeyB64 = prepared.fileKeyB64,
      totalBytes = prepared.totalBytes,
      totalChunks = prepared.chunks.size,
      plainSha256 = prepared.plainSha256,
      senderPubFp = sender.pubFp,
      blockHeight = 10L,
    )
    val chunksMap = prepared.chunks.mapIndexed { idx, box ->
      idx to MediaChunkRef(
        mediaId = prepared.mediaId,
        chunkIndex = idx,
        totalChunks = prepared.chunks.size,
        ivB64 = box.iv,
        ctB64 = box.ct,
        cipherSha256 = box.cipherSha256,
        senderPubFp = sender.pubFp,
      )
    }.toMap()
    val completeEntry = MediaAssemblyEntry(mediaId = prepared.mediaId, manifest = manifest, chunks = chunksMap)

    // 1. Detailed reassembly success + specific failure reasons
    val ok = MediaAssembler.reassembleMediaDetailed(completeEntry, roomFp)
    assertTrue(ok is MediaReassemblyResult.Success)
    assertArrayEquals(payload, (ok as MediaReassemblyResult.Success).bytes)

    val partialEntry = completeEntry.copy(chunks = chunksMap.filterKeys { it < 2 })
    val missRes = MediaAssembler.reassembleMediaDetailed(partialEntry, roomFp)
    assertTrue(missRes is MediaReassemblyResult.Failure)
    assertTrue((missRes as MediaReassemblyResult.Failure).reason.contains("Missing chunks"))

    val wrongRoom = MediaAssembler.reassembleMediaDetailed(completeEntry, "a".repeat(64))
    assertTrue(wrongRoom is MediaReassemblyResult.Failure)
    assertTrue((wrongRoom as MediaReassemblyResult.Failure).reason.contains("Chunk 1"))

    val badShaManifest = manifest.copy(plainSha256 = "0".repeat(64))
    val badShaRes = MediaAssembler.reassembleMediaDetailed(completeEntry.copy(manifest = badShaManifest), roomFp)
    assertTrue(badShaRes is MediaReassemblyResult.Failure)
    assertEquals("SHA-256 mismatch", (badShaRes as MediaReassemblyResult.Failure).reason)

    val burnedRes = MediaAssembler.reassembleMediaDetailed(completeEntry.copy(manifest = manifest.copy(burned = true)), roomFp)
    assertTrue(burnedRes is MediaReassemblyResult.Failure)
    assertTrue((burnedRes as MediaReassemblyResult.Failure).reason.contains("burned"))

    // 2. State tracker lifecycle: DOWNLOADING -> stall auto-recover -> MISSING_CHUNKS -> retry -> DECRYPTING -> FAILED -> retry -> READY -> eviction
    val tracker = MediaFetchStateTracker(stallTimeoutMs = 25_000L)
    val id = prepared.mediaId

    val r0 = tracker.reconcile(mapOf(id to partialEntry.copy(chunks = emptyMap())), emptySet(), nowMs = 0L)
    assertEquals(MediaFetchPhase.DOWNLOADING, r0.states[id]!!.phase)
    assertEquals(0, r0.states[id]!!.receivedChunks)
    assertTrue(r0.autoRecoverIds.isEmpty())

    // Progress at 10s resets stall clock
    val r1 = tracker.reconcile(mapOf(id to partialEntry), emptySet(), nowMs = 10_000L)
    assertEquals(MediaFetchPhase.DOWNLOADING, r1.states[id]!!.phase)
    assertEquals(2, r1.states[id]!!.receivedChunks)

    // Still waiting at 34s (24s since last progress)
    val r2 = tracker.reconcile(mapOf(id to partialEntry), emptySet(), nowMs = 34_000L)
    assertEquals(MediaFetchPhase.DOWNLOADING, r2.states[id]!!.phase)
    assertTrue(r2.autoRecoverIds.isEmpty())

    // Stall at 35s (25s since progress) triggers ONE auto-recovery sweep
    val r3 = tracker.reconcile(mapOf(id to partialEntry), emptySet(), nowMs = 35_000L)
    assertEquals(listOf(id), r3.autoRecoverIds)
    assertEquals(MediaFetchPhase.DOWNLOADING, r3.states[id]!!.phase)
    assertTrue(r3.states[id]!!.recoveryAttempted)

    // Still stalled at 60s -> transitions to honest MISSING_CHUNKS (no infinite spinner!)
    val r4 = tracker.reconcile(mapOf(id to partialEntry), emptySet(), nowMs = 60_000L)
    assertEquals(MediaFetchPhase.MISSING_CHUNKS, r4.states[id]!!.phase)
    assertTrue(r4.autoRecoverIds.isEmpty())

    // Manual retry with markRecoveryAttempted=true transitions straight back to MISSING_CHUNKS if sweep yields no new chunks.
    tracker.resetForManualRetry(id, receivedChunks = 2, totalChunks = 3, nowMs = 61_000L, markRecoveryAttempted = true)
    assertEquals(MediaFetchPhase.DOWNLOADING, tracker.snapshot()[id]!!.phase)
    assertTrue(tracker.snapshot()[id]!!.recoveryAttempted)
    assertTrue(tracker.markRecoveryFinished(mapOf(id to 2), mapOf(id to partialEntry), nowMs = 61_500L))
    assertEquals(MediaFetchPhase.MISSING_CHUNKS, tracker.snapshot()[id]!!.phase)

    // Offline manual retry surfaces immediate offline reason.
    tracker.markMissingChunks(id, receivedChunks = 2, totalChunks = 3, reason = "Offline — reconnect to retry", nowMs = 61_600L)
    assertEquals(MediaFetchPhase.MISSING_CHUNKS, tracker.snapshot()[id]!!.phase)
    assertEquals("Offline — reconnect to retry", tracker.snapshot()[id]!!.reason)

    // Manual retry re-arms downloading & recovery
    tracker.resetForManualRetry(id, receivedChunks = 2, totalChunks = 3, nowMs = 61_700L)
    assertEquals(MediaFetchPhase.DOWNLOADING, tracker.snapshot()[id]!!.phase)
    assertFalse(tracker.snapshot()[id]!!.recoveryAttempted)

    // Final chunk arrives -> DECRYPTING
    val r5 = tracker.reconcile(mapOf(id to completeEntry), emptySet(), nowMs = 62_000L)
    assertEquals(MediaFetchPhase.DECRYPTING, r5.states[id]!!.phase)

    // Decryption failure stays FAILED (skips infinite re-attempt until manual retry)
    tracker.markDecryptFailed(id, "SHA-256 mismatch", receivedChunks = 3, totalChunks = 3, nowMs = 62_500L)
    assertTrue(tracker.shouldSkipDecrypt(id, receivedChunks = 3))
    val r6 = tracker.reconcile(mapOf(id to completeEntry), emptySet(), nowMs = 70_000L)
    assertEquals(MediaFetchPhase.FAILED, r6.states[id]!!.phase)
    assertEquals("SHA-256 mismatch", r6.states[id]!!.reason)

    // Manual retry clears FAILED so decryption can run again -> READY
    tracker.resetForManualRetry(id, receivedChunks = 3, totalChunks = 3, nowMs = 71_000L)
    assertFalse(tracker.shouldSkipDecrypt(id, receivedChunks = 3))
    tracker.markDecryptSucceeded(id, receivedChunks = 3, totalChunks = 3, nowMs = 71_100L)
    assertEquals(MediaFetchPhase.READY, tracker.reconcile(mapOf(id to completeEntry), setOf(id), nowMs = 72_000L).states[id]!!.phase)

    // Burned/removed entry evicted cleanly
    assertTrue(tracker.reconcile(emptyMap(), emptySet(), nowMs = 73_000L).states.isEmpty())

    prepared.wipe()
    sender.wipe()
  }
}
