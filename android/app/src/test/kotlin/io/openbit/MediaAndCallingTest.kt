package io.openbit

import io.openbit.crypto.CryptoEngine
import io.openbit.media.MediaAssembler
import io.openbit.media.MediaTempCache
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.VoiceWaveform
import io.openbit.state.MediaAssemblyEntry
import io.openbit.state.MediaChunkRef
import io.openbit.state.MediaManifestInfo
import io.openbit.net.CallCryptoSession
import io.openbit.net.CallFrameType
import io.openbit.net.CallNetworkUtils
import io.openbit.net.ImaAdpcmCodec
import io.openbit.net.ReplayWindow
import io.openbit.state.ChainEngine
import io.openbit.state.DecodedBlock
import io.openbit.state.PayloadV4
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
}
