package io.openbit

import io.openbit.crypto.CryptoEngine
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.NostrMeshTransport
import io.openbit.net.RelayHealthTracker
import io.openbit.net.TransportBackend
import io.openbit.net.TransportClient
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class NostrMeshTest {
  private class LocalTestNostrRelay {
    val ss = ServerSocket(0)
    val port: Int get() = ss.localPort
    val url: String get() = "ws://127.0.0.1:$port"
    val storedEvents = ConcurrentHashMap<String, JsonObject>()
    val connectionCount = AtomicInteger(0)
    val closeSubCount = AtomicInteger(0)
    private val clientSockets = ConcurrentHashMap.newKeySet<Socket>()
    @Volatile var acceptEvents = true
    @Volatile var sendClosedOnReq = false
    @Volatile var dropNextEventOnce = false
    @Volatile var dropNextReqOnce = false
    @Volatile var ignoreEvents = false
    @Volatile var maxContentChars = Int.MAX_VALUE
    @Volatile var closeCodeOnOversize: Int? = null
    @Volatile var closeReasonOnOversize: String = ""
    @Volatile var noticeBeforeDrop: String? = null
    @Volatile var sendNoticeOnly = false
    @Volatile var sendNoticeThenEof = false
    @Volatile var sendNonPrimitiveNotice = false

    init {
      thread(isDaemon = true) {
        while (!ss.isClosed) {
          val sock = try {
            ss.accept()
          } catch (_: Exception) {
            break
          }
          connectionCount.incrementAndGet()
          clientSockets.add(sock)
          thread(isDaemon = true) {
            try {
              sock.use { s ->
              val inp = s.getInputStream()
              val out = s.getOutputStream()
              val headBuf = ByteArrayOutputStream()
              while (true) {
                val b = inp.read()
                if (b == -1) return@thread
                headBuf.write(b)
                val arr = headBuf.toByteArray()
                val n = arr.size
                if (n >= 4 && arr[n - 4] == '\r'.code.toByte() && arr[n - 3] == '\n'.code.toByte() &&
                  arr[n - 2] == '\r'.code.toByte() && arr[n - 1] == '\n'.code.toByte()
                ) break
              }
              val lines = String(headBuf.toByteArray(), Charsets.ISO_8859_1).split("\r\n")
              val wsKey = lines.first { it.lowercase().startsWith("sec-websocket-key:") }.substringAfter(':').trim()
              val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1")
                  .digest("${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".toByteArray(Charsets.US_ASCII)),
              )
              out.write(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n"
                  .toByteArray(Charsets.ISO_8859_1),
              )
              out.flush()

              fun sendText(txt: String) {
                val payload = txt.toByteArray(Charsets.UTF_8)
                if (payload.size < 126) {
                  out.write(byteArrayOf(0x81.toByte(), payload.size.toByte()))
                } else {
                  out.write(byteArrayOf(0x81.toByte(), 126.toByte(), ((payload.size ushr 8) and 0xFF).toByte(), (payload.size and 0xFF).toByte()))
                }
                out.write(payload)
                out.flush()
              }

              while (true) {
                val b0 = inp.read()
                if (b0 == -1) break
                val b1 = inp.read()
                if (b1 == -1) break
                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var len = b1 and 0x7F
                if (len == 126) len = (inp.read() shl 8) or inp.read()
                val mask = if (masked) ByteArray(4).also { inp.readNBytes(it, 0, 4) } else null
                val payload = ByteArray(len).also { inp.readNBytes(it, 0, len) }
                if (mask != null) {
                  for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
                }
                if (opcode == 0x8) break
                val arr = Json.parseToJsonElement(String(payload, Charsets.UTF_8)) as JsonArray
                when (arr[0].jsonPrimitive.content) {
                  "EVENT" -> {
                    if (dropNextEventOnce) {
                      dropNextEventOnce = false
                      break
                    }
                    if (ignoreEvents) {
                      val note = noticeBeforeDrop
                      if (sendNoticeThenEof && note != null) {
                        noticeBeforeDrop = null
                        sendText("""["NOTICE","$note"]""")
                        break
                      }
                      if (sendNoticeOnly && note != null) {
                        noticeBeforeDrop = null
                        sendText("""["NOTICE","$note"]""")
                      }
                      continue
                    }
                    val ev = arr[1].jsonObject
                    val id = ev["id"]!!.jsonPrimitive.content
                    val evContent = ev["content"]?.jsonPrimitive?.content.orEmpty()
                    if (evContent.length > maxContentChars) {
                      val code = closeCodeOnOversize
                      if (code != null) {
                        val reasonBytes = closeReasonOnOversize.toByteArray(Charsets.UTF_8)
                        val framePayload = ByteArray(2 + reasonBytes.size)
                        framePayload[0] = ((code ushr 8) and 0xFF).toByte()
                        framePayload[1] = (code and 0xFF).toByte()
                        System.arraycopy(reasonBytes, 0, framePayload, 2, reasonBytes.size)
                        out.write(byteArrayOf(0x88.toByte(), framePayload.size.toByte()))
                        out.write(framePayload)
                        out.flush()
                        break
                      }
                      sendText("""["OK","$id",false,"content too long"]""")
                      continue
                    }
                    if (acceptEvents) {
                      storedEvents[id] = ev
                      if (sendNonPrimitiveNotice) {
                        sendText("""["NOTICE",{"info":"ignored"}]""")
                      }
                      sendText("""["OK","$id",true,""]""")
                    } else {
                      sendText("""["OK","$id",false,"blocked"]""")
                    }
                  }
                  "CLOSE" -> {
                    closeSubCount.incrementAndGet()
                  }
                  "REQ" -> {
                    if (dropNextReqOnce) {
                      dropNextReqOnce = false
                      break
                    }
                    val subId = arr[1].jsonPrimitive.content
                    if (sendClosedOnReq) {
                      sendText("""["CLOSED","$subId","rate-limited"]""")
                      continue
                    }
                    val filter = arr[2].jsonObject
                    val dTags = (filter["#d"] as? JsonArray)?.mapNotNull { it.jsonPrimitive.content }?.toSet() ?: emptySet()
                    val since = filter["since"]?.jsonPrimitive?.long ?: 0L
                    for (ev in storedEvents.values) {
                      val createdAt = ev["created_at"]?.jsonPrimitive?.long ?: 0L
                      if (since > 0L && createdAt < since) continue
                      val evD = (ev["tags"] as? JsonArray)
                        ?.firstOrNull { (it as? JsonArray)?.getOrNull(0)?.jsonPrimitive?.content == "d" }
                        ?.jsonArray?.getOrNull(1)?.jsonPrimitive?.content
                      if (dTags.isNotEmpty() && evD !in dTags) continue
                      sendText(Json.encodeToString(JsonArray.serializer(), buildJsonArray {
                        add(JsonPrimitive("EVENT"))
                        add(JsonPrimitive(subId))
                        add(ev)
                      }))
                    }
                    sendText("""["EOSE","$subId"]""")
                  }
                }
              }
            }
            } finally {
              clientSockets.remove(sock)
            }
          }
        }
      }
    }

    fun dropClients() {
      for (s in clientSockets.toList()) {
        try {
          s.close()
        } catch (_: Exception) {
        }
      }
    }

    fun close() {
      dropClients()
      try {
        ss.close()
      } catch (_: Exception) {
      }
    }
  }

  @Test
  fun ephemeralKeysUnlinkableAndTimestampJitterBounded() {
    val bundle = CryptoEngine.deriveRoomBundle("amber beacon cipher drift", version = "v4")
    val nowMs = 1_767_225_600_000L
    val pubkeys = HashSet<String>()
    repeat(10) { i ->
      val sealed = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"v":1,"msg":$i}""", CryptoEngine.epochAad(bundle))
      val ev = NostrMeshProtocol.createEphemeralNostrEvent(
        ciphertext = sealed.ciphertext,
        iv = sealed.iv,
        tagKeyBytes = bundle.tagKeyBytes,
        nowMs = nowMs,
        jitterWindowSec = 300,
        powBits = 4,
      )
      val parsed = NostrMeshProtocol.parseNostrWrappedBlock(ev)!!
      pubkeys.add(parsed.outerPubkey)
      val baseSec = nowMs / 1000L
      assertTrue(parsed.createdAtSec in (baseSec - 300L)..(baseSec + 300L))
    }
    assertEquals(10, pubkeys.size)
  }

  @Test
  fun failClosedTorEnforcementAndDayTagRotation() {
    var blockedDirect = false
    try {
      NostrMeshTransport(
        rawRelays = listOf("wss://relay.damus.io"),
        proxyUrl = "",
        allowDirect = false,
      )
    } catch (_: IllegalStateException) {
      blockedDirect = true
    }
    assertTrue(blockedDirect)

    // .onion filtered out when no proxy, or rejected if explicit
    var blockedOnion = false
    try {
      NostrMeshTransport(
        rawRelays = listOf("ws://gpatxsm6gqqehe4i7ibqihhtannmhzxrj3zcp7vxrresj4hpeypdrdyd.onion"),
        proxyUrl = "",
        allowDirect = true,
      )
    } catch (_: IllegalArgumentException) {
      blockedOnion = true
    }
    assertTrue(blockedOnion)

    // Day tag rotation across UTC midnight
    val bundle = CryptoEngine.deriveRoomBundle("amber beacon cipher drift", version = "v4")
    val beforeMidnight = 20_445L * 86_400_000L + 86_000_000L
    val tags = NostrMeshProtocol.getSubscriptionDayTags(bundle.tagKeyBytes, beforeMidnight)
    assertEquals(3, tags.size)
    assertNotEquals(tags[0], tags[1])
    assertNotEquals(tags[1], tags[2])

    // TransportClient supports NOSTR_MESH backend cleanly
    val tc = TransportClient(
      proxyUrl = "",
      backend = TransportBackend.NOSTR_MESH,
      nostrRelays = listOf("ws://127.0.0.1:19999"),
      allowDirect = false,
    )
    assertTrue(tc.isNostrMesh)
    assertEquals("nostr-mesh", tc.modeLabel)
    tc.close()

    // Forged event rejected by parseNostrWrappedBlock
    val validEv = NostrMeshProtocol.createEphemeralNostrEvent(
      ciphertext = "Y3Q=",
      iv = "aXY=",
      tagKeyBytes = bundle.tagKeyBytes,
      powBits = 0,
    )
    val tamperedEv = JsonObject(validEv + ("content" to JsonPrimitive("""{"v":1,"ct":"BAD","iv":"aXY="}""")))
    assertNull(NostrMeshProtocol.parseNostrWrappedBlock(tamperedEv))
  }

  @Test
  fun multiRelayQuorumSurvivesTwoDroppedRelaysAndDeduplicates() = runBlocking {
    val r1 = LocalTestNostrRelay()
    val r2 = LocalTestNostrRelay()
    val r3 = LocalTestNostrRelay()
    try {
      val bundle = CryptoEngine.deriveRoomBundle("multi relay quorum test secret", version = "v4")
      val alice = NostrMeshTransport(
        rawRelays = listOf(r1.url, r2.url, r3.url),
        minAcks = 2,
        fanout = 3,
        powBits = 4,
      )
      val bob = NostrMeshTransport(
        rawRelays = listOf(r1.url, r2.url, r3.url),
        minAcks = 2,
        fanout = 3,
        powBits = 4,
      )

      val s1 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"msg-one"}""", CryptoEngine.epochAad(bundle))
      val p1 = alice.publishSealedBlock(s1.ciphertext, s1.iv, bundle.tagKeyBytes)
      assertTrue(p1.ackedRelays.size >= 2)

      // Drop 2 of 3 relays mid-chat (r1 and r2 closed; only r3 survives)
      r1.close()
      r2.close()

      // Bob fetches from remaining healthy relay r3 and deduplicates
      val fetched1 = bob.fetchSealedBlocks(bundle.tagKeyBytes)
      assertEquals(1, fetched1.blocks.size)
      assertEquals(p1.innerHash, fetched1.blocks[0].innerHash)
      assertEquals(1, fetched1.healthyRelays)
      val opened1 = CryptoEngine.openRaw(
        bundle.aesKeyBytes,
        fetched1.blocks[0].ciphertext,
        fetched1.blocks[0].iv,
        CryptoEngine.epochAad(bundle),
      )
      assertTrue(opened1!!.contains("msg-one"))

      alice.close()
      bob.close()
    } finally {
      r1.close()
      r2.close()
      r3.close()
    }
  }

  @Test
  fun closedSubscriptionAndHealthTrackerAndDefaultFanout() = runBlocking {
    assertTrue(NostrMeshProtocol.DEFAULT_FANOUT >= NostrMeshProtocol.DEFAULT_NOSTR_RELAYS.size)
    val directPool = NostrMeshProtocol.normalizeRelayPool(null, hasProxy = false)
    assertTrue(directPool.none { NostrMeshProtocol.isOnionUrl(it) })
    assertTrue(directPool.size >= 6)

    val tracker = RelayHealthTracker(listOf("wss://a.example", "wss://b.example"))
    tracker.recordFailure("wss://a.example", nowMs = 1_000L)
    val selected = tracker.selectRelays(listOf("wss://a.example", "wss://b.example"), limit = 1, nowMs = 2_000L)
    assertEquals(listOf("wss://b.example"), selected)

    val rClosed = LocalTestNostrRelay()
    rClosed.sendClosedOnReq = true
    try {
      val bundle = CryptoEngine.deriveRoomBundle("closed sub kotlin test", version = "v4")
      val client = NostrMeshTransport(
        rawRelays = listOf(rClosed.url),
        opTimeoutMs = 6_000L,
      )
      val t0 = System.currentTimeMillis()
      val res = client.fetchSealedBlocks(bundle.tagKeyBytes)
      val elapsed = System.currentTimeMillis() - t0
      assertEquals(0, res.healthyRelays)
      assertEquals(0, res.blocks.size)
      assertTrue("Expected CLOSED to return promptly, took ${elapsed}ms", elapsed < 2_000L)
      client.close()
    } finally {
      rClosed.close()
    }
  }

  @Test
  fun pooledWebSocketsReuseConnectionsAndRecoverFromDrop() = runBlocking {
    val relay = LocalTestNostrRelay()
    try {
      val bundle = CryptoEngine.deriveRoomBundle("websocket pooling test secret", version = "v4")
      val client = NostrMeshTransport(
        rawRelays = listOf(relay.url),
        minAcks = 1,
        fanout = 1,
        powBits = 0,
      )

      // Multiple sequential publishes and fetches reuse a single pooled WebSocket
      val s1 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"pool-1"}""", CryptoEngine.epochAad(bundle))
      val s2 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"pool-2"}""", CryptoEngine.epochAad(bundle))
      client.publishSealedBlock(s1.ciphertext, s1.iv, bundle.tagKeyBytes)
      repeat(5) {
        val fetched = client.fetchSealedBlocks(bundle.tagKeyBytes)
        assertEquals(1, fetched.blocks.size)
      }
      client.publishSealedBlock(s2.ciphertext, s2.iv, bundle.tagKeyBytes)

      // Concurrent publish + fetch also multiplex over the same single pooled connection
      val s3 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"pool-3"}""", CryptoEngine.epochAad(bundle))
      val concurrentRes = awaitAll(
        async { client.publishSealedBlock(s3.ciphertext, s3.iv, bundle.tagKeyBytes); true },
        async { client.fetchSealedBlocks(bundle.tagKeyBytes).blocks.size >= 2 },
      )
      assertTrue(concurrentRes.all { it })
      assertEquals(1, relay.connectionCount.get())
      assertEquals(1, client.pooledConnectionCount)
      assertTrue(relay.closeSubCount.get() >= 5)

      // Simulate relay dropping the reused connection mid-REQ (exercises stale-connection retry)
      relay.dropNextReqOnce = true
      val afterDrop = client.fetchSealedBlocks(bundle.tagKeyBytes)
      assertEquals(3, afterDrop.blocks.size)
      assertEquals(2, relay.connectionCount.get())
      assertEquals(1, client.pooledConnectionCount)

      // Simulate relay dropping the reused connection mid-EVENT (exercises publish-side stale retry)
      relay.dropNextEventOnce = true
      val s4 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"pool-4"}""", CryptoEngine.epochAad(bundle))
      val pubAfterDrop = client.publishSealedBlock(s4.ciphertext, s4.iv, bundle.tagKeyBytes)
      assertEquals(1, pubAfterDrop.ackedRelays.size)
      assertEquals(3, relay.connectionCount.get())
      assertEquals(4, client.fetchSealedBlocks(bundle.tagKeyBytes).blocks.size)

      client.close()
      assertEquals(0, client.pooledConnectionCount)
    } finally {
      relay.close()
    }
  }

  @Test
  fun closeTransportUnblocksAndRejectsPublishWithoutHanging() = runBlocking {
    val silentRelay = LocalTestNostrRelay()
    silentRelay.ignoreEvents = true
    try {
      val bundle = CryptoEngine.deriveRoomBundle("close unblocks publish test", version = "v4")
      val client = NostrMeshTransport(
        rawRelays = listOf(silentRelay.url),
        minAcks = 1,
        fanout = 1,
        powBits = 0,
        opTimeoutMs = 15_000L,
      )
      val s1 = CryptoEngine.sealRaw(bundle.aesKeyBytes, """{"t":"in-flight"}""", CryptoEngine.epochAad(bundle))
      val pending = async {
        try {
          client.publishSealedBlock(s1.ciphertext, s1.iv, bundle.tagKeyBytes)
          false
        } catch (_: IllegalStateException) {
          true
        }
      }
      Thread.sleep(100)
      val t0 = System.currentTimeMillis()
      client.close()
      assertTrue(pending.await())
      assertTrue("close() should unblock in-flight publish immediately", System.currentTimeMillis() - t0 < 2_000L)

      var rejectedAfterClose = false
      try {
        client.publishSealedBlock(s1.ciphertext, s1.iv, bundle.tagKeyBytes)
      } catch (_: IllegalStateException) {
        rejectedAfterClose = true
      }
      assertTrue(rejectedAfterClose)
    } finally {
      silentRelay.close()
    }
  }

  @Test
  fun pooledFetchWebSocketsReuseConnectionsAndRecoverFromDrop() = runBlocking {
    val relay = LocalTestNostrRelay()
    try {
      val bundle = CryptoEngine.deriveRoomBundle("websocket fetch pooling test secret", version = "v4")
      val client = NostrMeshTransport(
        rawRelays = listOf(relay.url),
        minAcks = 1,
        fanout = 1,
        powBits = 0,
      )

      // Sequential and concurrent fetches reuse a single pooled WebSocket and send CLOSE
      repeat(5) {
        val fetched = client.fetchSealedBlocks(bundle.tagKeyBytes)
        assertEquals(0, fetched.blocks.size)
        assertEquals(1, fetched.healthyRelays)
      }
      val concurrent = awaitAll(
        async { client.fetchSealedBlocks(bundle.tagKeyBytes).healthyRelays },
        async { client.fetchSealedBlocks(bundle.tagKeyBytes).healthyRelays },
      )
      assertEquals(listOf(1, 1), concurrent)
      assertEquals(1, relay.connectionCount.get())
      assertEquals(1, client.pooledConnectionCount)
      assertTrue(relay.closeSubCount.get() >= 7)

      // Simulate relay dropping the idle connection; client transparently reconnects
      relay.dropClients()
      Thread.sleep(100)
      val afterDrop = client.fetchSealedBlocks(bundle.tagKeyBytes)
      assertEquals(1, afterDrop.healthyRelays)
      assertEquals(2, relay.connectionCount.get())
      assertEquals(1, client.pooledConnectionCount)

      client.close()
      assertEquals(0, client.pooledConnectionCount)
    } finally {
      relay.close()
    }
  }

  @Test
  fun largeMediaPayloadsSizeRejectionClose1009AndNoticeDiagnostics() = runBlocking {
    val rAccept = LocalTestNostrRelay()
    val rRejectSize = LocalTestNostrRelay().apply { maxContentChars = 8_196 }
    val rClose1009 = LocalTestNostrRelay().apply {
      maxContentChars = 8_196
      closeCodeOnOversize = 1009
      closeReasonOnOversize = "Message too big"
    }
    val rNotice = LocalTestNostrRelay().apply {
      ignoreEvents = true
      sendNoticeOnly = true
    }
    try {
      val bundle = CryptoEngine.deriveRoomBundle("media chunk nostr diagnostics", version = "v4")
      val largeCiphertext = "A".repeat(19_224)
      val compactCiphertext = "B".repeat(5_484)
      val iv = "C".repeat(16)

      // 1. 19,224-char and 5,484-char ciphertexts succeed on accepting relay
      val acceptClient = NostrMeshTransport(
        rawRelays = listOf(rAccept.url),
        minAcks = 1,
        fanout = 1,
        powBits = 4,
      )
      val pLarge = acceptClient.publishSealedBlock(largeCiphertext, iv, bundle.tagKeyBytes)
      assertEquals(1, pLarge.ackedRelays.size)
      val pCompact = acceptClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
      assertEquals(1, pCompact.ackedRelays.size)
      assertEquals(2, acceptClient.fetchSealedBlocks(bundle.tagKeyBytes).blocks.size)
      acceptClient.close()

      // 2. Relay enforcing maxContentChars=8196 rejects 19,224-char payload with exact reason, accepts 5,484-char payload
      val sizeClient = NostrMeshTransport(
        rawRelays = listOf(rRejectSize.url, rClose1009.url),
        minAcks = 2,
        fanout = 2,
        powBits = 0,
      )
      // Warm pooled connections first so close 1009 happens on a reused socket
      assertEquals(2, sizeClient.fetchSealedBlocks(bundle.tagKeyBytes).healthyRelays)
      assertEquals(1, rClose1009.connectionCount.get())
      val largeErr = try {
        sizeClient.publishSealedBlock(largeCiphertext, iv, bundle.tagKeyBytes)
        null
      } catch (e: IllegalStateException) {
        e.message
      }
      assertTrue("Expected content too long in error, got: $largeErr", largeErr?.contains("content too long") == true)
      assertTrue("Expected close 1009 in error, got: $largeErr", largeErr?.contains("1009") == true)
      assertTrue("Expected Message too big in error, got: $largeErr", largeErr?.contains("Message too big") == true)
      // Close 1009 on a reused pooled socket must NOT reconnect & re-send the oversized event
      assertEquals(1, rClose1009.connectionCount.get())
      val compactRes = sizeClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
      assertEquals(2, compactRes.ackedRelays.size)
      sizeClient.close()

      // 3. NOTICE sent before timeout or TCP EOF is surfaced for that request and does not leak to the next request
      val noticeClient = NostrMeshTransport(
        rawRelays = listOf(rNotice.url),
        minAcks = 1,
        fanout = 1,
        powBits = 0,
        opTimeoutMs = 500L,
      )
      rNotice.noticeBeforeDrop = "event rejected by policy"
      val firstErr = try {
        noticeClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
        null
      } catch (e: IllegalStateException) {
        e.message
      }
      assertTrue("Expected NOTICE in timeout error, got: $firstErr", firstErr?.contains("event rejected by policy") == true)

      val secondErr = try {
        noticeClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
        null
      } catch (e: IllegalStateException) {
        e.message
      }
      assertTrue("Expected stale NOTICE not to leak, got: $secondErr", secondErr?.contains("event rejected by policy") == false)

      // NOTICE followed immediately by bare TCP EOF on a reused pooled socket must still surface the NOTICE without resend
      rNotice.sendNoticeOnly = false
      rNotice.sendNoticeThenEof = true
      assertEquals(1, noticeClient.fetchSealedBlocks(bundle.tagKeyBytes).healthyRelays)
      rNotice.noticeBeforeDrop = "event too large for relay"
      val eofConnsBefore = rNotice.connectionCount.get()
      val eofErr = try {
        noticeClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
        null
      } catch (e: IllegalStateException) {
        e.message
      }
      assertTrue("Expected NOTICE on EOF close, got: $eofErr", eofErr?.contains("event too large for relay") == true)
      assertEquals(eofConnsBefore, rNotice.connectionCount.get())
      noticeClient.close()

      // 4. Non-primitive NOTICE element must not crash readLoop
      val rMalformed = LocalTestNostrRelay().apply { sendNonPrimitiveNotice = true }
      try {
        val malformedClient = NostrMeshTransport(
          rawRelays = listOf(rMalformed.url),
          minAcks = 1,
          fanout = 1,
          powBits = 0,
        )
        val okRes = malformedClient.publishSealedBlock(compactCiphertext, iv, bundle.tagKeyBytes)
        assertEquals(1, okRes.ackedRelays.size)
        assertEquals(1, malformedClient.pooledConnectionCount)
        malformedClient.close()
      } finally {
        rMalformed.close()
      }
    } finally {
      rAccept.close()
      rRejectSize.close()
      rClose1009.close()
      rNotice.close()
    }
  }
}
