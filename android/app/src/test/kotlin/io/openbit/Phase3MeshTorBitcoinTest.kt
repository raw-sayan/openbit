package io.openbit

import io.openbit.btc.BtcEngine
import io.openbit.btc.SettlementState
import io.openbit.crypto.CryptoEngine
import io.openbit.net.BleGossipEngine
import io.openbit.net.BleMeshProtocol
import io.openbit.net.OnionRendezvousServer
import io.openbit.net.TorBridgeConfig
import io.openbit.net.TorBridgeMode
import io.openbit.net.TorBridgeProtocol
import io.openbit.net.TransportClient
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class Phase3MeshTorBitcoinTest {
  private val json = Json { ignoreUnknownKeys = true }

  private fun loadVectors(): kotlinx.serialization.json.JsonObject {
    val candidates = listOf(
      File("tests/vectors/protocol-v4.json"),
      File("../tests/vectors/protocol-v4.json"),
      File("../../tests/vectors/protocol-v4.json"),
    )
    val file = candidates.firstOrNull { it.exists() }
      ?: error("Unable to locate tests/vectors/protocol-v4.json from ${File(".").absolutePath}")
    return json.parseToJsonElement(file.readText()).jsonObject
  }

  private fun doubleSha256ReverseHex(bytes: ByteArray): String {
    val h1 = MessageDigest.getInstance("SHA-256").digest(bytes)
    val h2 = MessageDigest.getInstance("SHA-256").digest(h1)
    return CryptoEngine.toHex(h2.reversedArray())
  }

  @Test
  fun sharedVectorsBleMeshAndElectrumScripthashParity() {
    val vec = loadVectors()
    val bleVec = vec["bleMesh"]!!.jsonObject
    val tagKeyHex = bleVec["tagKeyHex"]!!.jsonPrimitive.content
    val tagKeyBytes = CryptoEngine.fromHex(tagKeyHex)
    val dayBucket = bleVec["dayBucket"]!!.jsonPrimitive.long
    val sampleCt = bleVec["sampleCiphertext"]!!.jsonPrimitive.content
    val sampleIv = bleVec["sampleIv"]!!.jsonPrimitive.content
    val expiresAtMs = bleVec["expiresAtMs"]!!.jsonPrimitive.long

    assertEquals(
      bleVec["serviceUuid"]!!.jsonPrimitive.content,
      BleMeshProtocol.deriveBleServiceUuid(tagKeyBytes, dayBucket).toString(),
    )
    assertEquals(
      bleVec["serviceUuidNext"]!!.jsonPrimitive.content,
      BleMeshProtocol.deriveBleServiceUuid(tagKeyBytes, dayBucket + 1L).toString(),
    )

    val single = BleMeshProtocol.chunkBlePacket(
      ciphertext = sampleCt,
      iv = sampleIv,
      tagKeyBytes = tagKeyBytes,
      expiresAtMs = expiresAtMs,
      maxHops = BleMeshProtocol.DEFAULT_MAX_HOPS,
      maxFrameBytes = BleMeshProtocol.MAX_FRAME_BYTES,
    )
    assertEquals(1, single.size)
    assertEquals(bleVec["singleChunkHex"]!!.jsonPrimitive.content, CryptoEngine.toHex(single[0]))

    val hop1 = BleMeshProtocol.prepareBleRelayFrame(single[0], nowMs = expiresAtMs - 10_000L)
    assertNotNull(hop1)
    assertEquals(bleVec["relayedHop1Hex"]!!.jsonPrimitive.content, CryptoEngine.toHex(hop1!!))
    val dec = BleMeshProtocol.decodeBleChunk(hop1, tagKeyBytes, nowMs = expiresAtMs - 10_000L)
    assertTrue(dec is BleMeshProtocol.ChunkDecodeResult.Valid)
    assertEquals(1, (dec as BleMeshProtocol.ChunkDecodeResult.Valid).hopCount)

    val multiCt = bleVec["multiCiphertext"]!!.jsonPrimitive.content
    val expectedMulti = bleVec["multiChunksHex"]!!.jsonArray.map { it.jsonPrimitive.content }
    val multi = BleMeshProtocol.chunkBlePacket(
      ciphertext = multiCt,
      iv = sampleIv,
      tagKeyBytes = tagKeyBytes,
    )
    assertEquals(expectedMulti.size, multi.size)
    assertTrue(multi.all { it.size <= BleMeshProtocol.MAX_FRAME_BYTES })
    assertEquals(expectedMulti, multi.map { CryptoEngine.toHex(it) })

    val elecVec = vec["electrumScripthash"]!!.jsonObject
    assertEquals(
      elecVec["p2wpkhScripthash"]!!.jsonPrimitive.content,
      BtcEngine.addressToElectrumScripthash(elecVec["p2wpkhAddr"]!!.jsonPrimitive.content),
    )
    assertEquals(
      elecVec["p2trScripthash"]!!.jsonPrimitive.content,
      BtcEngine.addressToElectrumScripthash(elecVec["p2trAddr"]!!.jsonPrimitive.content),
    )
  }

  @Test
  fun bleGossipReassemblyHopLimitTamperAndAntiDropResurrection() {
    val vec = loadVectors()
    val bleVec = vec["bleMesh"]!!.jsonObject
    val tagKeyBytes = CryptoEngine.fromHex(bleVec["tagKeyHex"]!!.jsonPrimitive.content)
    val wrongKeyBytes = CryptoEngine.fromHex("ff".repeat(32))
    val sampleCt = bleVec["sampleCiphertext"]!!.jsonPrimitive.content
    val sampleIv = bleVec["sampleIv"]!!.jsonPrimitive.content
    val expiresAtMs = bleVec["expiresAtMs"]!!.jsonPrimitive.long
    val multiCt = bleVec["multiCiphertext"]!!.jsonPrimitive.content

    val multi = BleMeshProtocol.chunkBlePacket(multiCt, sampleIv, tagKeyBytes)
    val mesh = BleGossipEngine(tagKeyBytes)

    // Out-of-order ingestion
    val r1 = mesh.ingestChunk(multi[1], fromPeer = "AA:BB:CC:DD:EE:01", nowMs = 1000L)
    assertTrue(r1.accepted)
    assertEquals("buffered", r1.reason)
    assertNotNull(r1.relayFrame)
    assertEquals(1, r1.relayFrame!![2].toInt() and 0xFF)

    // Duplicate chunk suppressed
    val dup = mesh.ingestChunk(multi[1], fromPeer = "AA:BB:CC:DD:EE:02", nowMs = 1000L)
    assertFalse(dup.accepted)
    assertEquals("duplicate_chunk", dup.reason)

    val r0 = mesh.ingestChunk(multi[0], fromPeer = "AA:BB:CC:DD:EE:01", nowMs = 1000L)
    assertTrue(r0.accepted)
    assertEquals("assembled", r0.reason)
    assertEquals(multiCt, r0.assembled?.ciphertext)
    assertEquals(sampleIv, r0.assembled?.iv)

    // Max hops = 5 stops further relay
    val single = BleMeshProtocol.chunkBlePacket(sampleCt, sampleIv, tagKeyBytes, expiresAtMs = expiresAtMs)
    var frame: ByteArray? = single[0]
    for (h in 0 until BleMeshProtocol.DEFAULT_MAX_HOPS) {
      frame = BleMeshProtocol.prepareBleRelayFrame(frame!!, nowMs = expiresAtMs - 10_000L)
      assertNotNull(frame)
      assertEquals(h + 1, frame!![2].toInt() and 0xFF)
    }
    assertNull(BleMeshProtocol.prepareBleRelayFrame(frame!!, nowMs = expiresAtMs - 10_000L))

    // Tampered payload and wrong key rejected
    val tampered = single[0].copyOf()
    tampered[BleMeshProtocol.HEADER_BYTES + 2] = (tampered[BleMeshProtocol.HEADER_BYTES + 2].toInt() xor 0xFF).toByte()
    val badMac = mesh.ingestChunk(tampered, nowMs = expiresAtMs - 10_000L)
    assertFalse(badMac.accepted)
    assertEquals("invalid_mac", badMac.reason)

    val wrongKeyRes = BleMeshProtocol.decodeBleChunk(single[0], wrongKeyBytes, nowMs = expiresAtMs - 10_000L)
    assertTrue(wrongKeyRes is BleMeshProtocol.ChunkDecodeResult.Invalid)
    assertEquals("invalid_mac", (wrongKeyRes as BleMeshProtocol.ChunkDecodeResult.Invalid).reason)

    // Anti-/drop-resurrection: expired chunk rejected and tombstoned; bridge queue prunes expired items
    val expRes = mesh.ingestChunk(single[0], nowMs = expiresAtMs + 1000L)
    assertFalse(expRes.accepted)
    assertEquals("expired", expRes.reason)
    assertNull(BleMeshProtocol.prepareBleRelayFrame(single[0], nowMs = expiresAtMs + 1000L))

    mesh.queuePendingBridge("liveCt", "liveIv", expiresAtMs = 50_000L, nowMs = 10_000L)
    mesh.queuePendingBridge("expiredCt", "expiredIv", expiresAtMs = 20_000L, nowMs = 10_000L)
    val bridgeItems = mesh.getPendingBridgeItems(nowMs = 25_000L)
    assertEquals(1, bridgeItems.size)
    assertEquals("liveCt", bridgeItems[0].ciphertext)

    mesh.wipe()
  }

  @Test
  fun torBridgeProtocolAndOnionRendezvousServer() {
    assertEquals(
      "obfs4 198.51.100.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0",
      TorBridgeProtocol.validateBridgeLine(
        "Bridge obfs4 198.51.100.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0",
      ),
    )

    try {
      TorBridgeProtocol.validateBridgeLine("obfs4 198.51.100.1:443\nControlPort 9051")
      fail("Expected CRLF injection to fail")
    } catch (_: IllegalArgumentException) {
    }
    try {
      TorBridgeProtocol.validateBridgeLine("--SocksPort 0")
      fail("Expected option injection to fail")
    } catch (_: IllegalArgumentException) {
    }

    val torrcObfs4 = TorBridgeProtocol.buildTorrcContent(
      TorBridgeConfig(
        mode = TorBridgeMode.OBFS4,
        bridgeLines = listOf("obfs4 198.51.100.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0"),
        transportPluginPath = "/data/local/tmp/lyrebird",
      ),
      ptBinaryExists = { it == "/data/local/tmp/lyrebird" },
    )
    assertTrue(torrcObfs4.contains("UseBridges 1"))
    assertTrue(torrcObfs4.contains("ClientTransportPlugin obfs4 exec /data/local/tmp/lyrebird"))
    assertTrue(torrcObfs4.contains("Bridge obfs4 198.51.100.1:443"))

    val torrcSnowflake = TorBridgeProtocol.buildTorrcContent(
      TorBridgeConfig(
        mode = TorBridgeMode.SNOWFLAKE,
        bridgeLines = emptyList(),
        transportPluginPath = "/data/local/tmp/lyrebird",
      ),
      ptBinaryExists = { it == "/data/local/tmp/lyrebird" },
    )
    assertTrue(torrcSnowflake.contains("ClientTransportPlugin snowflake exec /data/local/tmp/lyrebird"))
    assertTrue(torrcSnowflake.contains("Bridge snowflake "))

    try {
      TorBridgeProtocol.buildTorrcContent(
        TorBridgeConfig(mode = TorBridgeMode.SNOWFLAKE, bridgeLines = emptyList(), transportPluginPath = ""),
      )
      fail("Expected missing PT binary to fail")
    } catch (_: IllegalArgumentException) {
    }

    assertTrue(TorBridgeProtocol.isValidOnionServiceId("a".repeat(56)))
    assertFalse(TorBridgeProtocol.isValidOnionServiceId("not-an-onion"))

    // OnionRendezvousServer loopback blind relay lifecycle + TTL shredding
    val srv = OnionRendezvousServer()
    val port = srv.start()
    assertTrue(port in 1..65535)
    try {
      val client = TransportClient(
        relayUrl = "http://127.0.0.1:$port",
        proxyUrl = "",
        allowDirect = false,
      )
      runBlocking {
        val health = client.httpRequest("http://127.0.0.1:$port/health")
        assertEquals(200, health.status)
        assertTrue(health.body.contains("onion-rendezvous"))

        val codeHash = "1".repeat(64)
        val room = client.joinRoom(codeHash)
        assertEquals(0L, room.height)

        val committed = client.commitBlock(codeHash, "nd_1", "cipher123", "iv123")
        assertEquals(1L, committed.height)
        val blocks = client.fetchBlocks(codeHash, 0L)
        assertEquals(1, blocks.size)
        assertEquals("cipher123", blocks[0].ciphertext)
        assertTrue(client.verifyChain(codeHash).valid)
      }
    } finally {
      srv.stop()
    }
  }

  private class MockHttpServer(
    private val handler: (path: String) -> Pair<Int, String>,
  ) {
    val ss = ServerSocket(0)
    val baseUrl: String get() = "http://127.0.0.1:${ss.localPort}/api"

    init {
      thread(isDaemon = true) {
        while (!ss.isClosed) {
          val sock = try {
            ss.accept()
          } catch (_: Exception) {
            break
          }
          thread(isDaemon = true) {
            sock.use { s ->
              val inp = s.getInputStream()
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
              val reqLine = String(headBuf.toByteArray(), Charsets.ISO_8859_1).lineSequence().firstOrNull().orEmpty()
              val path = reqLine.split(" ").getOrNull(1).orEmpty()
              val (status, body) = handler(path)
              val bytes = body.toByteArray(Charsets.UTF_8)
              val out = s.getOutputStream()
              out.write(
                "HTTP/1.1 $status OK\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                  .toByteArray(Charsets.ISO_8859_1),
              )
              out.write(bytes)
              out.flush()
            }
          }
        }
      }
    }

    fun close() {
      try {
        ss.close()
      } catch (_: Exception) {
      }
    }
  }

  @Test
  fun decentralizedEsploraQuorumElectrumSocks5hAndPriceMedian() = runBlocking {
    val addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    val txid = "d".repeat(64)
    val realBlkHash = "1".repeat(64)
    val rogueBlkHash = "9".repeat(64)

    // 1. Mirror pool selection & validation
    assertTrue(TransportClient.DEFAULT_ESPLORA_MIRRORS.any { it.contains(".onion") })
    val noProxy = TransportClient.selectRandomizedMirrors(TransportClient.DEFAULT_ESPLORA_MIRRORS, hasProxy = false)
    assertTrue(noProxy.size >= 4)
    assertTrue(noProxy.none { it.contains(".onion") })
    val withProxy = TransportClient.selectRandomizedMirrors(TransportClient.DEFAULT_ESPLORA_MIRRORS, hasProxy = true)
    assertEquals(TransportClient.DEFAULT_ESPLORA_MIRRORS.size, withProxy.size)

    try {
      TransportClient.validateEsploraUrl("http://insecure.example/api", hasProxy = false)
      fail("Expected cleartext remote http:// Esplora mirror to be rejected")
    } catch (_: IllegalArgumentException) {
    }
    try {
      TransportClient.validateEsploraUrl("http://abc.onion/api", hasProxy = false)
      fail("Expected .onion Esplora mirror without proxy to be rejected")
    } catch (_: IllegalArgumentException) {
    }

    // 2. Fail-closed Tor checks when proxyUrl == "" and allowDirect == false
    val failClosedClient = TransportClient(proxyUrl = "", allowDirect = false)
    val fcTx = failClosedClient.verifyTxOnMempool(txid, addr1, 10_000L)
    assertFalse(fcTx.ok)
    assertEquals(SettlementState.UNVERIFIED, fcTx.state)
    assertTrue(fcTx.error.orEmpty().contains("fail-closed", ignoreCase = true))
    assertNull(failClosedClient.fetchBtcPriceUsd())

    // 3. Multi-source Esplora quorum + header sanity check (2 agreeing vs 1 rogue)
    fun makeEsploraMock(bh: String, tip: String, heightHashOverride: String? = null): MockHttpServer =
      MockHttpServer { path ->
        when {
          path.endsWith("/tx/$txid") -> 200 to
            """{"txid":"$txid","vout":[{"scriptpubkey_address":"$addr1","value":25000}],"status":{"confirmed":true,"block_height":880000,"block_hash":"$bh"}}"""
          path.endsWith("/block-height/880000") -> 200 to (heightHashOverride ?: bh)
          path.endsWith("/block/$bh") -> 200 to """{"id":"$bh","height":880000}"""
          path.endsWith("/blocks/tip/height") -> 200 to tip
          else -> 404 to "not found"
        }
      }

    val mA = makeEsploraMock(realBlkHash, "880002")
    val mB = makeEsploraMock(realBlkHash, "880002")
    val mRogue = makeEsploraMock(rogueBlkHash, "880099")
    val mBadHeader = makeEsploraMock(realBlkHash, "880002", heightHashOverride = rogueBlkHash)

    val directClient = TransportClient(proxyUrl = "", allowDirect = true)
    try {
      val qOk = directClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        minSources = 2,
        mirrorsOverride = listOf(mA.baseUrl, mB.baseUrl, mRogue.baseUrl),
      )
      assertTrue(qOk.ok)
      assertTrue(qOk.confirmed)
      assertEquals(3, qOk.confirmations)
      assertEquals(realBlkHash, qOk.blockHash)
      assertEquals(SettlementState.CONFIRMED, qOk.state)

      // Split-brain between 2 mirrors -> UNVERIFIED
      val split = directClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        minSources = 2,
        mirrorsOverride = listOf(mA.baseUrl, mRogue.baseUrl),
      )
      assertFalse(split.ok)
      assertEquals(SettlementState.UNVERIFIED, split.state)

      // Bad /block-height/H header check -> UNVERIFIED
      val badHdr = directClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        minSources = 2,
        mirrorsOverride = listOf(mA.baseUrl, mBadHeader.baseUrl),
      )
      assertFalse(badHdr.ok)
      assertEquals(SettlementState.UNVERIFIED, badHdr.state)
    } finally {
      mA.close()
      mB.close()
      mRogue.close()
      mBadHeader.close()
    }

    // 4. Electrum JSON-RPC over SOCKS5h + 80-byte header double-SHA256 verification
    val header80 = ByteArray(80) { 0x22 }
    val expectedBlkHash = doubleSha256ReverseHex(header80)
    val headerHex = CryptoEngine.toHex(header80)

    val elecSrv = ServerSocket(0)
    thread(isDaemon = true) {
      while (!elecSrv.isClosed) {
        val sock = try {
          elecSrv.accept()
        } catch (_: Exception) {
          break
        }
        thread(isDaemon = true) {
          sock.use { s ->
            val reader = s.getInputStream().bufferedReader(Charsets.UTF_8)
            val out = s.getOutputStream()
            while (true) {
              val line = reader.readLine() ?: break
              if (line.isBlank()) continue
              val req = json.parseToJsonElement(line).jsonObject
              val id = req["id"]!!.jsonPrimitive.content
              val method = req["method"]!!.jsonPrimitive.content
              val resultJson = when (method) {
                "blockchain.headers.subscribe" -> """{"height":880005,"hex":"$headerHex"}"""
                "blockchain.scripthash.get_history" -> """[{"tx_hash":"$txid","height":880000}]"""
                "blockchain.transaction.get" ->
                  """{"txid":"$txid","blockhash":"$expectedBlkHash","vout":[{"value":0.00025,"scriptPubKey":{"address":"$addr1"}}]}"""
                "blockchain.block.header" -> "\"$headerHex\""
                else -> "null"
              }
              out.write("""{"jsonrpc":"2.0","id":$id,"result":$resultJson}""".toByteArray(Charsets.UTF_8) + "\n".toByteArray())
              out.flush()
            }
          }
        }
      }
    }

    val socksObservedOnion = AtomicBoolean(false)
    val socksSrv = ServerSocket(0)
    thread(isDaemon = true) {
      while (!socksSrv.isClosed) {
        val clientSock = try {
          socksSrv.accept()
        } catch (_: Exception) {
          break
        }
        thread(isDaemon = true) {
          clientSock.use { cs ->
            val inp = cs.getInputStream()
            val out = cs.getOutputStream()
            // Greeting
            val ver = inp.read()
            val nMethods = inp.read()
            repeat(nMethods) { inp.read() }
            if (ver != 5) return@thread
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            // CONNECT
            val head = ByteArray(4)
            inp.readNBytes(head, 0, 4)
            val atyp = head[3].toInt() and 0xFF
            if (atyp == 3) {
              val len = inp.read()
              val hostBytes = ByteArray(len)
              inp.readNBytes(hostBytes, 0, len)
              val host = String(hostBytes, Charsets.UTF_8)
              if (host.endsWith(".onion")) socksObservedOnion.set(true)
              inp.read(); inp.read()
            }
            val upstream = Socket("127.0.0.1", elecSrv.localPort)
            upstream.use { up ->
              out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
              out.flush()
              val t1 = thread(isDaemon = true) {
                try {
                  inp.copyTo(up.getOutputStream())
                } catch (_: Exception) {
                }
              }
              try {
                up.getInputStream().copyTo(out)
              } catch (_: Exception) {
              }
              t1.join(1000)
            }
          }
        }
      }
    }

    try {
      val socksClient = TransportClient(
        proxyUrl = "socks5h://127.0.0.1:${socksSrv.localPort}",
        allowDirect = false,
      )
      val elecRes = socksClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        mirrorsOverride = emptyList(),
        electrumOverride = "tcp://electrumtestaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50001",
      )
      assertTrue(socksObservedOnion.get())
      assertTrue(elecRes.ok)
      assertTrue(elecRes.confirmed)
      assertEquals(6, elecRes.confirmations)
      assertEquals(SettlementState.FINAL, elecRes.state)
      assertEquals(expectedBlkHash, elecRes.blockHash)
    } finally {
      elecSrv.close()
      socksSrv.close()
    }

    // 5. Decentralized BTC price feed median filters rogue outlier
    val p1 = MockHttpServer { 200 to """{"USD":95000}""" }
    val p2 = MockHttpServer { 200 to """{"USD":95500}""" }
    val pRogue = MockHttpServer { 200 to """{"USD":999999}""" }
    try {
      val usd = directClient.fetchBtcPriceUsd(
        listOf(
          p1.baseUrl.removeSuffix("/api") + "/p1",
          p2.baseUrl.removeSuffix("/api") + "/p2",
          pRogue.baseUrl.removeSuffix("/api") + "/p3",
        ),
      )
      assertTrue(usd == 95000.0 || usd == 95500.0)
    } finally {
      p1.close()
      p2.close()
      pRogue.close()
    }
  }

  @Test
  fun phase3RegressionsExternalProxyBridgesEsploraFallbackElectrumDisagreementAndRpcUserInfo() = runBlocking {
    // 1. TorBridgeProtocol allows saving Snowflake without local PT binary when requirePtBinary = false (Orbot external proxy)
    val externalTorrc = TorBridgeProtocol.buildTorrcContent(
      TorBridgeConfig(mode = TorBridgeMode.SNOWFLAKE, bridgeLines = emptyList(), transportPluginPath = ""),
      ptBinaryExists = { false },
      requirePtBinary = false,
    )
    assertTrue(externalTorrc.contains("UseBridges 1"))
    assertTrue(externalTorrc.contains("Bridge snowflake "))

    // 2. Esplora pool falls back past first 3 mirrors when 2 of 4 return HTTP 503
    val addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    val txid = "e".repeat(64)
    val blkHash = "3".repeat(64)
    val mDown1 = MockHttpServer { 503 to "down" }
    val mDown2 = MockHttpServer { 503 to "down" }
    val mOk1 = MockHttpServer { path ->
      when {
        path.endsWith("/tx/$txid") -> 200 to
          """{"txid":"$txid","vout":[{"scriptpubkey_address":"$addr1","value":25000}],"status":{"confirmed":true,"block_height":880000,"block_hash":"$blkHash"}}"""
        path.endsWith("/block-height/880000") -> 200 to blkHash
        path.endsWith("/block/$blkHash") -> 200 to """{"id":"$blkHash","height":880000}"""
        path.endsWith("/blocks/tip/height") -> 200 to "880001"
        else -> 404 to "not found"
      }
    }
    val mOk2 = MockHttpServer { path ->
      when {
        path.endsWith("/tx/$txid") -> 200 to
          """{"txid":"$txid","vout":[{"scriptpubkey_address":"$addr1","value":25000}],"status":{"confirmed":true,"block_height":880000,"block_hash":"$blkHash"}}"""
        path.endsWith("/block-height/880000") -> 200 to blkHash
        path.endsWith("/block/$blkHash") -> 200 to """{"id":"$blkHash","height":880000}"""
        path.endsWith("/blocks/tip/height") -> 200 to "880001"
        else -> 404 to "not found"
      }
    }
    val directClient = TransportClient(proxyUrl = "", allowDirect = true)
    try {
      val fb = directClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        minSources = 2,
        mirrorsOverride = listOf(mDown1.baseUrl, mDown2.baseUrl, mOk1.baseUrl, mOk2.baseUrl),
      )
      assertTrue(fb.ok)
      assertEquals(SettlementState.CONFIRMED, fb.state)

      // 3. Configured Electrum reporting tx not in history overrides Esplora -> UNVERIFIED disagreement
      val emptyElecSrv = ServerSocket(0)
      thread(isDaemon = true) {
        while (!emptyElecSrv.isClosed) {
          val s = try {
            emptyElecSrv.accept()
          } catch (_: Exception) {
            break
          }
          thread(isDaemon = true) {
            s.use { sock ->
              val reader = sock.getInputStream().bufferedReader(Charsets.UTF_8)
              val out = sock.getOutputStream()
              while (true) {
                val line = reader.readLine() ?: break
                if (line.isBlank()) continue
                val req = json.parseToJsonElement(line).jsonObject
                val id = req["id"]!!.jsonPrimitive.content
                val method = req["method"]!!.jsonPrimitive.content
                val resJson = if (method == "blockchain.headers.subscribe") """{"height":880001}""" else "[]"
                out.write("""{"jsonrpc":"2.0","id":$id,"result":$resJson}""".toByteArray(Charsets.UTF_8) + "\n".toByteArray())
                out.flush()
              }
            }
          }
        }
      }
      try {
        val disagree = directClient.verifyTxOnMempool(
          txid = txid,
          address = addr1,
          minSats = 25_000L,
          minSources = 2,
          mirrorsOverride = listOf(mOk1.baseUrl, mOk2.baseUrl),
          electrumOverride = "tcp://127.0.0.1:${emptyElecSrv.localPort}",
        )
        assertFalse(disagree.ok)
        assertEquals(SettlementState.UNVERIFIED, disagree.state)
        assertTrue(disagree.verificationSource.contains("disagreement"))
      } finally {
        emptyElecSrv.close()
      }
    } finally {
      mDown1.close()
      mDown2.close()
      mOk1.close()
      mOk2.close()
    }

    // 4. Bitcoin Core RPC URL with embedded user:pass@ extracts Basic auth header
    val observedAuth = java.util.concurrent.atomic.AtomicReference<String?>(null)
    val rpcSrv = ServerSocket(0)
    thread(isDaemon = true) {
      while (!rpcSrv.isClosed) {
        val s = try {
          rpcSrv.accept()
        } catch (_: Exception) {
          break
        }
        thread(isDaemon = true) {
          s.use { sock ->
            val inp = sock.getInputStream()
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
            val headersText = String(headBuf.toByteArray(), Charsets.ISO_8859_1)
            val authLine = headersText.lineSequence().firstOrNull { it.startsWith("Authorization:", ignoreCase = true) }
            observedAuth.set(authLine?.substringAfter(':')?.trim())
            val body = """{"jsonrpc":"2.0","id":"openbit","result":{"txid":"$txid","confirmations":2,"vout":[{"value":0.00025,"scriptPubKey":{"address":"$addr1"}}]}}"""
            val bytes = body.toByteArray(Charsets.UTF_8)
            val out = sock.getOutputStream()
            out.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            out.write(bytes)
            out.flush()
          }
        }
      }
    }
    try {
      val rpcRes = directClient.verifyTxOnMempool(
        txid = txid,
        address = addr1,
        minSats = 25_000L,
        btcRpcUrlOverride = "http://rpcuser:rpcpass@127.0.0.1:${rpcSrv.localPort}/",
      )
      assertTrue(rpcRes.ok)
      assertEquals(SettlementState.CONFIRMED, rpcRes.state)
      val expectedAuth = "Basic " + java.util.Base64.getEncoder().encodeToString("rpcuser:rpcpass".toByteArray(Charsets.UTF_8))
      assertEquals(expectedAuth, observedAuth.get())
    } finally {
      rpcSrv.close()
    }
  }

  @Test
  fun bleActivationPrerequisiteEvaluationNeverAllowsBypassWhenOffOrDenied() {
    // 1. Missing Bluetooth hardware rejects activation cleanly
    assertEquals(
      io.openbit.net.BleActivationDecision.HardwareUnavailable("Bluetooth hardware is not available on this device"),
      io.openbit.net.BleMeshTransport.evaluateActivation(
        io.openbit.net.BleMeshPrerequisites(
          hasHardwareAdapter = false,
          hasRuntimePermissions = false,
          bluetoothEnabled = false,
          sdkInt = 34,
          locationServiceEnabled = false,
        ),
      ),
    )

    // 2. Runtime permissions (Nearby devices on API 31+ / Location on API <= 30) requested BEFORE Bluetooth enable
    assertEquals(
      io.openbit.net.BleActivationDecision.RequestPermissions,
      io.openbit.net.BleMeshTransport.evaluateActivation(
        io.openbit.net.BleMeshPrerequisites(
          hasHardwareAdapter = true,
          hasRuntimePermissions = false,
          bluetoothEnabled = false,
          sdkInt = 34,
          locationServiceEnabled = true,
        ),
      ),
    )

    // 3. Even if permissions are granted, Bluetooth OFF must request enabling Bluetooth (never activate silently)
    assertEquals(
      io.openbit.net.BleActivationDecision.RequestEnableBluetooth,
      io.openbit.net.BleMeshTransport.evaluateActivation(
        io.openbit.net.BleMeshPrerequisites(
          hasHardwareAdapter = true,
          hasRuntimePermissions = true,
          bluetoothEnabled = false,
          sdkInt = 34,
          locationServiceEnabled = true,
        ),
      ),
    )

    // 4. Android 8-11 (SDK < 31) also requires phone Location Services turned on
    val legacyLocationOff = io.openbit.net.BleMeshTransport.evaluateActivation(
      io.openbit.net.BleMeshPrerequisites(
        hasHardwareAdapter = true,
        hasRuntimePermissions = true,
        bluetoothEnabled = true,
        sdkInt = 30,
        locationServiceEnabled = false,
      ),
    )
    assertTrue(legacyLocationOff is io.openbit.net.BleActivationDecision.LocationServiceRequired)

    // 5. Android 12+ (SDK >= 31) does NOT require GPS Location Services when neverForLocation is declared
    assertEquals(
      io.openbit.net.BleActivationDecision.Ready,
      io.openbit.net.BleMeshTransport.evaluateActivation(
        io.openbit.net.BleMeshPrerequisites(
          hasHardwareAdapter = true,
          hasRuntimePermissions = true,
          bluetoothEnabled = true,
          sdkInt = 31,
          locationServiceEnabled = false,
        ),
      ),
    )

    assertEquals("Location", io.openbit.net.BleMeshTransport.requiredPermissionLabel(30))
    assertEquals("Nearby devices", io.openbit.net.BleMeshTransport.requiredPermissionLabel(31))
  }
}
