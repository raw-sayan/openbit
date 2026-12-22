package io.openbit

import com.sun.net.httpserver.HttpServer
import io.openbit.btc.NwcClient
import io.openbit.crypto.CryptoEngine
import io.openbit.net.TransportClient
import io.openbit.state.ChainEngine
import io.openbit.state.DecodedBlock
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.Base64
import kotlin.concurrent.thread

class NwcCryptoTest {
  private fun hexToBytes(hex: String): ByteArray {
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
      out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
  }

  @Test
  fun bip340SchnorrVectorsAndNip04MatchNode22() {
    // Official BIP-340 Vector 0
    val priv0 = "0000000000000000000000000000000000000000000000000000000000000003"
    val pub0 = NwcClient.getPublicKeyHex(priv0)
    assertEquals("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", pub0)

    val sig0 = NwcClient.signSchnorr(
      msg32 = hexToBytes("0000000000000000000000000000000000000000000000000000000000000000"),
      priv32 = hexToBytes(priv0),
      aux32 = hexToBytes("0000000000000000000000000000000000000000000000000000000000000000"),
    )
    assertEquals(
      "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
      CryptoEngine.toHex(sig0).uppercase(),
    )
    assertTrue(
      NwcClient.verifySchnorr(
        hexToBytes("0000000000000000000000000000000000000000000000000000000000000000"),
        hexToBytes(pub0),
        sig0,
      ),
    )

    // Official BIP-340 Vector 1
    val priv1 = "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef"
    val pub1 = NwcClient.getPublicKeyHex(priv1)
    assertEquals("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", pub1)

    val sig1 = NwcClient.signSchnorr(
      msg32 = hexToBytes("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
      priv32 = hexToBytes(priv1),
      aux32 = hexToBytes("0000000000000000000000000000000000000000000000000000000000000001"),
    )
    assertEquals(
      "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
      CryptoEngine.toHex(sig1).uppercase(),
    )
    assertTrue(
      NwcClient.verifySchnorr(
        hexToBytes("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
        hexToBytes(pub1),
        sig1,
      ),
    )
    assertFalse(
      NwcClient.verifySchnorr(
        hexToBytes("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C80"),
        hexToBytes(pub1),
        sig1,
      ),
    )

    // Cross-platform NIP-04 decryption of Node 22 ciphertext
    val nodeNip04 = "M3rP1KZI10wz+u+/ujlhEdKs9XSXgK4aKc4hk/8JXOQ=?iv=vKIxqXp9quPEI01Prs1M3w=="
    assertEquals("{\"method\":\"pay_invoice\"}", NwcClient.decryptNip04(nodeNip04, priv1, pub0))

    val roundTrip = NwcClient.encryptNip04("{\"method\":\"get_balance\"}", priv0, pub1)
    assertEquals("{\"method\":\"get_balance\"}", NwcClient.decryptNip04(roundTrip, priv1, pub0))

    // Cross-platform NIP-44 v2 decryption of Node 22 ciphertext + round-trip
    val nodeNip44 = "AhERERERERERERERERERERERERERERERERERERERERERHbe6jGoxjqB2AIziuYggF6TmsEFtg32wqZV5i5tU21RTL/cz335X1jx1Wab+QaBfyNiGdAFQMP4PrW+fMxjMRB1b"
    assertEquals("{\"method\":\"pay_invoice\"}", NwcClient.decryptNip44(nodeNip44, priv1, pub0))
    val nip44Rt = NwcClient.encryptNip44("{\"method\":\"get_balance\"}", priv0, pub1)
    assertEquals("{\"method\":\"get_balance\"}", NwcClient.decryptNip44(nip44Rt, priv1, pub0))
  }

  @Test
  fun parseNwcUriAndGateCredentialsParity() {
    val priv0 = "0000000000000000000000000000000000000000000000000000000000000003"
    val pub1 = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
    val cfg = NwcClient.parseNwcUri(
      "nostr+walletconnect://$pub1?relay=wss%3A%2F%2Frelay.getalby.com%2Fv1&secret=$priv0&lud16=alice%40getalby.com",
    )
    assertEquals(pub1, cfg.walletPubkey)
    assertEquals("wss://relay.getalby.com/v1", cfg.relay)
    assertEquals("alice@getalby.com", cfg.lud16)
    assertEquals("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", cfg.clientPubkey)

    // Invalid URIs rejected
    var badCount = 0
    for (bad in listOf(
      "https://$pub1?relay=wss://x.com&secret=$priv0",
      "nostr+walletconnect://badkey?relay=wss://x.com&secret=$priv0",
      "nostr+walletconnect://$pub1?relay=ws://insecure.com&secret=$priv0",
      "nostr+walletconnect://$pub1?relay=wss://x.com&secret=${"0".repeat(64)}",
    )) {
      try {
        NwcClient.parseNwcUri(bad)
      } catch (_: IllegalArgumentException) {
        badCount++
      }
    }
    assertEquals(4, badCount)

    // Gate credentials match Node 22 vectors for dial 4982 + passcode "INDD-4982"
    val phrase = CryptoEngine.dialCodeToPhrase("4982")
    assertEquals("epoch drift flint ember", phrase)
    val creds = CryptoEngine.computeGateCredentials(phrase, "INDD-4982")
    assertEquals("bd07f0915f174be445b04e4cdd815d4fea645e531f8f8b964b5b86de377f5e96", creds.gateId)
    assertEquals("b63046c505e16e310aa6adcb896b1c662472c35cc0b15a97b70471507afb4a40", creds.verifier)
    assertEquals("8f881434f107194483dc2ae30e88bed8b7ca8027f0cad255b52317e7a2f7d582", creds.bundle.fingerprint)
    assertNotEquals(creds.verifier, creds.bundle.fingerprint)

    val lowerCreds = CryptoEngine.computeGateCredentials(phrase, "indd-4982")
    assertNotEquals(creds.verifier, lowerCreds.verifier)
    assertNotEquals(creds.bundle.fingerprint, lowerCreds.bundle.fingerprint)

    var threwShort = false
    try {
      CryptoEngine.computeGateCredentials(phrase, "ABC1234")
    } catch (_: IllegalArgumentException) {
      threwShort = true
    }
    assertTrue(threwShort)

    var threwRepeated = false
    try {
      CryptoEngine.computeGateCredentials(phrase, "aaaaaaaa")
    } catch (_: IllegalArgumentException) {
      threwRepeated = true
    }
    assertTrue(threwRepeated)
  }

  @Test
  fun transportClientGateProbeClaimVerifyAndLegacyFallback() = runBlocking {
    val gates = HashMap<String, String>()
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.createContext("/rpc/") { ex ->
      val op = ex.requestURI.path.removePrefix("/rpc/")
      val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
      val jsonObj = Json.parseToJsonElement(body).jsonObject
      fun reply(status: Int, jsonText: String) {
        val bytes = jsonText.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      when (op) {
        "probe_gate" -> {
          val gid = jsonObj["p_gate_id"]!!.jsonPrimitive.content
          if (gid == "f".repeat(64)) {
            reply(404, """{"error":"Could not find the function public.probe_gate"}""")
          } else {
            reply(200, """[{"exists":${gates.containsKey(gid)},"locked_seconds":0}]""")
          }
        }
        "claim_gate_and_join" -> {
          val gid = jsonObj["p_gate_id"]!!.jsonPrimitive.content
          val ver = jsonObj["p_verifier"]!!.jsonPrimitive.content
          if (gates.containsKey(gid)) {
            reply(409, """{"error":"channel already exists — enter creator passcode"}""")
          } else {
            gates[gid] = ver
            reply(200, """[{"id":"room-1","label":"sealed","genesis_hash":"g0","created_at":"2026-01-01T00:00:00Z","height":0}]""")
          }
        }
        "verify_gate_and_join" -> {
          val gid = jsonObj["p_gate_id"]!!.jsonPrimitive.content
          val ver = jsonObj["p_verifier"]!!.jsonPrimitive.content
          if (gid == "e".repeat(64)) {
            // Exact Supabase PostgREST row shape on wrong passcode (null height/room columns)
            reply(
              200,
              """[{"verified":false,"error_msg":"Wrong channel passcode — access denied","locked_seconds":0,"id":null,"label":null,"genesis_hash":null,"created_at":null,"height":null}]""",
            )
          } else if (gates[gid] == ver) {
            reply(200, """[{"id":"room-1","label":"sealed","genesis_hash":"g0","created_at":"2026-01-01T00:00:00Z","height":1}]""")
          } else {
            reply(403, """{"error":"Wrong channel passcode — access denied"}""")
          }
        }
        else -> reply(404, """{"error":"Unknown RPC"}""")
      }
    }
    server.start()
    try {
      val client = TransportClient(relayUrl = "http://127.0.0.1:${server.address.port}")
      val creds = CryptoEngine.computeGateCredentials(CryptoEngine.dialCodeToPhrase("4982"), "INDD-4982")
      val wrong = CryptoEngine.computeGateCredentials(CryptoEngine.dialCodeToPhrase("4982"), "XXXX-9999")

      val probe0 = client.probeGate(creds.gateId)
      assertEquals(false, probe0?.exists)

      val claimed = client.claimGateAndJoin(creds.gateId, creds.verifier, creds.bundle.fingerprint, null)
      assertEquals("sealed", claimed.label)

      val probe1 = client.probeGate(creds.gateId)
      assertEquals(true, probe1?.exists)

      var duplicateBlocked = false
      try {
        client.claimGateAndJoin(wrong.gateId, wrong.verifier, wrong.bundle.fingerprint, null)
      } catch (e: IllegalStateException) {
        duplicateBlocked = e.message.orEmpty().contains("already exists")
      }
      assertTrue(duplicateBlocked)

      var wrongBlocked = false
      try {
        client.verifyGateAndJoin(wrong.gateId, wrong.verifier, wrong.bundle.fingerprint, null)
      } catch (e: IllegalStateException) {
        wrongBlocked = e.message.orEmpty().contains("Wrong channel passcode")
      }
      assertTrue(wrongBlocked)

      // Built-in default Supabase config must be HTTPS + publishable key (never secret key)
      assertTrue(TransportClient.DEFAULT_SUPABASE_URL.startsWith("https://"))
      assertTrue(TransportClient.DEFAULT_SUPABASE_KEY.startsWith("sb_publishable_"))
      assertFalse(TransportClient.DEFAULT_SUPABASE_KEY.contains("sb_secret_"))
      val defaultClient = TransportClient()
      assertEquals("supabase", defaultClient.modeLabel)

      val ok = client.verifyGateAndJoin(creds.gateId, creds.verifier, creds.bundle.fingerprint, null)
      assertEquals(1L, ok.height)

      // Legacy Supabase fallback returns null
      assertNull(client.probeGate("f".repeat(64)))

      // Supabase verify_gate_and_join verified=false with null height/id throws gate error instead of SerializationException
      var supabaseWrongErr = ""
      try {
        client.verifyGateAndJoin("e".repeat(64), wrong.verifier, wrong.bundle.fingerprint, null)
      } catch (e: IllegalStateException) {
        supabaseWrongErr = e.message.orEmpty()
      }
      assertEquals("Wrong channel passcode — access denied", supabaseWrongErr)
    } finally {
      server.stop(0)
    }
  }

  @Test
  fun blocksSpoofedLightningInvoiceAmountMismatch() {
    val ln250k = BtcEngineTest.SIGNED_LN_250K

    val spoofed = DecodedBlock(
      id = "spoof-1",
      height = 7L,
      alias = "mallory",
      pubFp = "dead1111",
      kind = "pay",
      text = "100 sats -> lightning",
      meta = buildJsonObject {
        put("sats", JsonPrimitive(100))
        put("rail", JsonPrimitive("lightning"))
        put("invoice", JsonPrimitive(ln250k))
      },
      hash = "h7",
      prevHash = "h6",
      nonce = 1L,
      createdAt = "2026-01-01T00:00:00Z",
      mine = false,
      sigValid = true,
    )
    val folded = ChainEngine.foldBlocks(listOf(spoofed))
    val check = ChainEngine.validateLightningBlockAmount(spoofed)
    assertFalse(check.valid)
    assertTrue(check.reason.orEmpty().contains("mismatches"))
    assertNull(ChainEngine.getBlockExpectedSats(folded, spoofed))
    assertNull(ChainEngine.getBlockWalletUri(folded, spoofed))
  }

  @Test
  fun nwcClientGetBalanceAndPayInvoiceRoundTrip() = runBlocking {
    val walletPriv = "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef"
    val walletPub = NwcClient.getPublicKeyHex(walletPriv)
    val clientPriv = "0000000000000000000000000000000000000000000000000000000000000003"
    val preimage = "ab".repeat(32)

    val ss = ServerSocket(0)
    val serverThread = thread(isDaemon = true) {
      while (!ss.isClosed) {
        val sock = try { ss.accept() } catch (_: Exception) { break }
        thread(isDaemon = true) {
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

            var subId = "sub"
            while (true) {
              val b0 = inp.read()
              if (b0 == -1) break
              val b1 = inp.read()
              if (b1 == -1) break
              val opcode = b0 and 0x0F
              val masked = (b1 and 0x80) != 0
              var len = b1 and 0x7F
              if (len == 126) {
                len = ((inp.read() shl 8) or inp.read())
              }
              val mask = if (masked) ByteArray(4).also { inp.readNBytes(it, 0, 4) } else null
              val payload = ByteArray(len).also { inp.readNBytes(it, 0, len) }
              if (mask != null) {
                for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
              }
              if (opcode == 0x8) break
              val arr = Json.parseToJsonElement(String(payload, Charsets.UTF_8)) as JsonArray
              when (arr[0].jsonPrimitive.content) {
                "REQ" -> {
                  subId = arr[1].jsonPrimitive.content
                  sendText("""["EOSE","$subId"]""")
                }
                "EVENT" -> {
                  val ev = arr[1].jsonObject
                  assertTrue(NwcClient.verifyNostrEvent(ev))
                  val evId = ev["id"]!!.jsonPrimitive.content
                  val evPub = ev["pubkey"]!!.jsonPrimitive.content
                  sendText("""["OK","$evId",true,""]""")
                  val reqJson = NwcClient.decryptNip04(ev["content"]!!.jsonPrimitive.content, walletPriv, evPub)
                  val reqObj = Json.parseToJsonElement(reqJson).jsonObject
                  val method = reqObj["method"]!!.jsonPrimitive.content
                  val replyJson = if (method == "get_balance") {
                    """{"result_type":"get_balance","result":{"balance":150000000}}"""
                  } else {
                    """{"result_type":"pay_invoice","result":{"preimage":"$preimage"}}"""
                  }
                  val encReply = NwcClient.encryptNip04(replyJson, walletPriv, evPub)
                  val replyEv = NwcClient.signNostrEvent(
                    kind = 23195,
                    content = encReply,
                    tags = buildJsonArray {
                      add(buildJsonArray { add(JsonPrimitive("p")); add(JsonPrimitive(evPub)) })
                      add(buildJsonArray { add(JsonPrimitive("e")); add(JsonPrimitive(evId)) })
                    },
                    privHex = walletPriv,
                  )
                  sendText(Json.encodeToString(JsonArray.serializer(), buildJsonArray {
                    add(JsonPrimitive("EVENT"))
                    add(JsonPrimitive(subId))
                    add(replyEv)
                  }))
                }
              }
            }
          }
        }
      }
    }

    try {
      val cfg = NwcClient.parseNwcUri(
        "nostr+walletconnect://$walletPub?relay=ws%3A%2F%2F127.0.0.1%3A${ss.localPort}&secret=$clientPriv",
      )
      assertEquals(150_000L, NwcClient.getBalance(cfg))
      val res = NwcClient.payInvoice(cfg, BtcEngineTest.SIGNED_LN_250K, nowSec = 1800000100L)
      assertEquals(preimage, res.preimage)
      assertEquals(64, res.preimageHash.length)
    } finally {
      ss.close()
    }
  }

  @Test
  fun nwcPreimageCheckRequiresValidPaymentHashAndMatchingPreimage() {
    val preimage = "ab".repeat(32)
    val expectedHash = CryptoEngine.sha256Hex(hexToBytes(preimage))
    assertEquals(expectedHash, NwcClient.verifyPreimageHash(expectedHash, preimage))

    // Wrong preimage fails
    var threwMismatch = false
    try {
      NwcClient.verifyPreimageHash(expectedHash, "cd".repeat(32))
    } catch (_: IllegalStateException) {
      threwMismatch = true
    }
    assertTrue(threwMismatch)

    // Missing / short paymentHash fails
    for (badHash in listOf("", null, "1234")) {
      var threwHash = false
      try {
        NwcClient.verifyPreimageHash(badHash, preimage)
      } catch (_: IllegalStateException) {
        threwHash = true
      }
      assertTrue(threwHash)
    }

    // Wrong-length preimage fails
    var threwLen = false
    try {
      NwcClient.verifyPreimageHash(expectedHash, "ab".repeat(16))
    } catch (_: IllegalStateException) {
      threwLen = true
    }
    assertTrue(threwLen)
  }
}
