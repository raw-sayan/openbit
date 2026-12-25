package io.openbit

import io.openbit.btc.NwcConfig
import io.openbit.crypto.CryptoEngine
import io.openbit.net.RawBlock
import io.openbit.state.ChainEngine
import io.openbit.state.DagLedger
import io.openbit.state.DagNode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.SecureRandom

class Phase2DagPcsTest {
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private fun buildSignedPayloadV4(
    id: io.openbit.crypto.IdentityKeys,
    alias: String,
    kind: String,
    text: String,
    roomFp: String,
    parents: List<String>,
    ts: Long,
    powHash: String,
    ttl: Int? = null,
    epoch: Int = 0,
    meta: JsonObject? = null,
  ): JsonObject {
    val expiresAtMs = if (ttl != null) ts + ttl.toLong() * 1000L else null
    val seq = CryptoEngine.randomHex(12)
    val can = CryptoEngine.canonicalEnvelopeV4(
      version = 4,
      kind = kind,
      alias = alias,
      pubFp = id.pubFp,
      clientSeq = seq,
      t = text,
      meta = meta,
      ttl = ttl,
      expiresAtMs = expiresAtMs,
      epoch = epoch,
      parentHashes = parents,
      ts = ts,
      encPub = id.encPub,
      roomFp = roomFp,
    )
    val sig = CryptoEngine.signEnvelope(id.privateKey, can)
    val base = buildJsonObject {
      put("v", JsonPrimitive(4))
      put("kind", JsonPrimitive(kind))
      put("t", JsonPrimitive(text))
      put("alias", JsonPrimitive(alias))
      put("pub", JsonPrimitive(id.pub))
      put("pubFp", JsonPrimitive(id.pubFp))
      put("encPub", JsonPrimitive(id.encPub))
      put("sig", JsonPrimitive(sig))
      put("clientSeq", JsonPrimitive(seq))
      put("clientNonce", JsonPrimitive(1))
      put("clientPow", JsonPrimitive(powHash))
      put("ts", JsonPrimitive(ts))
      put("parentHashes", buildJsonArray { parents.forEach { add(JsonPrimitive(it)) } })
      if (ttl != null) put("ttl", JsonPrimitive(ttl)) else put("ttl", JsonNull)
      if (expiresAtMs != null) put("expiresAtMs", JsonPrimitive(expiresAtMs)) else put("expiresAtMs", JsonNull)
      put("epoch", JsonPrimitive(epoch))
      if (meta != null) put("meta", meta) else put("meta", JsonNull)
    }
    val blockId = CryptoEngine.computeBlockIdV4(base)
    return JsonObject(base + ("blockId" to JsonPrimitive(blockId)))
  }

  @Test
  fun v4InviteRoundTripTamperRejectionAndBufferWipe() {
    val inv = CryptoEngine.createV4Invite()
    assertTrue(inv.inviteUri.startsWith("openbit://"))
    val parsed = CryptoEngine.parseV4Invite(inv.inviteUri)
    assertNotNull(parsed)
    assertEquals(inv.secretHex, parsed!!.secretHex)
    assertEquals(inv.saltHex, parsed.saltHex)

    val last = inv.inviteUri.last()
    val tampered = inv.inviteUri.dropLast(1) + if (last == 'A') 'B' else 'A'
    assertNull(CryptoEngine.parseV4Invite(tampered))
    val midChar = inv.inviteUri[20]
    val tamperedMid = inv.inviteUri.substring(0, 20) + (if (midChar == 'A') 'B' else 'A') + inv.inviteUri.substring(21)
    assertNull(CryptoEngine.parseV4Invite(tamperedMid))

    val bundle = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)
    val id = CryptoEngine.createIdentity()
    val nwc = NwcConfig(
      uri = "nostr+walletconnect://dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      walletPubkey = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      relay = "wss://relay.getalby.com/v1",
      relays = listOf("wss://relay.getalby.com/v1"),
      secret = "00".repeat(31) + "03",
      clientPubkey = "00".repeat(32),
      secretBytes = ByteArray(32) { 0x03 },
    )
    assertTrue(bundle.aesKeyBytes.any { it != 0.toByte() })
    assertTrue(id.encPrivBytes.any { it != 0.toByte() })
    assertTrue(nwc.secretBytes.any { it != 0.toByte() })

    bundle.wipe()
    id.wipe()
    nwc.wipe()
    assertTrue(bundle.aesKeyBytes.all { it == 0.toByte() })
    assertTrue(bundle.tagKeyBytes.all { it == 0.toByte() })
    assertTrue(bundle.ratchetKeyBytes.all { it == 0.toByte() })
    assertTrue(id.encPrivBytes.all { it == 0.toByte() })
    assertTrue(nwc.secretBytes.all { it == 0.toByte() })
  }

  @Test
  fun dagForkMergeAndAntiDropResurrection() {
    val inv = CryptoEngine.createV4Invite()
    val bundle = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)
    val alice = CryptoEngine.createIdentity()
    val bob = CryptoEngine.createIdentity()
    val baseTs = 1_767_225_600_000L

    val g = buildSignedPayloadV4(alice, "alice", "msg", "genesis", bundle.fingerprint, emptyList(), baseTs, "00" + "f".repeat(62))
    val gId = CryptoEngine.computeBlockIdV4(g)
    val a1 = buildSignedPayloadV4(alice, "alice", "msg", "a1", bundle.fingerprint, listOf(gId), baseTs + 1000L, "00ff" + "a".repeat(60))
    val a1Id = CryptoEngine.computeBlockIdV4(a1)
    val b1 = buildSignedPayloadV4(bob, "bob", "msg", "b1", bundle.fingerprint, listOf(gId), baseTs + 1000L, "000f" + "a".repeat(60))
    val b1Id = CryptoEngine.computeBlockIdV4(b1)
    val expiredDrop = buildSignedPayloadV4(
      bob,
      "bob",
      "drop",
      "burn-me",
      bundle.fingerprint,
      listOf(b1Id),
      baseTs + 1500L,
      "00" + "f".repeat(62),
      ttl = 5,
    )
    val dropId = CryptoEngine.computeBlockIdV4(expiredDrop)

    // Negative PayloadV4 checks
    assertFalse(CryptoEngine.verifyPayloadEnvelope(JsonObject(g + ("blockId" to JsonPrimitive("e".repeat(64)))), bundle.fingerprint).valid)
    assertFalse(
      CryptoEngine.verifyPayloadEnvelope(
        JsonObject(g + ("parentHashes" to buildJsonArray { add(JsonPrimitive(gId)) })),
        bundle.fingerprint,
      ).valid,
    )

    // Scrambled order vs reverse order merge identically
    val dag1 = DagLedger()
    val dag2 = DagLedger()
    val mergeNow = baseTs + 20_000L

    val allPayloads = listOf(a1, expiredDrop, b1, g)
    for (p in allPayloads) {
      val chk = CryptoEngine.verifyPayloadEnvelope(p, bundle.fingerprint)
      assertTrue(chk.valid)
      dag1.addBlock(DagNode(chk.blockId!!, chk.parentHashes, chk.ts!!, p["clientPow"]!!.jsonPrimitive.content, chk.expiresAtMs), nowMs = mergeNow)
    }
    for (p in allPayloads.reversed()) {
      val chk = CryptoEngine.verifyPayloadEnvelope(p, bundle.fingerprint)
      dag2.addBlock(DagNode(chk.blockId!!, chk.parentHashes, chk.ts!!, p["clientPow"]!!.jsonPrimitive.content, chk.expiresAtMs), nowMs = mergeNow)
    }

    val s1 = dag1.getOrderedState()
    val s2 = dag2.getOrderedState()
    assertEquals(s1.ordered.map { it.blockId }, s2.ordered.map { it.blockId })
    assertEquals(listOf(gId, b1Id, a1Id), s1.ordered.map { it.blockId })
    assertEquals(dag1.getParentHashes(4), dag2.getParentHashes(4))
    assertEquals(listOf(a1Id, b1Id).sorted(), dag1.getParentHashes(4))

    // Expired drop refused and tombstoned
    assertTrue(dag1.burnedHashes.containsKey(dropId))
    assertNull(dag1.getSealedForGossip(dropId, mergeNow))

    // ChainEngine.decodeRawBlocksWithRatchet also refuses burned/expired drop resurrection
    val dropSealed = CryptoEngine.sealRaw(bundle.aesKeyBytes, json.encodeToString(JsonObject.serializer(), expiredDrop), CryptoEngine.epochAad(bundle))
    val res = ChainEngine.decodeRawBlocksWithRatchet(
      rows = listOf(RawBlock(id = dropId, height = 1L, alias = "nd_1", ciphertext = dropSealed.ciphertext, iv = dropSealed.iv, prevHash = "", hash = dropId, createdAt = "2026-01-01T00:00:00Z")),
      bundle = bundle,
      myPubFp = alice.pubFp,
      myAlias = "alice",
      nowMs = mergeNow,
      burnedHashes = dag1.burnedHashes,
    )
    assertTrue(res.blocks.isEmpty())
  }

  @Test
  fun pcsRekeyLocksOutRevokedOrUnverifiedPeer() {
    val inv = CryptoEngine.createV4Invite()
    val aliceBundle = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)
    val bobBundle = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)
    val malloryBundle = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)

    val alice = CryptoEngine.createIdentity()
    val bob = CryptoEngine.createIdentity()
    val mallory = CryptoEngine.createIdentity()
    val ts = 1_767_225_600_000L

    // Alice wraps e1 ONLY for Alice & Bob (excluding Mallory!)
    val seed1 = ByteArray(32).also { SecureRandom().nextBytes(it) }
    val wAlice = CryptoEngine.eciesWrapSeed(seed1, alice.encPub, alice.pubFp, alice.pubFp, 1, aliceBundle.fingerprint)
    val wBob = CryptoEngine.eciesWrapSeed(seed1, bob.encPub, alice.pubFp, bob.pubFp, 1, aliceBundle.fingerprint)
    val rekeyMeta = buildJsonObject {
      put("mode", JsonPrimitive("pcs"))
      put("nextEpoch", JsonPrimitive(1))
      put(
        "wraps",
        buildJsonObject {
          put(alice.pubFp.lowercase(), buildJsonObject { put("epk", JsonPrimitive(wAlice.epk)); put("iv", JsonPrimitive(wAlice.iv)); put("ct", JsonPrimitive(wAlice.ct)) })
          put(bob.pubFp.lowercase(), buildJsonObject { put("epk", JsonPrimitive(wBob.epk)); put("iv", JsonPrimitive(wBob.iv)); put("ct", JsonPrimitive(wBob.ct)) })
        },
      )
    }
    val rekeyObj = buildSignedPayloadV4(alice, "alice", "rekey", "pcs rekey -> e1", aliceBundle.fingerprint, emptyList(), ts, "00" + "a".repeat(62), epoch = 0, meta = rekeyMeta)
    val rekeySealed = CryptoEngine.sealRaw(aliceBundle.aesKeyBytes, json.encodeToString(JsonObject.serializer(), rekeyObj), CryptoEngine.epochAad(aliceBundle))
    val rekeyRow = RawBlock(id = "r1", height = 1L, alias = "nd_1", ciphertext = rekeySealed.ciphertext, iv = rekeySealed.iv, prevHash = "", hash = "r1", createdAt = "2026-01-01T00:00:00Z")

    val bobAfterRekey = ChainEngine.decodeRawBlocksWithRatchet(listOf(rekeyRow), bobBundle, bob.pubFp, "bob", myIdentity = bob)
    assertTrue(bobAfterRekey.ratcheted)
    assertEquals(1, bobAfterRekey.bundle.epoch)

    val malloryAfterRekey = ChainEngine.decodeRawBlocksWithRatchet(listOf(rekeyRow), malloryBundle, mallory.pubFp, "mallory", myIdentity = mallory)
    assertFalse(malloryAfterRekey.ratcheted)
    assertEquals(0, malloryAfterRekey.bundle.epoch)

    // Alice encrypts message in e1 -> Bob opens it, Mallory cannot!
    val aliceE1 = CryptoEngine.ratchetBundlePcs(aliceBundle, 1, seed1)
    val secretMsg = buildSignedPayloadV4(alice, "alice", "msg", "e1-top-secret", aliceE1.fingerprint, emptyList(), ts + 1000L, "00" + "b".repeat(62), epoch = 1)
    val secretSealed = CryptoEngine.sealRaw(aliceE1.aesKeyBytes, json.encodeToString(JsonObject.serializer(), secretMsg), CryptoEngine.epochAad(aliceE1))

    assertNotNull(CryptoEngine.openRaw(bobAfterRekey.bundle.aesKeyBytes, secretSealed.ciphertext, secretSealed.iv, CryptoEngine.epochAad(bobAfterRekey.bundle)))
    assertNull(CryptoEngine.openRaw(malloryAfterRekey.bundle.aesKeyBytes, secretSealed.ciphertext, secretSealed.iv, CryptoEngine.epochAad(malloryAfterRekey.bundle)))
  }

  @Test
  fun phase2ProtocolV4JsonVectorsMatchKotlinExactly() {
    val vectorFile = listOf(
      File("tests/vectors/protocol-v4.json"),
      File("../tests/vectors/protocol-v4.json"),
      File("../../tests/vectors/protocol-v4.json"),
    ).firstOrNull { it.exists() }
      ?: error("Cannot locate tests/vectors/protocol-v4.json from working dir ${File(".").absolutePath}")

    val doc = Json.parseToJsonElement(vectorFile.readText()).jsonObject
    val v4 = doc["v4Kdf"]!!.jsonObject
    val creds = CryptoEngine.computeGateCredentials(
      v4["phrase"]!!.jsonPrimitive.content,
      v4["passcode"]!!.jsonPrimitive.content,
      version = "v4",
      kdfSalt = v4["kdfSalt"]!!.jsonPrimitive.content,
    )

    val invVec = doc["v4Invite"]!!.jsonObject
    val invSecret = invVec["secretHex"]!!.jsonPrimitive.content
    val invSalt = invVec["saltHex"]!!.jsonPrimitive.content
    val invUri = invVec["inviteUri"]!!.jsonPrimitive.content
    assertEquals(invUri, CryptoEngine.encodeV4Invite(invSecret, invSalt))
    val parsedInv = CryptoEngine.parseV4Invite(invUri)
    assertNotNull(parsedInv)
    assertEquals(invSecret, parsedInv!!.secretHex)
    assertEquals(invSalt, parsedInv.saltHex)

    val p4Vec = doc["payloadV4"]!!.jsonObject
    val p4Obj = p4Vec["payloadObj"]!!.jsonObject
    val p4RoomFp = p4Vec["roomFp"]!!.jsonPrimitive.content
    assertEquals(p4Vec["canonicalPayloadV4"]!!.jsonPrimitive.content, CryptoEngine.canonicalPayloadV4(p4Obj))
    assertEquals(p4Vec["blockId"]!!.jsonPrimitive.content, CryptoEngine.computeBlockIdV4(p4Obj))
    val v4Res = CryptoEngine.verifyPayloadEnvelope(p4Obj, p4RoomFp)
    assertTrue(v4Res.valid)
    assertEquals(4, v4Res.version)
    assertEquals(p4Vec["blockId"]!!.jsonPrimitive.content, v4Res.blockId)

    val pcsVec = doc["pcsRekey"]!!.jsonObject
    val wrapOut = CryptoEngine.eciesWrapSeed(
      seedBytes = CryptoEngine.fromHex(pcsVec["epochSeedHex"]!!.jsonPrimitive.content),
      recipientEncPubB64 = pcsVec["recipientEncPub"]!!.jsonPrimitive.content,
      senderPubFp = pcsVec["senderPubFp"]!!.jsonPrimitive.content,
      recipientPubFp = pcsVec["recipientPubFp"]!!.jsonPrimitive.content,
      nextEpoch = pcsVec["nextEpoch"]!!.jsonPrimitive.int,
      roomFp = pcsVec["roomFp"]!!.jsonPrimitive.content,
      ephPrivOverride = CryptoEngine.fromHex(pcsVec["ephPrivHex"]!!.jsonPrimitive.content),
      ivOverride = CryptoEngine.fromHex(pcsVec["ivHex"]!!.jsonPrimitive.content),
    )
    val expectedWrap = pcsVec["wrap"]!!.jsonObject
    assertEquals(expectedWrap["epk"]!!.jsonPrimitive.content, wrapOut.epk)
    assertEquals(expectedWrap["iv"]!!.jsonPrimitive.content, wrapOut.iv)
    assertEquals(expectedWrap["ct"]!!.jsonPrimitive.content, wrapOut.ct)

    val unwrappedSeed = CryptoEngine.eciesUnwrapSeed(
      wrap = wrapOut,
      recipientEncPrivBytes = CryptoEngine.fromHex(pcsVec["recipientEncPrivHex"]!!.jsonPrimitive.content),
      senderPubFp = pcsVec["senderPubFp"]!!.jsonPrimitive.content,
      recipientPubFp = pcsVec["recipientPubFp"]!!.jsonPrimitive.content,
      nextEpoch = pcsVec["nextEpoch"]!!.jsonPrimitive.int,
      roomFp = pcsVec["roomFp"]!!.jsonPrimitive.content,
    )
    assertNotNull(unwrappedSeed)
    assertEquals(pcsVec["epochSeedHex"]!!.jsonPrimitive.content, CryptoEngine.toHex(unwrappedSeed!!))

    val pcsE1 = CryptoEngine.ratchetBundlePcs(creds.bundle, 1, unwrappedSeed)
    assertEquals(pcsVec["pcsE1AesHex"]!!.jsonPrimitive.content, CryptoEngine.toHex(pcsE1.aesKeyBytes))
    assertEquals(pcsVec["pcsE1RatchetHex"]!!.jsonPrimitive.content, CryptoEngine.toHex(pcsE1.ratchetKeyBytes))

    val dagVec = doc["dagSort"]!!.jsonObject
    val inputDagNodes = dagVec["inputNodes"]!!.jsonArray.map { el ->
      val o = el.jsonObject
      DagNode(
        blockId = o["blockId"]!!.jsonPrimitive.content,
        parentHashes = o["parentHashes"]!!.jsonArray.map { it.jsonPrimitive.content },
        ts = o["ts"]!!.jsonPrimitive.long,
        clientPow = o["clientPow"]!!.jsonPrimitive.content,
      )
    }
    val dagSorted = DagLedger.sortDagNodes(inputDagNodes)
    assertEquals(
      dagVec["expectedOrder"]!!.jsonArray.map { it.jsonPrimitive.content },
      dagSorted.ordered.map { it.blockId },
    )
    assertEquals(
      dagVec["expectedTips"]!!.jsonArray.map { it.jsonPrimitive.content },
      dagSorted.tips,
    )
  }

  @Test
  fun ratchetWipePreservesTagKeyAndMalformedV4PayloadsDoNotThrow() {
    val inv = CryptoEngine.createV4Invite()
    val base = CryptoEngine.deriveRoomBundle(inv.secretHex, version = "v4", saltHex = inv.saltHex)
    val expectedTagHex = CryptoEngine.toHex(base.tagKeyBytes)
    val e1Psk = CryptoEngine.ratchetBundle(base, 1, "seed12345678")
    base.wipe()
    assertEquals(expectedTagHex, CryptoEngine.toHex(e1Psk.tagKeyBytes))

    val seed = ByteArray(32) { 0x42 }
    val e2Pcs = CryptoEngine.ratchetBundlePcs(e1Psk, 2, seed)
    e1Psk.wipe()
    assertEquals(expectedTagHex, CryptoEngine.toHex(e2Pcs.tagKeyBytes))
    assertTrue(e2Pcs.aesKeyBytes.any { it != 0.toByte() })

    val id = CryptoEngine.createIdentity()
    val roomFp = e2Pcs.fingerprint
    val malformedPayloads = listOf(
      buildJsonObject { put("v", JsonPrimitive("4")) },
      buildJsonObject { put("v", buildJsonObject { put("x", JsonPrimitive(1)) }) },
      buildJsonObject {
        put("v", JsonPrimitive(4))
        put("kind", JsonPrimitive("msg"))
        put("t", JsonPrimitive("hi"))
        put("alias", JsonPrimitive("alice"))
        put("pub", JsonPrimitive(id.pub))
        put("pubFp", JsonPrimitive(id.pubFp))
        put("sig", JsonPrimitive("AAAA"))
        put("clientSeq", JsonPrimitive("seq1"))
        put("parentHashes", buildJsonArray { add(buildJsonObject { put("bad", JsonPrimitive(1)) }) })
        put("ts", buildJsonArray { add(JsonPrimitive(1)) })
        put("meta", JsonPrimitive("not-an-object"))
        put("ttl", JsonPrimitive("30"))
      },
      buildJsonObject {
        put("v", JsonPrimitive(4))
        put("kind", JsonPrimitive("msg"))
        put("t", JsonPrimitive("hi"))
        put("alias", JsonPrimitive("alice"))
        put("pub", JsonPrimitive(id.pub))
        put("pubFp", JsonPrimitive(id.pubFp))
        put("sig", JsonPrimitive("AAAA"))
        put("clientSeq", JsonPrimitive("seq2"))
        put("parentHashes", buildJsonArray {})
        put("ts", JsonPrimitive(1_767_225_600_000L))
        put("blockId", buildJsonObject {})
      },
    )

    for ((idx, obj) in malformedPayloads.withIndex()) {
      assertFalse(CryptoEngine.verifyPayloadEnvelope(obj, roomFp).valid)
      val sealed = CryptoEngine.sealRaw(
        e2Pcs.aesKeyBytes,
        json.encodeToString(JsonObject.serializer(), obj),
        CryptoEngine.epochAad(e2Pcs),
      )
      val row = RawBlock(
        id = "mal_$idx",
        height = (idx + 1).toLong(),
        alias = "nd_$idx",
        ciphertext = sealed.ciphertext,
        iv = sealed.iv,
        prevHash = "",
        hash = "mal_$idx",
        createdAt = "2026-01-01T00:00:00Z",
      )
      val decoded = ChainEngine.decodeRawBlocksWithRatchet(listOf(row), e2Pcs, id.pubFp, "alice")
      assertEquals(1, decoded.blocks.size)
      assertFalse(decoded.blocks[0].sigValid)
    }

    e2Pcs.wipe()
    id.wipe()
  }
}
