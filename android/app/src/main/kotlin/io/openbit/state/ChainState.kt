package io.openbit.state

import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.LightningResult
import io.openbit.btc.MAX_BTC_SATS
import io.openbit.btc.SettlementState
import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.RoomBundle
import io.openbit.net.RawBlock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Arrays
import java.util.Locale

@Serializable
data class PayloadV2(
  val v: Int = 2,
  val kind: String,
  val t: String,
  val alias: String,
  val pub: String,
  val pubFp: String,
  val sig: String,
  val clientSeq: String,
  val clientNonce: Int,
  val clientPow: String,
  val ttl: Int? = null,
  val epoch: Int? = null,
  val ts: Long? = null,
  val meta: JsonObject? = null,
)

data class DecodedBlock(
  val id: String,
  val height: Long,
  val alias: String,
  val kind: String,
  val text: String,
  val meta: JsonObject? = null,
  val ttl: Int? = null,
  val epoch: Int = 0,
  val hash: String,
  val prevHash: String,
  val nonce: Long,
  val createdAt: String,
  val mine: Boolean,
  val sealed: Boolean = false,
  val shredded: Boolean = false,
  val burnedLocally: Boolean = false,
  val pub: String? = null,
  val pubFp: String? = null,
  val sig: String? = null,
  val clientSeq: String? = null,
  val clientNonce: Int? = null,
  val clientPow: String? = null,
  val sigValid: Boolean = false,
  val replayAttack: Boolean = false,
  val aliasConflict: Boolean = false,
)

data class PeerInfo(
  val alias: String,
  val pubFp: String,
  val at: String,
)

data class WalletBinding(
  val alias: String,
  val address: String,
  val type: String,
  val at: String,
)

data class SettlementEntry(
  val alias: String,
  val at: String,
  val state: SettlementState = SettlementState.REQUESTED,
  val txid: String? = null,
  val verifiedOnChain: Boolean = false,
  val peerClaimedVerified: Boolean = false,
  val paidSats: Long? = null,
  val confirmations: Int? = null,
  val settledVia: String? = null,
  val preimageHash: String? = null,
  val replayBlocked: Boolean = false,
  val verificationSource: String? = null,
)

data class GraceKey(
  val aesKeyBytes: ByteArray,
  val aad: String?,
  val epoch: Int = 0,
) {
  fun wipe() {
    Arrays.fill(aesKeyBytes, 0)
  }
}

data class FoldedChainState(
  val visibleBlocks: List<DecodedBlock>,
  val peers: Map<String, PeerInfo>,
  val wallets: Map<String, WalletBinding>,
  val verifiedPeers: Set<String> = emptySet(),
  val reactions: Map<Long, Map<String, List<String>>>,
  val pollVotes: Map<Long, Map<String, Int>>,
  val rsvps: Map<Long, Map<String, Pair<String, String>>>,
  val settlements: Map<Long, Map<String, SettlementEntry>>,
  val acks: Map<Long, Map<String, PeerInfo>>,
  val vibes: Map<String, String>,
  val usedTxIds: Set<String>,
  val txIdFirstClaim: Map<String, Pair<Long, String>>,
  val burnedHeights: Set<Long>,
  val conflictHeights: Set<Long>,
  val hiddenInvalidCount: Int = 0,
)

data class DecodeBatchResult(
  val blocks: List<DecodedBlock>,
  val bundle: RoomBundle,
  val graceKey: GraceKey?,
  val ratcheted: Boolean,
  val priorEpochKeys: Map<Int, GraceKey> = emptyMap(),
)

data class LightningBlockCheck(
  val valid: Boolean,
  val invoice: String? = null,
  val invoiceSats: Long? = null,
  val reason: String? = null,
)

data class TargetKeyStatus(
  val required: Boolean,
  val verified: Boolean,
  val pubFp: String? = null,
  val alias: String? = null,
  val safetyNumber: String? = null,
)

object ChainEngine {
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private val HIDDEN_CONTROL_KINDS = setOf("react", "vote", "rsvp", "settle", "ack", "rekey")

  fun decodeRawBlocksWithRatchet(
    rows: List<RawBlock>,
    bundle: RoomBundle,
    myPubFp: String,
    myAlias: String,
    graceKey: GraceKey? = null,
    nowMs: Long = System.currentTimeMillis(),
    priorEpochKeys: Map<Int, GraceKey> = emptyMap(),
    seenSenderSeq: MutableSet<String>? = null,
    allowLegacyV2: Boolean = false,
  ): DecodeBatchResult {
    val ordered = rows.sortedBy { it.height }
    var activeBundle = bundle
    var activeGrace = graceKey
    val epochMap = LinkedHashMap<Int, GraceKey>(priorEpochKeys)
    if (activeGrace != null && !epochMap.containsKey(activeGrace.epoch)) {
      epochMap[activeGrace.epoch] = activeGrace
    }
    var ratcheted = false
    val out = ArrayList<DecodedBlock>(ordered.size)
    val localSeqSet = seenSenderSeq ?: HashSet()

    for (row in ordered) {
      if (row.ciphertext.isEmpty() || row.iv.isEmpty() || row.ciphertext == "__shredded__") {
        out.add(
          DecodedBlock(
            id = row.id,
            height = row.height,
            alias = row.alias,
            kind = row.kind,
            text = "",
            hash = row.hash,
            prevHash = row.prevHash,
            nonce = row.nonce,
            createdAt = row.createdAt,
            mine = false,
            sealed = true,
            shredded = true,
            sigValid = false,
          ),
        )
        continue
      }

      val currentAad = CryptoEngine.epochAad(activeBundle)
      var openedWithGrace = false
      var plainJson = CryptoEngine.openRaw(activeBundle.aesKeyBytes, row.ciphertext, row.iv, currentAad)
      if (plainJson == null && epochMap.isNotEmpty()) {
        for (entry in epochMap.values) {
          plainJson = CryptoEngine.openRaw(entry.aesKeyBytes, row.ciphertext, row.iv, entry.aad)
          if (plainJson != null) {
            openedWithGrace = true
            break
          }
        }
      }

      if (plainJson == null) {
        out.add(
          DecodedBlock(
            id = row.id,
            height = row.height,
            alias = row.alias,
            kind = row.kind,
            text = "",
            hash = row.hash,
            prevHash = row.prevHash,
            nonce = row.nonce,
            createdAt = row.createdAt,
            mine = false,
            sealed = true,
            sigValid = false,
          ),
        )
        continue
      }

      val parsedObj = try {
        json.parseToJsonElement(plainJson).jsonObject
      } catch (_: Exception) {
        null
      }

      if (parsedObj == null) {
        out.add(
          DecodedBlock(
            id = row.id,
            height = row.height,
            alias = row.alias,
            kind = row.kind,
            text = "",
            hash = row.hash,
            prevHash = row.prevHash,
            nonce = row.nonce,
            createdAt = row.createdAt,
            mine = false,
            sealed = true,
            sigValid = false,
          ),
        )
        continue
      }

      val v = parsedObj["v"]?.jsonPrimitive?.intOrNull
      if (v == 2 || v == 3) {
        val kind = parsedObj["kind"]?.jsonPrimitive?.contentOrNull ?: row.kind
        val text = parsedObj["t"]?.jsonPrimitive?.contentOrNull ?: ""
        val alias = parsedObj["alias"]?.jsonPrimitive?.contentOrNull ?: row.alias
        val pub = parsedObj["pub"]?.jsonPrimitive?.contentOrNull
        val sig = parsedObj["sig"]?.jsonPrimitive?.contentOrNull
        val clientSeq = parsedObj["clientSeq"]?.jsonPrimitive?.contentOrNull
        val clientNonce = parsedObj["clientNonce"]?.jsonPrimitive?.intOrNull
        val clientPow = parsedObj["clientPow"]?.jsonPrimitive?.contentOrNull
        val ttl = parsedObj["ttl"]?.jsonPrimitive?.intOrNull
        val payloadEpoch = parsedObj["epoch"]?.jsonPrimitive?.intOrNull
        val innerTsMs = parsedObj["ts"]?.jsonPrimitive?.longOrNull
        val effectiveCreatedAt = if (innerTsMs != null && innerTsMs > 0L) {
          Instant.ofEpochMilli(innerTsMs).toString()
        } else {
          row.createdAt
        }
        val meta = parsedObj["meta"] as? JsonObject

        // Zero default-valid state: strictly verify signature and independently derive 256-bit pubFp
        val sigCheck = CryptoEngine.verifyPayloadEnvelope(
          parsedObj,
          activeBundle.fingerprint,
          allowLegacyV2 = allowLegacyV2,
          roomKdfVersion = activeBundle.kdfVersion,
        )
        val derivedFp = sigCheck.derivedPubFp
        var replayAttack = false
        if (sigCheck.valid && derivedFp != null && !clientSeq.isNullOrEmpty()) {
          val seqKey = "$derivedFp:$clientSeq"
          if (!localSeqSet.add(seqKey)) {
            replayAttack = true
          }
        }
        val sigValid = sigCheck.valid && !replayAttack

        val blockEpoch = payloadEpoch ?: activeBundle.epoch
        out.add(
          DecodedBlock(
            id = row.id,
            height = rowHeightOr(row.height),
            alias = alias,
            kind = kind,
            text = text,
            meta = meta,
            ttl = ttl,
            epoch = blockEpoch,
            hash = row.hash,
            prevHash = row.prevHash,
            nonce = row.nonce,
            createdAt = effectiveCreatedAt,
            mine = derivedFp != null && myPubFp.isNotEmpty() && (derivedFp == myPubFp || derivedFp.startsWith(myPubFp)),
            pub = pub,
            pubFp = derivedFp,
            sig = sig,
            clientSeq = clientSeq,
            clientNonce = clientNonce,
            clientPow = clientPow,
            sigValid = sigValid,
            replayAttack = replayAttack,
          ),
        )

        val nextEpoch = meta?.get("nextEpoch")?.jsonPrimitive?.intOrNull
        val seed = meta?.get("seed")?.jsonPrimitive?.contentOrNull
        if (
          !openedWithGrace &&
          !replayAttack &&
          kind == "rekey" &&
          sigValid &&
          (payloadEpoch ?: 0) == activeBundle.epoch &&
          nextEpoch != null &&
          seed != null &&
          seed.length in 8..128 &&
          nextEpoch > activeBundle.epoch &&
          nextEpoch <= activeBundle.epoch + 16
        ) {
          val prevGrace = GraceKey(
            aesKeyBytes = activeBundle.aesKeyBytes.copyOf(),
            aad = currentAad,
            epoch = activeBundle.epoch,
          )
          activeGrace = prevGrace
          epochMap[activeBundle.epoch] = prevGrace
          while (epochMap.size > 3) {
            val oldestKey = epochMap.keys.firstOrNull() ?: break
            epochMap.remove(oldestKey)?.wipe()
          }
          activeBundle = CryptoEngine.ratchetBundle(activeBundle, nextEpoch, seed)
          ratcheted = true
        }
      } else {
        // Legacy v1 payload: explicitly unauthenticated (sigValid = false)
        val text = parsedObj["t"]?.jsonPrimitive?.contentOrNull ?: ""
        val meta = parsedObj["meta"] as? JsonObject
        out.add(
          DecodedBlock(
            id = row.id,
            height = row.height,
            alias = row.alias,
            kind = row.kind,
            text = text,
            meta = meta,
            hash = row.hash,
            prevHash = row.prevHash,
            nonce = row.nonce,
            createdAt = row.createdAt,
            mine = row.alias == myAlias,
            sigValid = false,
          ),
        )
      }
    }

    return DecodeBatchResult(out, activeBundle, activeGrace, ratcheted, epochMap)
  }

  private fun rowHeightOr(h: Long): Long = h

  fun parseIsoMillis(iso: String): Long? = try {
    OffsetDateTime.parse(iso).toInstant().toEpochMilli()
  } catch (_: Exception) {
    try {
      Instant.parse(iso).toEpochMilli()
    } catch (_: Exception) {
      null
    }
  }

  fun foldBlocks(
    blocks: List<DecodedBlock>,
    myPubFp: String? = null,
    myAlias: String? = null,
    nowMs: Long = System.currentTimeMillis(),
    localVerifications: Map<String, SettlementEntry> = emptyMap(),
    showInvalid: Boolean = false,
    verifiedPeers: Set<String> = emptySet(),
  ): FoldedChainState {
    val peers = LinkedHashMap<String, PeerInfo>()
    if (myPubFp != null && myAlias != null) {
      peers[myPubFp] = PeerInfo(myAlias, myPubFp, "")
    }
    val wallets = LinkedHashMap<String, WalletBinding>()
    val reactions = LinkedHashMap<Long, MutableMap<String, MutableList<String>>>()
    val pollVotes = LinkedHashMap<Long, MutableMap<String, Int>>()
    val rsvps = LinkedHashMap<Long, MutableMap<String, Pair<String, String>>>()
    val settlements = LinkedHashMap<Long, MutableMap<String, SettlementEntry>>()
    val acks = LinkedHashMap<Long, MutableMap<String, PeerInfo>>()
    val vibes = LinkedHashMap<String, String>()
    val usedTxIds = LinkedHashSet<String>()
    val txIdFirstClaim = LinkedHashMap<String, Pair<Long, String>>()
    val burnedHeights = LinkedHashSet<Long>()
    val conflictHeights = LinkedHashSet<Long>()
    val aliasOwner = LinkedHashMap<String, String>()
    val visibleBlocks = ArrayList<DecodedBlock>()
    var hiddenInvalidCount = 0

    for (b in blocks) {
      if (!b.shredded && !b.sealed && (!b.sigValid || b.replayAttack)) {
        hiddenInvalidCount += 1
        if (showInvalid) {
          visibleBlocks.add(b)
        }
        continue
      }

      if (!b.sealed && b.height > 0 && !b.pubFp.isNullOrEmpty()) {
        peers[b.pubFp] = PeerInfo(b.alias, b.pubFp, b.createdAt)
        val aliasKey = b.alias.lowercase(Locale.US)
        val prevOwner = aliasOwner[aliasKey]
        if (prevOwner == null) {
          aliasOwner[aliasKey] = b.pubFp
        } else if (prevOwner != b.pubFp) {
          conflictHeights.add(b.height)
        }
      }

      if (b.shredded && b.height > 0) burnedHeights.add(b.height)
      val ttlSec = b.ttl ?: b.meta?.get("ttl")?.jsonPrimitive?.intOrNull
      if (ttlSec != null && ttlSec > 0 && b.height > 0) {
        val created = parseIsoMillis(b.createdAt)
        if (created != null && nowMs >= created + ttlSec * 1000L) {
          burnedHeights.add(b.height)
        }
      }

      val actor = b.pubFp ?: b.alias
      val target = b.meta?.get("target")?.jsonPrimitive?.longOrNull
      val hasConflict = conflictHeights.contains(b.height)

      if (b.kind == "vibe" && !b.sealed) {
        vibes[actor] = b.text
        visibleBlocks.add(b.copy(aliasConflict = hasConflict))
        continue
      }

      if (b.kind == "wallet" && !b.sealed) {
        val rawAddr = b.meta?.get("address")?.jsonPrimitive?.contentOrNull ?: b.text
        val check = BtcEngine.validateBtcAddress(rawAddr)
        if (check is BtcAddressResult.Valid && b.sigValid && !hasConflict && !b.pubFp.isNullOrEmpty()) {
          wallets[b.pubFp] = WalletBinding(b.alias, check.address, check.type, b.createdAt)
        }
        visibleBlocks.add(b.copy(aliasConflict = hasConflict))
        continue
      }

      if (!b.sealed && b.kind in HIDDEN_CONTROL_KINDS) {
        if (target != null) {
          when (b.kind) {
            "react" -> {
              val emoji = b.meta.get("emoji")?.jsonPrimitive?.contentOrNull ?: b.text
              if (emoji.isNotEmpty()) {
                val map = reactions.getOrPut(target) { LinkedHashMap() }
                val list = map.getOrPut(emoji) { ArrayList() }
                if (actor in list) list.remove(actor) else list.add(actor)
                if (list.isEmpty()) map.remove(emoji)
              }
            }
            "vote" -> {
              val opt = b.meta.get("option")?.jsonPrimitive?.intOrNull ?: -1
              if (opt >= 0) {
                pollVotes.getOrPut(target) { LinkedHashMap() }[actor] = opt
              }
            }
            "rsvp" -> {
              val status = b.meta.get("status")?.jsonPrimitive?.contentOrNull
              if (status == "in" || status == "maybe" || status == "out") {
                rsvps.getOrPut(target) { LinkedHashMap() }[actor] = b.alias to status
              }
            }
            "settle" -> {
              if (!b.sigValid || b.replayAttack) continue
              val map = settlements.getOrPut(target) { LinkedHashMap() }
              val rawTx = b.meta.get("txid")?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
              val txid = if (BtcEngine.isValidTxId(rawTx)) rawTx.lowercase(Locale.US) else null
              var replayBlocked = false
              if (txid != null) {
                val firstClaim = txIdFirstClaim[txid]
                if (firstClaim != null && (firstClaim.first != target || firstClaim.second != actor)) {
                  replayBlocked = true
                } else if (firstClaim == null) {
                  txIdFirstClaim[txid] = target to actor
                }
                usedTxIds.add(txid)
              }
              // NEVER trust peer-asserted verifiedOnChain: true without local verification
              val peerClaimed = b.meta.get("verifiedOnChain")?.jsonPrimitive?.booleanOrNull == true
              val localMatch = if (!replayBlocked && txid != null) localVerifications["$target:$txid"] else null
              val verifiedOnChain = localMatch?.verifiedOnChain == true
              val paidSats = localMatch?.paidSats ?: b.meta.get("paidSats")?.jsonPrimitive?.longOrNull
              val conf = localMatch?.confirmations ?: b.meta.get("confirmations")?.jsonPrimitive?.intOrNull
              val settledVia = b.meta.get("settledVia")?.jsonPrimitive?.contentOrNull
              val rawPreHash = b.meta.get("preimageHash")?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
              val preimageHash = if (BtcEngine.isValidTxId(rawPreHash)) rawPreHash.lowercase(Locale.US) else null
              val entryState = when {
                replayBlocked -> SettlementState.REPLAY_BLOCKED
                localMatch != null -> localMatch.state
                txid != null || peerClaimed -> SettlementState.CLAIMED_UNVERIFIED
                else -> SettlementState.REQUESTED
              }
              map[actor] = SettlementEntry(
                alias = b.alias,
                at = b.createdAt,
                state = entryState,
                txid = txid,
                verifiedOnChain = verifiedOnChain,
                peerClaimedVerified = peerClaimed,
                paidSats = paidSats,
                confirmations = conf,
                settledVia = settledVia,
                preimageHash = preimageHash,
                replayBlocked = replayBlocked,
                verificationSource = localMatch?.verificationSource,
              )
            }
            "ack" -> {
              acks.getOrPut(target) { LinkedHashMap() }[actor] = PeerInfo(b.alias, actor, b.createdAt)
            }
          }
        }
        continue
      }

      if (b.height in burnedHeights) {
        visibleBlocks.add(
          b.copy(
            text = "",
            meta = null,
            burnedLocally = true,
            aliasConflict = hasConflict,
          ),
        )
      } else {
        visibleBlocks.add(b.copy(aliasConflict = hasConflict))
      }
    }

    return FoldedChainState(
      visibleBlocks = visibleBlocks,
      peers = peers,
      wallets = wallets,
      verifiedPeers = verifiedPeers.map { it.trim().lowercase(Locale.US) }.filter { it.isNotEmpty() }.toSet(),
      reactions = reactions,
      pollVotes = pollVotes,
      rsvps = rsvps,
      settlements = settlements,
      acks = acks,
      vibes = vibes,
      usedTxIds = usedTxIds,
      txIdFirstClaim = txIdFirstClaim,
      burnedHeights = burnedHeights,
      conflictHeights = conflictHeights,
      hiddenInvalidCount = hiddenInvalidCount,
    )
  }

  fun hasAliasConflict(state: FoldedChainState, alias: String): Boolean {
    val lower = alias.lowercase(Locale.US)
    val fps = state.peers.values.filter { it.alias.lowercase(Locale.US) == lower }.map { it.pubFp }.toSet()
    return fps.size > 1
  }

  fun resolveTargetAddressForBlock(state: FoldedChainState, block: DecodedBlock): BtcAddressResult? {
    val rawAddress = block.meta?.get("address")?.jsonPrimitive?.contentOrNull
    if (!rawAddress.isNullOrEmpty()) {
      return BtcEngine.validateBtcAddress(rawAddress)
    }
    if (block.kind == "split") {
      val w = block.pubFp?.let { state.wallets[it] } ?: return null
      return BtcAddressResult.Valid(w.address, "bc", if (w.type == "P2TR") 1 else 0, w.type)
    }
    val toPubFp = block.meta?.get("toPubFp")?.jsonPrimitive?.contentOrNull
    if (!toPubFp.isNullOrEmpty()) {
      val w = state.wallets[toPubFp] ?: return null
      return BtcAddressResult.Valid(w.address, "bc", if (w.type == "P2TR") 1 else 0, w.type)
    }
    val toLabel = block.meta?.get("to")?.jsonPrimitive?.contentOrNull.orEmpty()
    if (toLabel.startsWith("@")) {
      val target = toLabel.substring(1).lowercase(Locale.US)
      val matches = state.wallets.values.filter { it.alias.lowercase(Locale.US) == target }
      if (matches.size == 1) {
        val w = matches[0]
        return BtcAddressResult.Valid(w.address, "bc", if (w.type == "P2TR") 1 else 0, w.type)
      }
    }
    return null
  }

  fun validateLightningBlockAmount(block: DecodedBlock): LightningBlockCheck {
    val rail = block.meta?.get("rail")?.jsonPrimitive?.contentOrNull
    if (rail != "lightning") return LightningBlockCheck(valid = true)
    val rawInvoice = block.meta.get("invoice")?.jsonPrimitive?.contentOrNull.orEmpty()
    if (rawInvoice.isEmpty()) {
      return LightningBlockCheck(valid = false, reason = "Missing BOLT-11 invoice")
    }
    return when (val ln = BtcEngine.parseLightningInvoice(rawInvoice)) {
      is LightningResult.Invalid -> LightningBlockCheck(valid = false, reason = ln.reason)
      is LightningResult.Valid -> {
        val rawSats = block.meta.get("sats")?.jsonPrimitive?.longOrNull
        if (ln.sats != null && rawSats != null && ln.sats != rawSats) {
          LightningBlockCheck(
            valid = false,
            invoice = ln.invoice,
            invoiceSats = ln.sats,
            reason = "Invoice amount (${BtcEngine.formatSats(ln.sats)}) mismatches block amount (${BtcEngine.formatSats(rawSats)})",
          )
        } else {
          LightningBlockCheck(valid = true, invoice = ln.invoice, invoiceSats = ln.sats)
        }
      }
    }
  }

  fun getBlockExpectedSats(state: FoldedChainState, block: DecodedBlock): Long? {
    val rawSats = block.meta?.get("sats")?.jsonPrimitive?.longOrNull ?: return null
    if (rawSats <= 0L || rawSats > MAX_BTC_SATS) return null
    if (block.meta.get("rail")?.jsonPrimitive?.contentOrNull == "lightning") {
      if (!validateLightningBlockAmount(block).valid) return null
    }
    if (block.kind == "split") {
      val snapCount = block.meta.get("participantCount")?.jsonPrimitive?.intOrNull?.takeIf { it >= 2 }?.toLong()
        ?: (block.meta.get("participants") as? JsonArray)?.size?.takeIf { it >= 2 }?.toLong()
      val splitAmong = snapCount ?: maxOf(state.peers.size, 2).toLong()
      return (rawSats + splitAmong - 1L) / splitAmong
    }
    return rawSats
  }

  fun createSplitSnapshot(state: FoldedChainState, totalSats: Long, myPubFp: String): Triple<List<String>, Int, Long> {
    val set = LinkedHashSet<String>()
    state.peers.keys.filter { it.isNotEmpty() }.forEach { set.add(it) }
    if (myPubFp.isNotEmpty()) set.add(myPubFp)
    val participants = set.sorted()
    val count = maxOf(participants.size, 2)
    val perPeer = (totalSats + count.toLong() - 1L) / count.toLong()
    return Triple(participants, count, perPeer)
  }

  fun computePeerSafetyNumber(pubFp: String?): String {
    val norm = pubFp?.trim()?.lowercase(Locale.US).orEmpty()
    if (norm.isEmpty()) return ""
    val digest = java.security.MessageDigest.getInstance("SHA-256")
      .digest("openbit:safety:v1|$norm".toByteArray(Charsets.UTF_8))
    val a = (((digest[0].toInt() and 0xff) shl 16) or ((digest[1].toInt() and 0xff) shl 8) or (digest[2].toInt() and 0xff)) % 10000
    val b = (((digest[3].toInt() and 0xff) shl 16) or ((digest[4].toInt() and 0xff) shl 8) or (digest[5].toInt() and 0xff)) % 10000
    val c = (((digest[6].toInt() and 0xff) shl 16) or ((digest[7].toInt() and 0xff) shl 8) or (digest[8].toInt() and 0xff)) % 10000
    return String.format(Locale.US, "%04d-%04d-%04d", a, b, c)
  }

  fun isPeerVerified(state: FoldedChainState, pubFp: String?): Boolean {
    val norm = pubFp?.trim()?.lowercase(Locale.US).orEmpty()
    if (norm.isEmpty()) return false
    return state.verifiedPeers.contains(norm)
  }

  fun getTargetKeyStatus(state: FoldedChainState, block: DecodedBlock, myPubFp: String = ""): TargetKeyStatus {
    val selfFp = myPubFp.trim().lowercase(Locale.US)
    var targetFp = block.meta?.get("toPubFp")?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
    var targetAlias = block.meta?.get("to")?.jsonPrimitive?.contentOrNull?.let {
      if (it.startsWith("@")) it.substring(1) else null
    }
    if (targetFp.isEmpty() && targetAlias != null) {
      val lower = targetAlias.lowercase(Locale.US)
      val wMatches = state.wallets.entries.filter { it.value.alias.lowercase(Locale.US) == lower }
      if (wMatches.size == 1) {
        targetFp = wMatches[0].key.lowercase(Locale.US)
      } else {
        val pMatches = state.peers.values.filter { it.alias.lowercase(Locale.US) == lower }
        if (pMatches.size == 1) targetFp = pMatches[0].pubFp.lowercase(Locale.US)
      }
    }
    if (targetFp.isEmpty()) {
      val blockFp = block.pubFp?.trim()?.lowercase(Locale.US).orEmpty()
      if (blockFp.isNotEmpty() && blockFp != selfFp && (block.kind == "split" || block.kind == "pay" || block.kind == "wallet")) {
        targetFp = blockFp
        if (targetAlias == null) targetAlias = block.alias
      }
    }
    if (targetFp.isEmpty() || (selfFp.isNotEmpty() && targetFp == selfFp)) {
      return TargetKeyStatus(
        required = false,
        verified = true,
        pubFp = targetFp.ifEmpty { null },
        alias = targetAlias,
        safetyNumber = if (targetFp.isNotEmpty()) computePeerSafetyNumber(targetFp) else null,
      )
    }
    if (targetAlias == null) {
      targetAlias = state.peers.entries.firstOrNull { it.key.lowercase(Locale.US) == targetFp }?.value?.alias
    }
    return TargetKeyStatus(
      required = true,
      verified = isPeerVerified(state, targetFp),
      pubFp = targetFp,
      alias = targetAlias,
      safetyNumber = computePeerSafetyNumber(targetFp),
    )
  }

  fun getBlockWalletUri(
    state: FoldedChainState,
    block: DecodedBlock,
    requireVerified: Boolean = false,
    myPubFp: String = "",
    allowUnverified: Boolean = false,
  ): String? {
    if (!block.sigValid || block.aliasConflict) return null
    if (requireVerified && !allowUnverified) {
      val keyStatus = getTargetKeyStatus(state, block, myPubFp)
      if (keyStatus.required && !keyStatus.verified) return null
    }
    val sats = getBlockExpectedSats(state, block) ?: return null
    val rail = block.meta?.get("rail")?.jsonPrimitive?.contentOrNull
    val invoice = block.meta?.get("invoice")?.jsonPrimitive?.contentOrNull
    return try {
      if (rail == "lightning" && !invoice.isNullOrEmpty()) {
        BtcEngine.buildLightningUri(invoice)
      } else {
        val resolved = resolveTargetAddressForBlock(state, block)
        if (resolved is BtcAddressResult.Valid) {
          val msg = if (block.kind == "split") block.text
          else block.meta?.get("note")?.jsonPrimitive?.contentOrNull
          BtcEngine.buildBip21Uri(resolved.address, sats = sats, message = msg)
        } else {
          null
        }
      }
    } catch (_: Exception) {
      null
    }
  }
}
