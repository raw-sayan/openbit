package io.openbit.state

import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.LightningResult
import io.openbit.btc.MAX_BTC_SATS
import io.openbit.btc.SettlementState
import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.EciesWrap
import io.openbit.crypto.IdentityKeys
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

@Serializable
data class PayloadV4(
  val v: Int = 4,
  val kind: String,
  val t: String,
  val alias: String,
  val pub: String,
  val pubFp: String,
  val encPub: String? = null,
  val sig: String,
  val clientSeq: String,
  val clientNonce: Int,
  val clientPow: String,
  val ts: Long,
  val parentHashes: List<String> = emptyList(),
  val ttl: Int? = null,
  val expiresAtMs: Long? = null,
  val epoch: Int = 0,
  val meta: JsonObject? = null,
  val blockId: String? = null,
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
  val blockId: String? = null,
  val parentHashes: List<String> = emptyList(),
  val encPub: String? = null,
  val expiresAtMs: Long? = null,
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

data class MediaChunkRef(
  val mediaId: String,
  val chunkIndex: Int,
  val totalChunks: Int,
  val ivB64: String,
  val ctB64: String,
  val cipherSha256: String,
  val senderPubFp: String,
)

data class MediaManifestInfo(
  val mediaId: String,
  val mediaType: String,
  val mime: String,
  val senderPubFp: String,
  val fileKeyB64: String,
  val totalBytes: Int,
  val totalChunks: Int,
  val plainSha256: String,
  val width: Int? = null,
  val height: Int? = null,
  val thumbB64: String? = null,
  val durationMs: Long? = null,
  val waveform: List<Int> = emptyList(),
  val isPtt: Boolean = false,
  val blockHeight: Long = 0L,
  val burned: Boolean = false,
)

data class MediaAssemblyEntry(
  val mediaId: String,
  val manifest: MediaManifestInfo? = null,
  val chunks: Map<Int, MediaChunkRef> = emptyMap(),
) {
  val receivedChunks: Int
    get() {
      val m = manifest ?: return chunks.size
      return chunks.values.count {
        it.senderPubFp.equals(m.senderPubFp, ignoreCase = true) &&
          it.totalChunks == m.totalChunks
      }
    }

  val isComplete: Boolean
    get() {
      val m = manifest ?: return false
      if (m.burned || m.totalChunks !in 1..CryptoEngine.MAX_MEDIA_CHUNKS) return false
      for (i in 0 until m.totalChunks) {
        val ref = chunks[i] ?: return false
        if (!ref.senderPubFp.equals(m.senderPubFp, ignoreCase = true)) return false
        if (ref.totalChunks != m.totalChunks) return false
      }
      return true
    }
}

data class CallSignalEvent(
  val signalId: String,
  val callId: String,
  val action: String,
  val senderPubFp: String,
  val senderAlias: String,
  val targetPubFp: String? = null,
  val callMode: String = "tor_onion",
  val ephemeralX25519Pub: String = "",
  val onionHost: String? = null,
  val lanHost: String? = null,
  val port: Int = 0,
  val createdAtMs: Long = 0L,
  val safetyNumber: String = "",
  val callKind: String = "direct",
  val targetPubFps: List<String> = emptyList(),
  val encEndpoints: Map<String, EciesWrap> = emptyMap(),
)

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
  val encPubs: Map<String, String> = emptyMap(),
  val mediaItems: Map<String, MediaAssemblyEntry> = emptyMap(),
  val callSignals: List<CallSignalEvent> = emptyList(),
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

data class DagNode(
  val blockId: String,
  val parentHashes: List<String> = emptyList(),
  val ts: Long = 0L,
  val clientPow: String = "",
  val expiresAtMs: Long? = null,
  val sigValid: Boolean = true,
  val replayAttack: Boolean = false,
)

data class DagSortResult(
  val ordered: List<DagNode>,
  val tips: List<String>,
  val missingParents: List<String>,
)

class DagLedger {
  private val HEX64_RE = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)
  private val nodes = LinkedHashMap<String, DagNode>()
  val burnedHashes = LinkedHashMap<String, Long>()
  private val sealedCache = LinkedHashMap<String, Triple<String, String, Long?>>()

  companion object {
    private val HEX64 = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)

    fun countHexLeadingZeroBits(hex: String?): Int {
      val s = hex.orEmpty()
      var bits = 0
      for (ch in s) {
        val nib = ch.digitToIntOrNull(16) ?: break
        if (nib == 0) {
          bits += 4
        } else {
          bits += Integer.numberOfLeadingZeros(nib) - 28
          break
        }
      }
      return bits
    }

    fun compareDagNodes(a: DagNode, b: DagNode): Int {
      if (a.ts != b.ts) return a.ts.compareTo(b.ts)
      val aWork = countHexLeadingZeroBits(a.clientPow)
      val bWork = countHexLeadingZeroBits(b.clientPow)
      if (aWork != bWork) return bWork.compareTo(aWork)
      return a.blockId.compareTo(b.blockId)
    }

    fun sortDagNodes(
      nodesList: List<DagNode>,
      burnedSet: Set<String> = emptySet(),
    ): DagSortResult {
      val nodeMap = LinkedHashMap<String, DagNode>()
      for (n in nodesList) {
        val id = n.blockId.lowercase(Locale.US)
        if (!HEX64.matches(id)) continue
        if (!nodeMap.containsKey(id)) {
          nodeMap[id] = n.copy(blockId = id)
        }
      }

      val children = LinkedHashMap<String, MutableList<String>>()
      val inDegree = LinkedHashMap<String, Int>()
      val missingSet = LinkedHashSet<String>()
      for (id in nodeMap.keys) {
        children[id] = ArrayList()
        inDegree[id] = 0
      }

      for ((id, node) in nodeMap) {
        val seenParents = HashSet<String>()
        for (rawP in node.parentHashes) {
          val p = rawP.lowercase(Locale.US)
          if (!HEX64.matches(p) || p == id || !seenParents.add(p)) continue
          if (nodeMap.containsKey(p)) {
            children[p]!!.add(id)
            inDegree[id] = (inDegree[id] ?: 0) + 1
          } else if (!burnedSet.contains(p)) {
            missingSet.add(p)
          }
        }
      }

      val ready = ArrayList<DagNode>()
      for ((id, deg) in inDegree) {
        if (deg == 0) ready.add(nodeMap[id]!!)
      }
      ready.sortWith { a, b -> compareDagNodes(a, b) }

      val ordered = ArrayList<DagNode>(nodeMap.size)
      while (ready.isNotEmpty()) {
        val cur = ready.removeAt(0)
        ordered.add(cur)
        for (childId in children[cur.blockId].orEmpty()) {
          val nextDeg = (inDegree[childId] ?: 1) - 1
          inDegree[childId] = nextDeg
          if (nextDeg == 0) {
            val childNode = nodeMap[childId]!!
            var lo = 0
            var hi = ready.size
            while (lo < hi) {
              val mid = (lo + hi) ushr 1
              if (compareDagNodes(ready[mid], childNode) <= 0) lo = mid + 1 else hi = mid
            }
            ready.add(lo, childNode)
          }
        }
      }

      val orderedSet = ordered.mapTo(HashSet()) { it.blockId }
      val tips = ordered
        .filter { n -> children[n.blockId].orEmpty().all { it !in orderedSet } }
        .sortedWith { a, b -> compareDagNodes(b, a) }
        .map { it.blockId }

      return DagSortResult(
        ordered = ordered,
        tips = tips,
        missingParents = missingSet.sorted(),
      )
    }
  }

  fun isBurnedOrExpired(
    blockId: String,
    expiresAtMs: Long? = null,
    nowMs: Long = System.currentTimeMillis(),
  ): Boolean {
    val id = blockId.lowercase(Locale.US)
    if (!HEX64_RE.matches(id)) return false
    if (burnedHashes.containsKey(id)) return true
    if (expiresAtMs != null && nowMs >= expiresAtMs) {
      burnedHashes[id] = expiresAtMs
      sealedCache.remove(id)
      nodes.remove(id)
      return true
    }
    return false
  }

  fun addBlock(
    node: DagNode,
    nowMs: Long = System.currentTimeMillis(),
    ciphertext: String? = null,
    iv: String? = null,
  ): Boolean {
    val id = node.blockId.lowercase(Locale.US)
    if (!HEX64_RE.matches(id)) return false
    if (!node.sigValid || node.replayAttack) return false
    if (isBurnedOrExpired(id, node.expiresAtMs, nowMs)) return false
    if (nodes.containsKey(id)) return false
    if (node.parentHashes.any { it.equals(id, ignoreCase = true) }) return false
    nodes[id] = node.copy(blockId = id)
    if (!ciphertext.isNullOrEmpty() && !iv.isNullOrEmpty()) {
      sealedCache[id] = Triple(ciphertext, iv, node.expiresAtMs)
    }
    return true
  }

  fun purgeExpired(nowMs: Long = System.currentTimeMillis()): List<String> {
    val purged = ArrayList<String>()
    val iter = nodes.entries.iterator()
    while (iter.hasNext()) {
      val (id, node) = iter.next()
      val exp = node.expiresAtMs
      if (exp != null && nowMs >= exp) {
        burnedHashes[id] = exp
        iter.remove()
        sealedCache.remove(id)
        purged.add(id)
      }
    }
    val scIter = sealedCache.entries.iterator()
    while (scIter.hasNext()) {
      val (id, entry) = scIter.next()
      val exp = entry.third
      if (exp != null && nowMs >= exp) {
        burnedHashes[id] = exp
        scIter.remove()
      }
    }
    return purged
  }

  fun getOrderedState(): DagSortResult =
    sortDagNodes(nodes.values.toList(), burnedHashes.keys)

  fun getParentHashes(maxParents: Int = 4): List<String> =
    getOrderedState().tips.take(maxParents).sorted()

  fun getSealedForGossip(
    blockId: String,
    nowMs: Long = System.currentTimeMillis(),
  ): Pair<String, String>? {
    val id = blockId.lowercase(Locale.US)
    if (burnedHashes.containsKey(id)) return null
    val entry = sealedCache[id] ?: return null
    val exp = entry.third
    if (exp != null && nowMs >= exp) {
      burnedHashes[id] = exp
      sealedCache.remove(id)
      nodes.remove(id)
      return null
    }
    return entry.first to entry.second
  }

  fun nodeCount(): Int = nodes.size

  fun wipe() {
    nodes.clear()
    burnedHashes.clear()
    sealedCache.clear()
  }
}

object ChainEngine {
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private val HIDDEN_CONTROL_KINDS = setOf(
    "react",
    "vote",
    "rsvp",
    "settle",
    "ack",
    "rekey",
    "dag_sync",
    "media_chunk",
    "call_signal",
  )
  private val MEDIA_ID_RE = Regex("^[0-9a-f]{32}$", RegexOption.IGNORE_CASE)
  private val HEX64_RE = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)

  const val MAX_PENDING_MEDIA_PER_SENDER = 12
  const val MAX_PENDING_MEDIA_PER_ROOM = 64
  const val MAX_RECENT_CALL_SIGNALS = 64
  const val MAX_MEDIA_WAVEFORM_BARS = 64
  const val MAX_MEDIA_CHUNK_CT_B64_LEN = 24_000
  const val MAX_MEDIA_CHUNK_IV_B64_LEN = 64
  const val MIN_MEDIA_CHUNK_BYTES = 1_024
  const val MAX_GROUP_TARGET_FPS = 5

  val ALLOWED_IMAGE_MIMES = setOf("image/webp", "image/jpeg")
  val ALLOWED_VOICE_MIMES = setOf("audio/mp4", "audio/ogg")
  val VALID_CALL_ACTIONS = setOf("offer", "accept", "reject", "hangup", "leave", "taken", "ptt")

  fun isValidMediaMime(mime: String, kind: String): Boolean {
    val norm = mime.trim().lowercase(Locale.US)
    return when (kind) {
      "image" -> norm in ALLOWED_IMAGE_MIMES
      "voice" -> norm in ALLOWED_VOICE_MIMES
      else -> false
    }
  }

  fun isValidTotalChunksForBytes(totalBytes: Int, totalChunks: Int): Boolean {
    if (totalBytes <= 0 || totalChunks !in 1..CryptoEngine.MAX_MEDIA_CHUNKS) return false
    val minChunks = (totalBytes + CryptoEngine.MAX_MEDIA_CHUNK_BYTES - 1) / CryptoEngine.MAX_MEDIA_CHUNK_BYTES
    val maxChunks = (totalBytes + MIN_MEDIA_CHUNK_BYTES - 1) / MIN_MEDIA_CHUNK_BYTES
    return totalChunks in minChunks..maxChunks
  }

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
    myIdentity: IdentityKeys? = null,
    burnedHashes: MutableMap<String, Long>? = null,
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

      val vPrim = parsedObj["v"] as? JsonPrimitive
      val v = if (vPrim != null && !vPrim.isString) vPrim.intOrNull else null
      if (v == 2 || v == 3 || v == 4) {
        val kind = (parsedObj["kind"] as? JsonPrimitive)?.contentOrNull ?: row.kind
        val text = (parsedObj["t"] as? JsonPrimitive)?.contentOrNull ?: ""
        val alias = (parsedObj["alias"] as? JsonPrimitive)?.contentOrNull ?: row.alias
        val pub = (parsedObj["pub"] as? JsonPrimitive)?.contentOrNull
        val sig = (parsedObj["sig"] as? JsonPrimitive)?.contentOrNull
        val clientSeq = (parsedObj["clientSeq"] as? JsonPrimitive)?.contentOrNull
        val clientNonce = (parsedObj["clientNonce"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        val clientPow = (parsedObj["clientPow"] as? JsonPrimitive)?.contentOrNull
        val ttl = (parsedObj["ttl"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        val payloadEpoch = (parsedObj["epoch"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        val innerTsMs = (parsedObj["ts"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull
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
        val blockId = sigCheck.blockId
          ?: if (Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE).matches(row.id)) row.id.lowercase(Locale.US) else null
        val expiresAtMs = sigCheck.expiresAtMs
          ?: if (ttl != null && ttl > 0 && innerTsMs != null && innerTsMs > 0L) {
            innerTsMs + ttl.toLong() * 1000L
          } else {
            null
          }

        if (blockId != null && burnedHashes != null) {
          if (burnedHashes.containsKey(blockId) || (expiresAtMs != null && nowMs >= expiresAtMs)) {
            burnedHashes[blockId] = expiresAtMs ?: nowMs
            continue
          }
        }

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
            blockId = blockId,
            parentHashes = sigCheck.parentHashes,
            encPub = sigCheck.encPub,
            expiresAtMs = expiresAtMs,
          ),
        )

        val nextEpoch = (meta?.get("nextEpoch") as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        if (
          !openedWithGrace &&
          !replayAttack &&
          kind == "rekey" &&
          sigValid &&
          (payloadEpoch ?: 0) == activeBundle.epoch &&
          nextEpoch != null &&
          nextEpoch > activeBundle.epoch &&
          nextEpoch <= activeBundle.epoch + 16
        ) {
          val rekeyMode = (meta.get("mode") as? JsonPrimitive)?.contentOrNull
          val wrapsObj = meta.get("wraps") as? JsonObject
          if (rekeyMode == "pcs" && wrapsObj != null && myIdentity != null && derivedFp != null) {
            val myWrapObj = wrapsObj[myIdentity.pubFp.lowercase(Locale.US)] as? JsonObject
            if (myWrapObj != null) {
              val epk = (myWrapObj["epk"] as? JsonPrimitive)?.contentOrNull
              val ivW = (myWrapObj["iv"] as? JsonPrimitive)?.contentOrNull
              val ctW = (myWrapObj["ct"] as? JsonPrimitive)?.contentOrNull
              if (!epk.isNullOrEmpty() && !ivW.isNullOrEmpty() && !ctW.isNullOrEmpty()) {
                val seedBytes = CryptoEngine.eciesUnwrapSeed(
                  EciesWrap(epk = epk, iv = ivW, ct = ctW),
                  myIdentity.encPrivBytes,
                  senderPubFp = derivedFp,
                  recipientPubFp = myIdentity.pubFp,
                  nextEpoch = nextEpoch,
                  roomFp = activeBundle.fingerprint,
                )
                if (seedBytes != null) {
                  try {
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
                    activeBundle = CryptoEngine.ratchetBundlePcs(activeBundle, nextEpoch, seedBytes)
                    ratcheted = true
                  } finally {
                    Arrays.fill(seedBytes, 0)
                  }
                }
              }
            }
          } else {
            val seed = (meta.get("seed") as? JsonPrimitive)?.contentOrNull
            if (seed != null && seed.length in 8..128) {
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
          }
        }
      } else {
        // Legacy v1 payload: explicitly unauthenticated (sigValid = false)
        val text = (parsedObj["t"] as? JsonPrimitive)?.contentOrNull ?: ""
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
    val encPubs = LinkedHashMap<String, String>()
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
    val mediaManifests = LinkedHashMap<String, MediaManifestInfo>()
    val mediaChunksBySender = LinkedHashMap<String, MutableMap<Int, MediaChunkRef>>()
    val pendingMediaOrder = LinkedHashSet<String>()
    val pendingMediaBySender = LinkedHashMap<String, LinkedHashSet<String>>()
    val callSignals = ArrayDeque<CallSignalEvent>(MAX_RECENT_CALL_SIGNALS)
    val pollOptionCounts = LinkedHashMap<Long, Int>()
    var hiddenInvalidCount = 0

    fun isBucketComplete(bucketKey: String): Boolean {
      val mediaId = bucketKey.substringBefore(':')
      val senderFp = bucketKey.substringAfter(':')
      val m = mediaManifests[mediaId] ?: return false
      if (m.burned || !m.senderPubFp.equals(senderFp, ignoreCase = true)) return false
      val chunks = mediaChunksBySender[bucketKey] ?: return false
      return (0 until m.totalChunks).all { idx ->
        val ref = chunks[idx]
        ref != null &&
          ref.senderPubFp.equals(m.senderPubFp, ignoreCase = true) &&
          ref.totalChunks == m.totalChunks
      }
    }

    fun removePendingKey(bucketKey: String) {
      pendingMediaOrder.remove(bucketKey)
      val senderFp = bucketKey.substringAfter(':')
      pendingMediaBySender[senderFp]?.let { set ->
        set.remove(bucketKey)
        if (set.isEmpty()) pendingMediaBySender.remove(senderFp)
      }
    }

    fun evictOldestIncompleteFrom(senderFp: String?): Boolean {
      val candidateSet = if (senderFp != null) pendingMediaBySender[senderFp] else pendingMediaOrder
      val victim = candidateSet?.firstOrNull() ?: return false
      removePendingKey(victim)
      mediaChunksBySender.remove(victim)
      return true
    }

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
        if (!b.encPub.isNullOrEmpty()) {
          encPubs[b.pubFp.lowercase(Locale.US)] = b.encPub
        }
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
      if (b.expiresAtMs != null && nowMs >= b.expiresAtMs && b.height > 0) {
        burnedHeights.add(b.height)
      } else if (ttlSec != null && ttlSec > 0 && b.height > 0) {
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

      if (!b.sealed && b.kind == "poll" && b.height > 0 && b.height !in burnedHeights && !hasConflict) {
        val opts = b.meta?.get("options") as? JsonArray
        if (opts != null && opts.isNotEmpty()) {
          pollOptionCounts[b.height] = opts.size
        }
      }

      if (!b.sealed && b.kind in HIDDEN_CONTROL_KINDS) {
        when (b.kind) {
          "media_chunk" -> {
            if (b.sigValid && !b.replayAttack && !hasConflict && b.height !in burnedHeights && b.meta != null) {
              val senderFp = b.pubFp?.trim()?.lowercase(Locale.US).orEmpty()
              val mediaId = b.meta["mediaId"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
              val idx = b.meta["idx"]?.jsonPrimitive?.intOrNull ?: -1
              val total = b.meta["total"]?.jsonPrimitive?.intOrNull ?: 0
              val ivB64 = b.meta["iv"]?.jsonPrimitive?.contentOrNull.orEmpty()
              val ctB64 = b.meta["ct"]?.jsonPrimitive?.contentOrNull.orEmpty()
              val cipherSha = b.meta["sha256"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
              val existingManifest = mediaManifests[mediaId]
              val isBurnedForSender = existingManifest != null &&
                existingManifest.burned &&
                existingManifest.senderPubFp.equals(senderFp, ignoreCase = true)
              if (
                !isBurnedForSender &&
                HEX64_RE.matches(senderFp) &&
                MEDIA_ID_RE.matches(mediaId) &&
                total in 1..CryptoEngine.MAX_MEDIA_CHUNKS &&
                idx in 0 until total &&
                ivB64.length in 1..MAX_MEDIA_CHUNK_IV_B64_LEN &&
                ctB64.length in 1..MAX_MEDIA_CHUNK_CT_B64_LEN &&
                HEX64_RE.matches(cipherSha)
              ) {
                val bucketKey = "$mediaId:$senderFp"
                if (!mediaChunksBySender.containsKey(bucketKey)) {
                  val senderSet = pendingMediaBySender.getOrPut(senderFp) { LinkedHashSet() }
                  while (senderSet.size >= MAX_PENDING_MEDIA_PER_SENDER) {
                    if (!evictOldestIncompleteFrom(senderFp)) break
                  }
                  while (pendingMediaOrder.size >= MAX_PENDING_MEDIA_PER_ROOM) {
                    if (!evictOldestIncompleteFrom(null)) break
                  }
                  mediaChunksBySender[bucketKey] = LinkedHashMap()
                  pendingMediaOrder.add(bucketKey)
                  pendingMediaBySender.getOrPut(senderFp) { LinkedHashSet() }.add(bucketKey)
                }
                mediaChunksBySender[bucketKey]!![idx] = MediaChunkRef(
                  mediaId = mediaId,
                  chunkIndex = idx,
                  totalChunks = total,
                  ivB64 = ivB64,
                  ctB64 = ctB64,
                  cipherSha256 = cipherSha,
                  senderPubFp = senderFp,
                )
                if (isBucketComplete(bucketKey)) {
                  removePendingKey(bucketKey)
                }
              }
            }
          }
          "call_signal" -> {
            if (b.sigValid && !b.replayAttack && !hasConflict && b.height !in burnedHeights && b.meta != null) {
              val senderFp = b.pubFp?.trim()?.lowercase(Locale.US).orEmpty()
              val callId = b.meta["callId"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
              val action = b.meta["action"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
              val callMode = b.meta["mode"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US) ?: "tor_onion"
              val callKind = if (b.meta["callKind"]?.jsonPrimitive?.contentOrNull?.equals("group", ignoreCase = true) == true) "group" else "direct"
              val epk = b.meta["epk"]?.jsonPrimitive?.contentOrNull.orEmpty()
              val targetFp = b.meta["targetPubFp"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US)
              val rawTargetFps = (b.meta["targetPubFps"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.lowercase(Locale.US) }
                ?.filter { HEX64_RE.matches(it) }
                ?.distinct()
                .orEmpty()
              // Reject oversized group target lists instead of silently truncating to the first 5.
              if (rawTargetFps.size > MAX_GROUP_TARGET_FPS) {
                continue
              }
              val targetFps = rawTargetFps
              val encEndpointsObj = b.meta["encEndpoints"] as? JsonObject
              val encEndpoints = LinkedHashMap<String, EciesWrap>()
              if (encEndpointsObj != null) {
                for ((k, v) in encEndpointsObj.entries) {
                  if (encEndpoints.size >= MAX_GROUP_TARGET_FPS) break
                  val normK = k.trim().lowercase(Locale.US)
                  if (!HEX64_RE.matches(normK)) continue
                  val wObj = v as? JsonObject ?: continue
                  val wEpk = wObj["epk"]?.jsonPrimitive?.contentOrNull.orEmpty()
                  val wIv = wObj["iv"]?.jsonPrimitive?.contentOrNull.orEmpty()
                  val wCt = wObj["ct"]?.jsonPrimitive?.contentOrNull.orEmpty()
                  if (wEpk.length in 1..128 && wIv.length in 1..64 && wCt.length in 1..1024) {
                    encEndpoints[normK] = EciesWrap(epk = wEpk, iv = wIv, ct = wCt)
                  }
                }
              }
              val onionHost = b.meta["onionHost"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US)
              val lanHost = b.meta["lanHost"]?.jsonPrimitive?.contentOrNull?.trim()
              val port = b.meta["port"]?.jsonPrimitive?.intOrNull ?: 0
              if (
                HEX64_RE.matches(senderFp) &&
                MEDIA_ID_RE.matches(callId) &&
                action in VALID_CALL_ACTIONS
              ) {
                while (callSignals.size >= MAX_RECENT_CALL_SIGNALS) {
                  callSignals.removeFirst()
                }
                callSignals.addLast(
                  CallSignalEvent(
                    signalId = b.blockId ?: b.id,
                    callId = callId,
                    action = action,
                    senderPubFp = senderFp,
                    senderAlias = b.alias,
                    targetPubFp = targetFp?.takeIf { HEX64_RE.matches(it) },
                    callMode = if (callMode == "lan_direct") "lan_direct" else "tor_onion",
                    ephemeralX25519Pub = epk,
                    onionHost = onionHost,
                    lanHost = lanHost,
                    port = port,
                    createdAtMs = parseIsoMillis(b.createdAt) ?: 0L,
                    safetyNumber = computePeerSafetyNumber(senderFp),
                    callKind = callKind,
                    targetPubFps = targetFps,
                    encEndpoints = encEndpoints,
                  ),
                )
              }
            }
          }
          "react" -> if (target != null) {
            val emoji = b.meta.get("emoji")?.jsonPrimitive?.contentOrNull ?: b.text
            if (emoji.isNotEmpty()) {
              val map = reactions.getOrPut(target) { LinkedHashMap() }
              val list = map.getOrPut(emoji) { ArrayList() }
              if (actor in list) list.remove(actor) else list.add(actor)
              if (list.isEmpty()) map.remove(emoji)
            }
          }
          "vote" -> if (target != null && b.sigValid && !b.replayAttack && !hasConflict) {
            val opt = b.meta.get("option")?.jsonPrimitive?.intOrNull ?: -1
            if (opt >= 0) {
              pollVotes.getOrPut(target) { LinkedHashMap() }[actor] = opt
            }
          }
          "rsvp" -> if (target != null) {
            val status = b.meta.get("status")?.jsonPrimitive?.contentOrNull
            if (status == "in" || status == "maybe" || status == "out") {
              rsvps.getOrPut(target) { LinkedHashMap() }[actor] = b.alias to status
            }
          }
          "settle" -> if (target != null) {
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
          "ack" -> if (target != null) {
            acks.getOrPut(target) { LinkedHashMap() }[actor] = PeerInfo(b.alias, actor, b.createdAt)
          }
        }
        continue
      }

      if ((b.kind == "image" || b.kind == "voice") && !b.sealed) {
        val mediaId = b.meta?.get("mediaId")?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
        val senderFp = b.pubFp?.trim()?.lowercase(Locale.US).orEmpty()
        val burned = b.height in burnedHeights || b.shredded || b.burnedLocally
        val existingManifest = mediaManifests[mediaId]
        val ownerMatches = existingManifest == null || existingManifest.senderPubFp.equals(senderFp, ignoreCase = true)
        if (MEDIA_ID_RE.matches(mediaId) && HEX64_RE.matches(senderFp) && ownerMatches) {
          if (burned) {
            val bucketKey = "$mediaId:$senderFp"
            removePendingKey(bucketKey)
            mediaChunksBySender.remove(bucketKey)
            mediaManifests[mediaId] = MediaManifestInfo(
              mediaId = mediaId,
              mediaType = b.kind,
              mime = "",
              senderPubFp = senderFp,
              fileKeyB64 = "",
              totalBytes = 0,
              totalChunks = 0,
              plainSha256 = "",
              blockHeight = b.height,
              burned = true,
            )
          } else if (b.sigValid && !hasConflict && b.meta != null) {
            val mime = b.meta["mime"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
            val fileKeyB64 = b.meta["fileKey"]?.jsonPrimitive?.contentOrNull.orEmpty()
            val totalBytes = b.meta["totalBytes"]?.jsonPrimitive?.intOrNull ?: 0
            val totalChunks = b.meta["totalChunks"]?.jsonPrimitive?.intOrNull ?: 0
            val plainSha = b.meta["plainSha256"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US).orEmpty()
            val maxBytes = if (b.kind == "image") CryptoEngine.MAX_MEDIA_IMAGE_BYTES else CryptoEngine.MAX_MEDIA_VOICE_BYTES
            val keyLenOk = try {
              CryptoEngine.unb64(fileKeyB64).size == 32
            } catch (_: Exception) {
              false
            }
            if (
              keyLenOk &&
              isValidMediaMime(mime, b.kind) &&
              totalBytes in 1..maxBytes &&
              isValidTotalChunksForBytes(totalBytes, totalChunks) &&
              HEX64_RE.matches(plainSha)
            ) {
              val rawWf = b.meta["waveform"] as? JsonArray
              val wf = if (rawWf != null && rawWf.size <= MAX_MEDIA_WAVEFORM_BARS) {
                rawWf.mapNotNull { (it as? JsonPrimitive)?.intOrNull?.coerceIn(0, 100) }
              } else {
                emptyList()
              }
              mediaManifests[mediaId] = MediaManifestInfo(
                mediaId = mediaId,
                mediaType = b.kind,
                mime = mime,
                senderPubFp = senderFp,
                fileKeyB64 = fileKeyB64,
                totalBytes = totalBytes,
                totalChunks = totalChunks,
                plainSha256 = plainSha,
                width = b.meta["width"]?.jsonPrimitive?.intOrNull,
                height = b.meta["height"]?.jsonPrimitive?.intOrNull,
                thumbB64 = b.meta["thumb"]?.jsonPrimitive?.contentOrNull?.takeIf { it.length <= 4096 },
                durationMs = b.meta["durationMs"]?.jsonPrimitive?.longOrNull,
                waveform = wf,
                isPtt = b.meta["ptt"]?.jsonPrimitive?.booleanOrNull == true,
                blockHeight = b.height,
                burned = false,
              )
              val bucketKey = "$mediaId:$senderFp"
              if (isBucketComplete(bucketKey)) {
                removePendingKey(bucketKey)
              }
            }
          }
        }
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

    val validatedPollVotes = LinkedHashMap<Long, MutableMap<String, Int>>()
    for ((pollHeight, votesMap) in pollVotes) {
      val optionCount = pollOptionCounts[pollHeight] ?: continue
      val kept = LinkedHashMap<String, Int>()
      for ((actor, optIdx) in votesMap) {
        if (optIdx in 0 until optionCount) {
          kept[actor] = optIdx
        }
      }
      if (kept.isNotEmpty()) {
        validatedPollVotes[pollHeight] = kept
      }
    }

    val mediaItems = LinkedHashMap<String, MediaAssemblyEntry>()
    for ((mediaId, manifest) in mediaManifests) {
      if (manifest.burned) {
        mediaItems[mediaId] = MediaAssemblyEntry(mediaId = mediaId, manifest = manifest, chunks = emptyMap())
      } else {
        val bucket = mediaChunksBySender["$mediaId:${manifest.senderPubFp}"].orEmpty()
        mediaItems[mediaId] = MediaAssemblyEntry(mediaId = mediaId, manifest = manifest, chunks = bucket)
      }
    }

    return FoldedChainState(
      visibleBlocks = visibleBlocks,
      peers = peers,
      wallets = wallets,
      verifiedPeers = verifiedPeers.map { it.trim().lowercase(Locale.US) }.filter { it.isNotEmpty() }.toSet(),
      reactions = reactions,
      pollVotes = validatedPollVotes,
      rsvps = rsvps,
      settlements = settlements,
      acks = acks,
      vibes = vibes,
      usedTxIds = usedTxIds,
      txIdFirstClaim = txIdFirstClaim,
      burnedHeights = burnedHeights,
      conflictHeights = conflictHeights,
      hiddenInvalidCount = hiddenInvalidCount,
      encPubs = encPubs,
      mediaItems = mediaItems,
      callSignals = callSignals.toList(),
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
