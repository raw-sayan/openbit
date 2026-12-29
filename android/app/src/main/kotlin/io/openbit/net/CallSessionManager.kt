package io.openbit.net

import android.content.Context
import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.EciesWrap
import io.openbit.crypto.X25519Keypair
import io.openbit.state.BoundedLruSet
import io.openbit.state.CallSignalEvent
import io.openbit.state.ChainEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private class GroupPeerSlot(
  val pubFp: String,
  val alias: String,
  val safetyNumber: String,
  val verified: Boolean,
  var state: CallParticipantState = CallParticipantState.RINGING,
) {
  var cryptoSession: CallCryptoSession? = null
  var socket: Socket? = null
  var output: OutputStream? = null
  val writeLock = Any()
  val rxPcmQueue = LinkedBlockingQueue<ShortArray>(4)
  val txQueue = LinkedBlockingQueue<ByteArray>(32)
  var connectTimeoutJob: Job? = null
  var txJob: Job? = null
  var rxJob: Job? = null
  @Volatile var lastSpeakingAtMs: Long = 0L
  @Volatile var pttTransmitting: Boolean = false

  fun closeResources() {
    connectTimeoutJob?.cancel()
    connectTimeoutJob = null
    txJob?.cancel()
    txJob = null
    rxJob?.cancel()
    rxJob = null
    rxPcmQueue.clear()
    txQueue.clear()
    val sock = socket
    socket = null
    output = null
    val cs = cryptoSession
    cryptoSession = null
    try {
      sock?.close()
    } catch (_: Exception) {
    }
    cs?.wipe()
  }
}

class CallSessionManager(
  context: Context,
  private val torRuntime: TorRuntime,
) {
  companion object {
    const val CALL_OFFER_TTL_SEC = CallRules.CALL_OFFER_TTL_SEC
    const val CALL_OFFER_MAX_AGE_MS = CallRules.CALL_OFFER_MAX_AGE_MS
    const val CALL_ONION_VIRTUAL_PORT = CallRules.CALL_ONION_VIRTUAL_PORT
    const val CALL_CONNECT_TIMEOUT_MS = CallRules.CALL_CONNECT_TIMEOUT_MS
    private const val MIXER_TICK_MS = 40L
    private const val ROSTER_MIN_PUSH_INTERVAL_MS = 400L
  }

  private val appContext = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val audioEngine = CallAudioEngine(appContext)
  private val sessionLock = Any()

  private val _callState = MutableStateFlow<CallUiState>(CallUiState.Idle)
  val callState: StateFlow<CallUiState> = _callState.asStateFlow()

  private val _callEventMessage = MutableStateFlow<String?>(null)
  val callEventMessage: StateFlow<String?> = _callEventMessage.asStateFlow()

  private val handledSignalIds = BoundedLruSet<String>(CallRules.MAX_HANDLED_SIGNAL_IDS)
  private val completedCallIds = BoundedLruSet<String>(CallRules.MAX_COMPLETED_CALL_IDS)
  private val declineMuter = PeerDeclineMuter(CallRules.CALL_DECLINE_MUTE_MS, CallRules.MAX_TRACKED_DECLINED_PEERS)

  @Volatile private var activeCallId: String? = null
  @Volatile private var activeCallKind: CallKind = CallKind.DIRECT
  @Volatile private var activeIsGroupHost: Boolean = false
  @Volatile private var activeMode: CallTransportMode = CallTransportMode.TOR_ONION
  @Volatile private var activeConnectDeadlineMs: Long = 0L
  @Volatile private var activeMyPubFp: String = ""
  @Volatile private var activeMyAlias: String = ""
  @Volatile private var activeRoomFp: String = ""
  @Volatile private var activePeerFp: String = ""
  @Volatile private var activePeerAlias: String = ""
  @Volatile private var activePeerVerified: Boolean = false
  @Volatile private var activeSafetyNumber: String = ""
  @Volatile private var mediaLoopStarted: Boolean = false
  @Volatile private var hostLastSpeakingAtMs: Long = 0L
  @Volatile private var hostPttPressed: Boolean = false

  private var myEphKeypair: X25519Keypair? = null
  private var cryptoSession: CallCryptoSession? = null
  private var lastSendSignal: (suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean)? = null

  private var serverSocket: ServerSocket? = null
  private var peerSocket: Socket? = null
  private var peerOutput: OutputStream? = null
  private val directWriteLock = Any()
  private val directAuthAttempts = AtomicInteger(0)
  private val txQueue = LinkedBlockingQueue<ByteArray>(64)

  // Group host state
  private val groupSlots = LinkedHashMap<String, GroupPeerSlot>()
  private val hostMicQueue = LinkedBlockingQueue<ShortArray>(4)
  private val activeAuthAttempts = AtomicInteger(0)

  // Serializes Tor call .onion start/stop so stale stops never kill a newer call's onion service.
  private val torOnionMutex = Mutex()
  private val torOnionGen = AtomicLong(0L)
  @Volatile private var hasActiveCallOnion = false

  private var ringTimeoutJob: Job? = null
  private var connectTimeoutJob: Job? = null
  private var ioJob: Job? = null
  private var txJob: Job? = null
  private var rxJob: Job? = null
  private var mixerJob: Job? = null
  private val tearingDown = AtomicBoolean(false)

  init {
    CallForegroundService.onHangupRequested = {
      scope.launch {
        hangup(sendSignal = lastSendSignal)
      }
    }
  }

  fun clearEventMessage() {
    _callEventMessage.value = null
  }

  suspend fun startCall(
    mode: CallTransportMode,
    targetPeerFp: String?,
    targetAlias: String,
    targetEncPub: String?,
    verifiedPeers: Set<String>,
    myPubFp: String,
    myAlias: String,
    roomFp: String,
    torMode: TorMode,
    proxyUrl: String,
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ): Boolean {
    val normTarget = targetPeerFp?.trim()?.lowercase(Locale.US).orEmpty()
    val normSelf = myPubFp.trim().lowercase(Locale.US)
    if (!Regex("^[0-9a-f]{64}$").matches(normTarget) || normTarget == normSelf) {
      _callEventMessage.value = "Select a specific peer before starting a 1-to-1 call"
      return false
    }
    if (mode == CallTransportMode.TOR_ONION && torMode == TorMode.DIRECT) {
      _callEventMessage.value = "Tor is off — enable Tor for .onion calls or choose LAN Direct"
      return false
    }
    if (mode == CallTransportMode.LAN_DIRECT && targetEncPub.isNullOrBlank()) {
      _callEventMessage.value = "Cannot protect LAN IP — @${targetAlias.ifBlank { "peer" }} hasn't published an encryption key yet. Use Tor .onion calling."
      return false
    }

    val callId = CryptoEngine.randomHex(16)
    val kp = CryptoEngine.generateX25519Keypair()
    val resolvedAlias = targetAlias.ifBlank { "peer" }
    val verified = verifiedPeers.contains(normTarget)
    val safety = ChainEngine.computePeerSafetyNumber(normTarget)

    val reserved = synchronized(sessionLock) {
      if (_callState.value !is CallUiState.Idle || activeCallId != null) {
        false
      } else {
        tearingDown.set(false)
        mediaLoopStarted = false
        activeCallId = callId
        activeCallKind = CallKind.DIRECT
        activeIsGroupHost = false
        activeMode = mode
        activeMyPubFp = normSelf
        activeMyAlias = myAlias.ifBlank { "you" }
        activeRoomFp = roomFp.lowercase(Locale.US)
        activePeerFp = normTarget
        activePeerAlias = resolvedAlias
        activePeerVerified = verified
        activeSafetyNumber = safety
        myEphKeypair = kp
        lastSendSignal = sendSignal
        true
      }
    }
    if (!reserved) {
      kp.wipe()
      _callEventMessage.value = "A call is already in progress"
      return false
    }

    var hostedOnionId: String? = null
    var hostedLanIp: String? = null
    var hostedPort = 0

    try {
      if (mode == CallTransportMode.LAN_DIRECT) {
        val lanIp = withContext(Dispatchers.IO) { CallNetworkUtils.detectLocalLanIpv4() }
        if (lanIp == null) {
          cleanupLocalResources()
          _callEventMessage.value = "No local Wi-Fi / LAN IPv4 address found for LAN Direct call"
          return false
        }
        val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("0.0.0.0")) }
        synchronized(sessionLock) { serverSocket = ss }
        hostedLanIp = lanIp
        hostedPort = ss.localPort
      } else if (torMode == TorMode.BUILTIN) {
        val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) }
        synchronized(sessionLock) { serverSocket = ss }
        val onion = startCallOnionLocked(callId, ss.localPort, CALL_ONION_VIRTUAL_PORT)
        if (onion is OnionRendezvousState.Active) {
          hostedOnionId = onion.serviceId
          hostedPort = CALL_ONION_VIRTUAL_PORT
        } else {
          val msg = (onion as? OnionRendezvousState.Error)?.message ?: "Tor .onion call setup failed"
          cleanupLocalResources()
          _callEventMessage.value = msg
          return false
        }
      } else {
        if (Socks5HttpClient.parseProxyUrl(proxyUrl) == null) {
          cleanupLocalResources()
          _callEventMessage.value = "SOCKS5h proxy required for Tor call"
          return false
        }
      }

      _callState.value = CallUiState.OutgoingRinging(
        callId = callId,
        peerAlias = resolvedAlias,
        peerPubFp = normTarget,
        safetyNumber = safety,
        peerVerified = verified,
        mode = mode,
        startedAtMs = System.currentTimeMillis(),
        callKind = CallKind.DIRECT,
      )

      val sealedWrap: EciesWrap? = if (hostedPort > 0 && !targetEncPub.isNullOrBlank()) {
        runCatching {
          CallEndpointCrypto.sealEndpoint(
            endpoint = CallEndpointBox(onionHost = hostedOnionId, lanHost = hostedLanIp, port = hostedPort),
            recipientEncPubB64 = targetEncPub,
            senderPubFp = normSelf,
            recipientPubFp = normTarget,
            callIdHex = callId,
            roomFp = roomFp,
          )
        }.getOrNull()
      } else {
        null
      }
      if (mode == CallTransportMode.LAN_DIRECT && sealedWrap == null) {
        cleanupLocalResources()
        _callEventMessage.value = "Failed to encrypt LAN endpoint for @$resolvedAlias"
        return false
      }

      val meta = buildJsonObject {
        put("callId", JsonPrimitive(callId))
        put("callKind", JsonPrimitive(CallKind.DIRECT.wireValue))
        put("action", JsonPrimitive("offer"))
        put("mode", JsonPrimitive(mode.wireValue))
        put("epk", JsonPrimitive(kp.pubB64))
        put("targetPubFp", JsonPrimitive(normTarget))
        if (sealedWrap != null) {
          put(
            "encEndpoints",
            buildJsonObject {
              put(
                normTarget,
                buildJsonObject {
                  put("epk", JsonPrimitive(sealedWrap.epk))
                  put("iv", JsonPrimitive(sealedWrap.iv))
                  put("ct", JsonPrimitive(sealedWrap.ct))
                },
              )
            },
          )
        } else {
          if (hostedOnionId != null) put("onionHost", JsonPrimitive(hostedOnionId))
          if (hostedPort > 0) put("port", JsonPrimitive(hostedPort))
        }
      }

      val ok = sendSignal("call_signal", "encrypted call offer", meta, CALL_OFFER_TTL_SEC)
      if (!ok) {
        cleanupLocalResources()
        _callEventMessage.value = "Failed to send encrypted call offer"
        return false
      }

      if (synchronized(sessionLock) { serverSocket != null }) {
        acceptIncomingDirectSocketAsync(callId, System.currentTimeMillis() + CALL_OFFER_MAX_AGE_MS)
      }

      ringTimeoutJob?.cancel()
      ringTimeoutJob = scope.launch {
        delay(CALL_OFFER_MAX_AGE_MS)
        if (activeCallId == callId && _callState.value is CallUiState.OutgoingRinging) {
          _callEventMessage.value = "No answer from @$resolvedAlias"
          hangup(sendSignal)
        }
      }
      return true
    } catch (e: Exception) {
      cleanupLocalResources()
      _callEventMessage.value = "Call failed: ${e.message ?: "error"}"
      return false
    }
  }

  suspend fun startGroupCall(
    mode: CallTransportMode,
    targetPeerFps: List<String>,
    peerAliases: Map<String, String>,
    peerEncPubs: Map<String, String>,
    verifiedPeers: Set<String>,
    myPubFp: String,
    myAlias: String,
    roomFp: String,
    torMode: TorMode,
    proxyUrl: String,
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ): Boolean {
    val normSelf = myPubFp.trim().lowercase(Locale.US)
    val invitees = targetPeerFps
      .map { it.trim().lowercase(Locale.US) }
      .filter { Regex("^[0-9a-f]{64}$").matches(it) && it != normSelf }
      .distinct()
    if (invitees.isEmpty()) {
      _callEventMessage.value = "Select at least 1 peer for the group call"
      return false
    }
    if (invitees.size == 1) {
      val fp = invitees[0]
      return startCall(
        mode = mode,
        targetPeerFp = fp,
        targetAlias = peerAliases[fp].orEmpty().ifBlank { "peer" },
        targetEncPub = peerEncPubs[fp],
        verifiedPeers = verifiedPeers,
        myPubFp = normSelf,
        myAlias = myAlias,
        roomFp = roomFp,
        torMode = torMode,
        proxyUrl = proxyUrl,
        sendSignal = sendSignal,
      )
    }
    if (invitees.size > CallRules.MAX_GROUP_INVITEES) {
      _callEventMessage.value = "Encrypted group calls support up to ${CallRules.MAX_GROUP_INVITEES} other peers (${CallRules.MAX_GROUP_CALL_PARTICIPANTS} total)"
      return false
    }
    if (mode == CallTransportMode.TOR_ONION && torMode != TorMode.BUILTIN) {
      _callEventMessage.value = "Group calls over Tor require Built-in Tor so your phone can host the encrypted bridge"
      return false
    }
    if (mode == CallTransportMode.LAN_DIRECT) {
      val missing = invitees.filter { peerEncPubs[it].isNullOrBlank() }
      if (missing.isNotEmpty()) {
        val names = missing.joinToString(", ") { "@${peerAliases[it].orEmpty().ifBlank { it.take(4) }}" }
        _callEventMessage.value = "Cannot protect LAN IP — missing encryption key for $names. Use Tor .onion calling."
        return false
      }
    }

    val callId = CryptoEngine.randomHex(16)
    val kp = CryptoEngine.generateX25519Keypair()
    val normRoomFp = roomFp.lowercase(Locale.US)

    val reserved = synchronized(sessionLock) {
      if (_callState.value !is CallUiState.Idle || activeCallId != null) {
        false
      } else {
        tearingDown.set(false)
        mediaLoopStarted = false
        hostPttPressed = false
        hostLastSpeakingAtMs = 0L
        activeCallId = callId
        activeCallKind = CallKind.GROUP
        activeIsGroupHost = true
        activeMode = mode
        activeMyPubFp = normSelf
        activeMyAlias = myAlias.ifBlank { "you" }
        activeRoomFp = normRoomFp
        activePeerFp = ""
        activePeerAlias = "Group (${invitees.size + 1})"
        activePeerVerified = invitees.all { verifiedPeers.contains(it) }
        activeSafetyNumber = ""
        myEphKeypair = kp
        lastSendSignal = sendSignal
        groupSlots.clear()
        hostMicQueue.clear()
        for (fp in invitees) {
          groupSlots[fp] = GroupPeerSlot(
            pubFp = fp,
            alias = peerAliases[fp].orEmpty().ifBlank { fp.take(6) },
            safetyNumber = ChainEngine.computePeerSafetyNumber(fp),
            verified = verifiedPeers.contains(fp),
            state = CallParticipantState.RINGING,
          )
        }
        true
      }
    }
    if (!reserved) {
      kp.wipe()
      _callEventMessage.value = "A call is already in progress"
      return false
    }

    var hostedOnionId: String? = null
    var hostedLanIp: String? = null
    var hostedPort = 0

    try {
      val ss = if (mode == CallTransportMode.LAN_DIRECT) {
        val lanIp = withContext(Dispatchers.IO) { CallNetworkUtils.detectLocalLanIpv4() }
        if (lanIp == null) {
          cleanupLocalResources()
          _callEventMessage.value = "No local Wi-Fi / LAN IPv4 address found for LAN group call"
          return false
        }
        hostedLanIp = lanIp
        withContext(Dispatchers.IO) { ServerSocket(0, CallRules.MAX_GROUP_CALL_PARTICIPANTS * 2, InetAddress.getByName("0.0.0.0")) }
      } else {
        withContext(Dispatchers.IO) { ServerSocket(0, CallRules.MAX_GROUP_CALL_PARTICIPANTS * 2, InetAddress.getByName("127.0.0.1")) }
      }
      synchronized(sessionLock) { serverSocket = ss }
      hostedPort = if (mode == CallTransportMode.LAN_DIRECT) {
        ss.localPort
      } else {
        val onion = startCallOnionLocked(callId, ss.localPort, CALL_ONION_VIRTUAL_PORT)
        if (onion is OnionRendezvousState.Active) {
          hostedOnionId = onion.serviceId
          CALL_ONION_VIRTUAL_PORT
        } else {
          val msg = (onion as? OnionRendezvousState.Error)?.message ?: "Tor .onion group call setup failed"
          cleanupLocalResources()
          _callEventMessage.value = msg
          return false
        }
      }

      val encEndpoints = LinkedHashMap<String, EciesWrap>()
      val allHaveEncPub = invitees.all { !peerEncPubs[it].isNullOrBlank() }
      if (allHaveEncPub) {
        for (fp in invitees) {
          val encPub = peerEncPubs[fp]!!
          encEndpoints[fp] = CallEndpointCrypto.sealEndpoint(
            endpoint = CallEndpointBox(onionHost = hostedOnionId, lanHost = hostedLanIp, port = hostedPort),
            recipientEncPubB64 = encPub,
            senderPubFp = normSelf,
            recipientPubFp = fp,
            callIdHex = callId,
            roomFp = normRoomFp,
          )
        }
      } else if (mode == CallTransportMode.LAN_DIRECT) {
        cleanupLocalResources()
        _callEventMessage.value = "Cannot protect LAN IP for group call"
        return false
      }

      val roster = buildHostRosterSnapshot()
      _callState.value = CallUiState.OutgoingRinging(
        callId = callId,
        peerAlias = "Group (${invitees.size + 1})",
        peerPubFp = null,
        safetyNumber = null,
        peerVerified = invitees.all { verifiedPeers.contains(it) },
        mode = mode,
        startedAtMs = System.currentTimeMillis(),
        callKind = CallKind.GROUP,
        participants = roster,
      )

      val meta = buildJsonObject {
        put("callId", JsonPrimitive(callId))
        put("callKind", JsonPrimitive(CallKind.GROUP.wireValue))
        put("action", JsonPrimitive("offer"))
        put("mode", JsonPrimitive(mode.wireValue))
        put("epk", JsonPrimitive(kp.pubB64))
        put("targetPubFps", buildJsonArray { invitees.forEach { add(JsonPrimitive(it)) } })
        if (encEndpoints.isNotEmpty()) {
          put(
            "encEndpoints",
            buildJsonObject {
              for ((fp, w) in encEndpoints) {
                put(
                  fp,
                  buildJsonObject {
                    put("epk", JsonPrimitive(w.epk))
                    put("iv", JsonPrimitive(w.iv))
                    put("ct", JsonPrimitive(w.ct))
                  },
                )
              }
            },
          )
        } else {
          if (hostedOnionId != null) put("onionHost", JsonPrimitive(hostedOnionId))
          put("port", JsonPrimitive(hostedPort))
        }
      }

      val ok = sendSignal("call_signal", "encrypted group call offer", meta, CALL_OFFER_TTL_SEC)
      if (!ok) {
        cleanupLocalResources()
        _callEventMessage.value = "Failed to send encrypted group call offer"
        return false
      }

      val ringDeadlineMs = System.currentTimeMillis() + CALL_OFFER_MAX_AGE_MS
      acceptGroupSocketsLoop(callId, ringDeadlineMs)

      ringTimeoutJob?.cancel()
      ringTimeoutJob = scope.launch {
        delay(CALL_OFFER_MAX_AGE_MS)
        if (activeCallId != callId || tearingDown.get()) return@launch
        val stillRinging = ArrayList<String>()
        val closeServer: ServerSocket?
        var shouldEnd = false
        synchronized(sessionLock) {
          if (activeCallId != callId || tearingDown.get()) return@launch
          for (slot in groupSlots.values) {
            if (slot.state == CallParticipantState.RINGING) {
              slot.state = CallParticipantState.LEFT
              stillRinging.add(slot.pubFp)
            }
          }
          val connected = groupSlots.values.count { it.state == CallParticipantState.CONNECTED }
          val connecting = groupSlots.values.count { it.state == CallParticipantState.CONNECTING && it.socket == null }
          shouldEnd = CallSignalValidator.shouldGroupHostEndAfterPeerChange(connected, connecting, 0)
          closeServer = if (connecting == 0) {
            val s = serverSocket
            serverSocket = null
            s
          } else {
            null
          }
        }
        try {
          closeServer?.close()
        } catch (_: Exception) {
        }
        if (stillRinging.isNotEmpty()) {
          val cancelMeta = buildJsonObject {
            put("callId", JsonPrimitive(callId))
            put("callKind", JsonPrimitive(CallKind.GROUP.wireValue))
            put("action", JsonPrimitive("taken"))
            put("targetPubFps", buildJsonArray { stillRinging.forEach { add(JsonPrimitive(it)) } })
          }
          runCatching { sendSignal("call_signal", "group ring expired", cancelMeta, CALL_OFFER_TTL_SEC) }
        }
        if (shouldEnd) {
          _callEventMessage.value = "No one answered the group call"
          hangup(sendSignal)
        } else {
          refreshGroupUiRoster(callId, forceBroadcast = true)
        }
      }
      return true
    } catch (e: Exception) {
      cleanupLocalResources()
      _callEventMessage.value = "Group call failed: ${e.message ?: "error"}"
      return false
    }
  }

  fun onSignalsObserved(
    signals: List<CallSignalEvent>,
    myPubFp: String,
    myEncPrivBytes: ByteArray = ByteArray(0),
    roomFp: String,
    verifiedPeers: Set<String>,
    torMode: TorMode,
    proxyUrl: String,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val selfFp = myPubFp.lowercase(Locale.US)
    for (sig in signals) {
      if (!handledSignalIds.add(sig.signalId)) continue
      if (sig.senderPubFp.equals(selfFp, ignoreCase = true)) continue

      when (sig.action) {
        "offer" -> {
          if (!CallSignalValidator.isOfferTargetedTo(sig, selfFp)) continue
          if (!CallSignalValidator.isValidOfferTimestamp(sig.createdAtMs, nowMs)) continue
          if (completedCallIds.contains(sig.callId)) continue
          if (declineMuter.isMuted(sig.senderPubFp, nowMs)) continue
          if (_callState.value !is CallUiState.Idle) continue
          if (sig.ephemeralX25519Pub.isBlank()) continue

          val mode = CallTransportMode.fromWire(sig.callMode)
          val kind = CallKind.fromWire(sig.callKind)
          var resolvedOnion: String? = null
          var resolvedLan: String? = null
          var resolvedPort = 0

          if (sig.encEndpoints.isNotEmpty()) {
            val myWrap = sig.encEndpoints[selfFp] ?: continue
            val opened = CallEndpointCrypto.openEndpoint(
              wrap = myWrap,
              myEncPrivBytes = myEncPrivBytes,
              senderPubFp = sig.senderPubFp,
              recipientPubFp = selfFp,
              callIdHex = sig.callId,
              roomFp = roomFp,
            ) ?: continue
            resolvedOnion = opened.onionHost
            resolvedLan = opened.lanHost
            resolvedPort = opened.port
          } else {
            // Legacy plaintext endpoint fallback: never allow unencrypted LAN Direct broadcast.
            if (mode == CallTransportMode.LAN_DIRECT && sig.targetPubFp.isNullOrEmpty()) continue
            resolvedOnion = sig.onionHost
            resolvedLan = sig.lanHost
            resolvedPort = sig.port
          }

          if (mode == CallTransportMode.LAN_DIRECT) {
            if (resolvedLan.isNullOrBlank() || !CallNetworkUtils.isPrivateLanIpv4(resolvedLan, allowLoopback = true) || resolvedPort !in 1..65535) {
              continue
            }
          } else {
            val cleanOnion = resolvedOnion?.trim()?.removeSuffix(".onion")?.lowercase(Locale.US).orEmpty()
            if (cleanOnion.isNotEmpty() && (!TorBridgeProtocol.isValidOnionServiceId(cleanOnion) || resolvedPort !in 1..65535)) {
              continue
            }
            if (kind == CallKind.GROUP && cleanOnion.isEmpty()) {
              continue
            }
          }

          val acceptedOffer = synchronized(sessionLock) {
            if (_callState.value !is CallUiState.Idle || activeCallId != null) {
              false
            } else {
              tearingDown.set(false)
              val peerVerified = verifiedPeers.contains(sig.senderPubFp.lowercase(Locale.US))
              val invitedCount = if (sig.targetPubFps.isNotEmpty()) sig.targetPubFps.size + 1 else 1
              _callState.value = CallUiState.IncomingRinging(
                offer = sig,
                mode = mode,
                peerVerified = peerVerified,
                callKind = kind,
                invitedCount = invitedCount,
                resolvedOnionHost = resolvedOnion,
                resolvedLanHost = resolvedLan,
                resolvedPort = resolvedPort,
              )
              true
            }
          }
          if (!acceptedOffer) continue
          ringTimeoutJob?.cancel()
          ringTimeoutJob = scope.launch {
            delay(CALL_OFFER_MAX_AGE_MS)
            val cur = _callState.value
            if (cur is CallUiState.IncomingRinging && cur.offer.callId == sig.callId) {
              completedCallIds.add(sig.callId)
              _callState.compareAndSet(cur, CallUiState.Idle)
            }
          }
        }
        "accept" -> {
          if (!CallSignalValidator.isValidControlTimestamp(sig.createdAtMs, nowMs)) continue
          if (sig.ephemeralX25519Pub.isBlank()) continue
          if (activeIsGroupHost && activeCallId == sig.callId) {
            handleGroupPeerAccept(sig, selfFp, roomFp, verifiedPeers)
          } else {
            val cur = _callState.value
            if (cur is CallUiState.OutgoingRinging && cur.callId == sig.callId && !activeIsGroupHost) {
              if (!CallSignalValidator.isControlTargetedTo(sig, selfFp)) continue
              if (!CallSignalValidator.canAcceptControlSignal("accept", sig.senderPubFp, activePeerFp, isGroupHost = false)) {
                continue
              }
              ringTimeoutJob?.cancel()
              val calleeFp = sig.senderPubFp.lowercase(Locale.US)
              val kp = synchronized(sessionLock) { myEphKeypair } ?: continue
              val session = try {
                CallCryptoSession.establish(
                  myEphemeralPriv = kp.privBytes,
                  peerEphemeralPubB64 = sig.ephemeralX25519Pub,
                  roomFp = roomFp,
                  callIdHex = sig.callId,
                  callerPubFp = selfFp,
                  calleePubFp = calleeFp,
                  isCaller = true,
                )
              } catch (_: Exception) {
                cleanupLocalResources()
                _callEventMessage.value = "Call key agreement failed"
                continue
              }
              val needsClientConnect: Boolean
              synchronized(sessionLock) {
                if (activeCallId != sig.callId || tearingDown.get()) {
                  session.wipe()
                  return
                }
                activePeerFp = calleeFp
                activePeerAlias = sig.senderAlias
                activePeerVerified = verifiedPeers.contains(calleeFp)
                activeSafetyNumber = sig.safetyNumber
                cryptoSession?.wipe()
                cryptoSession = session
                needsClientConnect = (serverSocket == null)
              }
              _callState.value = CallUiState.Connecting(
                callId = sig.callId,
                peerAlias = activePeerAlias,
                peerPubFp = activePeerFp,
                safetyNumber = sig.safetyNumber,
                peerVerified = activePeerVerified,
                mode = activeMode,
                callKind = CallKind.DIRECT,
                statusDetail = if (needsClientConnect) {
                  if (activeMode == CallTransportMode.TOR_ONION) "Preparing Tor connection…" else "Connecting over LAN…"
                } else {
                  if (activeMode == CallTransportMode.TOR_ONION) "Waiting for peer over Tor…" else "Waiting for peer on LAN…"
                },
              )
              activeConnectDeadlineMs = System.currentTimeMillis() + CallRules.connectTimeoutMsFor(activeMode)
              startConnectTimeout(sig.callId, activeMode)

              if (needsClientConnect) {
                val ep = if (sig.encEndpoints.isNotEmpty()) {
                  sig.encEndpoints[selfFp]?.let { wrap ->
                    CallEndpointCrypto.openEndpoint(wrap, myEncPrivBytes, calleeFp, selfFp, sig.callId, roomFp)
                  }
                } else {
                  CallEndpointBox(onionHost = sig.onionHost, lanHost = sig.lanHost, port = sig.port)
                }
                if (ep == null) {
                  cleanupLocalResources()
                  _callEventMessage.value = "Unable to decrypt peer call endpoint"
                  continue
                }
                connectToPeerEndpointAsync(sig.callId, ep, activeMode, torMode, proxyUrl, isDirectCaller = true)
              } else {
                tryStartDirectMediaLoopIfReady(sig.callId)
              }
            }
          }
        }
        "reject" -> {
          if (!CallSignalValidator.isValidControlTimestamp(sig.createdAtMs, nowMs)) continue
          if (activeIsGroupHost && activeCallId == sig.callId) {
            handleGroupPeerReject(sig)
          } else {
            val cur = _callState.value
            val expectedFp = expectedDirectPeerFp(cur)
            if (cur !is CallUiState.Idle && callIdOf(cur) == sig.callId &&
              CallSignalValidator.isControlTargetedTo(sig, selfFp) &&
              CallSignalValidator.canAcceptControlSignal("reject", sig.senderPubFp, expectedFp, isGroupHost = false)
            ) {
              completedCallIds.add(sig.callId)
              cleanupLocalResources()
              _callEventMessage.value = "${sig.senderAlias} declined the call"
            }
          }
        }
        "hangup", "leave", "taken" -> {
          if (!CallSignalValidator.isValidControlTimestamp(sig.createdAtMs, nowMs)) continue
          if (activeIsGroupHost && activeCallId == sig.callId) {
            if (sig.action != "taken") {
              handleGroupPeerLeave(sig)
            }
          } else {
            val cur = _callState.value
            val expectedFp = expectedDirectPeerFp(cur)
            if (cur !is CallUiState.Idle && callIdOf(cur) == sig.callId &&
              CallSignalValidator.isControlTargetedTo(sig, selfFp) &&
              CallSignalValidator.canAcceptControlSignal(sig.action, sig.senderPubFp, expectedFp, isGroupHost = false)
            ) {
              completedCallIds.add(sig.callId)
              val wasGroup = activeCallKind == CallKind.GROUP || (cur is CallUiState.IncomingRinging && cur.callKind == CallKind.GROUP)
              cleanupLocalResources()
              _callEventMessage.value = when {
                sig.action == "taken" -> "Call invite expired or cancelled by @${sig.senderAlias}"
                wasGroup -> "Group call ended by @${sig.senderAlias}"
                else -> "Call ended by @${sig.senderAlias}"
              }
            }
          }
        }
      }
    }
  }

  private fun expectedDirectPeerFp(cur: CallUiState): String = when (cur) {
    is CallUiState.IncomingRinging -> cur.offer.senderPubFp
    is CallUiState.OutgoingRinging -> cur.peerPubFp ?: activePeerFp
    is CallUiState.Connecting -> cur.peerPubFp
    is CallUiState.Active -> cur.peerPubFp
    CallUiState.Idle -> ""
  }

  private fun callIdOf(cur: CallUiState): String? = when (cur) {
    is CallUiState.IncomingRinging -> cur.offer.callId
    is CallUiState.OutgoingRinging -> cur.callId
    is CallUiState.Connecting -> cur.callId
    is CallUiState.Active -> cur.callId
    CallUiState.Idle -> null
  }

  private fun handleGroupPeerAccept(
    sig: CallSignalEvent,
    selfFp: String,
    roomFp: String,
    verifiedPeers: Set<String>,
  ) {
    val peerFp = sig.senderPubFp.lowercase(Locale.US)
    val kp: X25519Keypair
    val slot: GroupPeerSlot
    synchronized(sessionLock) {
      if (activeCallId != sig.callId || tearingDown.get()) return
      val invited = groupSlots.keys
      val connected = groupSlots.values.filter { it.state == CallParticipantState.CONNECTED || it.state == CallParticipantState.CONNECTING }.mapTo(HashSet()) { it.pubFp }
      if (!CallSignalValidator.canAcceptControlSignal("accept", peerFp, "", isGroupHost = true, invitedPeerFps = invited, connectedPeerFps = connected)) {
        return
      }
      slot = groupSlots[peerFp] ?: return
      if (slot.state != CallParticipantState.RINGING) return
      kp = myEphKeypair ?: return
    }
    val session = try {
      CallCryptoSession.establish(
        myEphemeralPriv = kp.privBytes,
        peerEphemeralPubB64 = sig.ephemeralX25519Pub,
        roomFp = roomFp,
        callIdHex = sig.callId,
        callerPubFp = selfFp,
        calleePubFp = peerFp,
        isCaller = true,
      )
    } catch (_: Exception) {
      return
    }
    synchronized(sessionLock) {
      if (activeCallId != sig.callId || tearingDown.get() || slot.state != CallParticipantState.RINGING) {
        session.wipe()
        return
      }
      slot.cryptoSession?.wipe()
      slot.cryptoSession = session
      slot.state = CallParticipantState.CONNECTING
      slot.connectTimeoutJob?.cancel()
      slot.connectTimeoutJob = scope.launch {
        val peerTimeoutMs = CallRules.connectTimeoutMsFor(activeMode)
        delay(peerTimeoutMs)
        handleGroupSlotDisconnect(sig.callId, peerFp, "timed out connecting (${peerTimeoutMs / 1000L}s)")
      }
    }
    refreshGroupUiRoster(sig.callId, forceBroadcast = false)
    closeGroupServerIfNoRingingPeers(sig.callId)
  }

  private fun closeGroupServerIfNoRingingPeers(callId: String) {
    val closeServer: ServerSocket?
    synchronized(sessionLock) {
      if (activeCallId != callId || !activeIsGroupHost) return
      val awaitingSocket = groupSlots.values.any {
        it.state == CallParticipantState.RINGING ||
          (it.state == CallParticipantState.CONNECTING && it.socket == null)
      }
      if (awaitingSocket) return
      ringTimeoutJob?.cancel()
      ringTimeoutJob = null
      closeServer = serverSocket
      serverSocket = null
    }
    try {
      closeServer?.close()
    } catch (_: Exception) {
    }
  }

  private fun handleGroupPeerReject(sig: CallSignalEvent) {
    val peerFp = sig.senderPubFp.lowercase(Locale.US)
    var shouldEnd = false
    var peerAlias = sig.senderAlias
    synchronized(sessionLock) {
      if (activeCallId != sig.callId || tearingDown.get()) return
      val slot = groupSlots[peerFp] ?: return
      if (slot.state != CallParticipantState.RINGING) return
      peerAlias = slot.alias
      slot.state = CallParticipantState.DECLINED
      slot.closeResources()
      shouldEnd = checkHostShouldEndLocked()
    }
    if (shouldEnd) {
      completedCallIds.add(sig.callId)
      cleanupLocalResources()
      _callEventMessage.value = "Everyone declined the group call"
    } else {
      _callEventMessage.value = "@$peerAlias declined the group call"
      refreshGroupUiRoster(sig.callId, forceBroadcast = true)
      closeGroupServerIfNoRingingPeers(sig.callId)
    }
  }

  private fun handleGroupPeerLeave(sig: CallSignalEvent) {
    val peerFp = sig.senderPubFp.lowercase(Locale.US)
    handleGroupSlotDisconnect(sig.callId, peerFp, "left the group call")
  }

  private fun handleGroupSlotDisconnect(callId: String, peerFp: String, reasonLabel: String) {
    var shouldEnd = false
    var alias = ""
    synchronized(sessionLock) {
      if (activeCallId != callId || tearingDown.get()) return
      val slot = groupSlots[peerFp] ?: return
      if (slot.state == CallParticipantState.LEFT || slot.state == CallParticipantState.DECLINED) return
      alias = slot.alias
      slot.state = CallParticipantState.LEFT
      slot.closeResources()
      shouldEnd = checkHostShouldEndLocked()
    }
    if (shouldEnd) {
      completedCallIds.add(callId)
      cleanupLocalResources()
      _callEventMessage.value = "All participants left the group call"
    } else {
      _callEventMessage.value = "@$alias $reasonLabel"
      refreshGroupUiRoster(callId, forceBroadcast = true)
      closeGroupServerIfNoRingingPeers(callId)
    }
  }

  private fun checkHostShouldEndLocked(): Boolean {
    var connected = 0
    var connecting = 0
    var ringing = 0
    for (s in groupSlots.values) {
      when (s.state) {
        CallParticipantState.CONNECTED -> connected++
        CallParticipantState.CONNECTING -> connecting++
        CallParticipantState.RINGING -> ringing++
        else -> Unit
      }
    }
    return CallSignalValidator.shouldGroupHostEndAfterPeerChange(connected, connecting, ringing)
  }

  suspend fun acceptIncomingCall(
    roomFp: String,
    myPubFp: String,
    myAlias: String,
    torMode: TorMode,
    proxyUrl: String,
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ) {
    val cur = _callState.value as? CallUiState.IncomingRinging ?: return
    val offer = cur.offer
    if (completedCallIds.contains(offer.callId)) {
      cleanupLocalResources()
      return
    }
    val mode = cur.mode
    if (mode == CallTransportMode.TOR_ONION && torMode == TorMode.DIRECT) {
      _callEventMessage.value = "Tor is off — enable Tor before accepting a .onion call"
      return
    }
    val ep = CallEndpointBox(
      onionHost = cur.resolvedOnionHost,
      lanHost = cur.resolvedLanHost,
      port = cur.resolvedPort,
    )
    val callerHasEndpoint = (!ep.onionHost.isNullOrBlank() || !ep.lanHost.isNullOrBlank()) && ep.port in 1..65535
    if (cur.callKind == CallKind.GROUP && !callerHasEndpoint) {
      cleanupLocalResources()
      _callEventMessage.value = "Group call offer missing encrypted endpoint"
      return
    }

    val kp = CryptoEngine.generateX25519Keypair()
    val callerFp = offer.senderPubFp.lowercase(Locale.US)
    val selfFp = myPubFp.lowercase(Locale.US)
    val session = try {
      CallCryptoSession.establish(
        myEphemeralPriv = kp.privBytes,
        peerEphemeralPubB64 = offer.ephemeralX25519Pub,
        roomFp = roomFp,
        callIdHex = offer.callId,
        callerPubFp = callerFp,
        calleePubFp = selfFp,
        isCaller = false,
      )
    } catch (_: Exception) {
      kp.wipe()
      cleanupLocalResources()
      _callEventMessage.value = "Call key agreement failed"
      return
    }

    val claimed = synchronized(sessionLock) {
      if (_callState.value !== cur || activeCallId != null) {
        false
      } else {
        ringTimeoutJob?.cancel()
        tearingDown.set(false)
        mediaLoopStarted = false
        activeCallId = offer.callId
        activeCallKind = cur.callKind
        activeIsGroupHost = false
        activeMode = mode
        activeMyPubFp = selfFp
        activeMyAlias = myAlias.ifBlank { "you" }
        activeRoomFp = roomFp.lowercase(Locale.US)
        activePeerFp = callerFp
        activePeerAlias = offer.senderAlias
        activePeerVerified = cur.peerVerified
        activeSafetyNumber = offer.safetyNumber
        myEphKeypair = kp
        lastSendSignal = sendSignal
        cryptoSession?.wipe()
        cryptoSession = session
        _callState.value = CallUiState.Connecting(
          callId = offer.callId,
          peerAlias = activePeerAlias,
          peerPubFp = activePeerFp,
          safetyNumber = offer.safetyNumber,
          peerVerified = activePeerVerified,
          mode = mode,
          callKind = cur.callKind,
          statusDetail = when {
            !callerHasEndpoint && mode == CallTransportMode.TOR_ONION -> "Publishing Tor address…"
            mode == CallTransportMode.TOR_ONION -> "Preparing Tor connection…"
            else -> "Connecting over LAN…"
          },
        )
        true
      }
    }
    if (!claimed) {
      session.wipe()
      kp.wipe()
      return
    }
    activeConnectDeadlineMs = System.currentTimeMillis() + CallRules.connectTimeoutMsFor(mode)
    startConnectTimeout(offer.callId, mode)

    var hostedOnionId: String? = null
    var hostedPort = 0
    if (!callerHasEndpoint && mode == CallTransportMode.TOR_ONION && torMode == TorMode.BUILTIN) {
      val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) }
      synchronized(sessionLock) {
        if (activeCallId != offer.callId || tearingDown.get()) {
          runCatching { ss.close() }
          return
        }
        serverSocket = ss
      }
      val onion = startCallOnionLocked(offer.callId, ss.localPort, CALL_ONION_VIRTUAL_PORT)
      if (activeCallId != offer.callId || tearingDown.get()) {
        return
      }
      if (onion is OnionRendezvousState.Active) {
        hostedOnionId = onion.serviceId
        hostedPort = CALL_ONION_VIRTUAL_PORT
      } else {
        cleanupLocalResources()
        _callEventMessage.value = "Unable to start Tor .onion call endpoint"
        return
      }
    }

    val meta = buildJsonObject {
      put("callId", JsonPrimitive(offer.callId))
      put("callKind", JsonPrimitive(cur.callKind.wireValue))
      put("action", JsonPrimitive("accept"))
      put("mode", JsonPrimitive(mode.wireValue))
      put("epk", JsonPrimitive(kp.pubB64))
      put("targetPubFp", JsonPrimitive(activePeerFp))
      if (hostedOnionId != null) put("onionHost", JsonPrimitive(hostedOnionId))
      if (hostedPort > 0) put("port", JsonPrimitive(hostedPort))
    }
    if (activeCallId != offer.callId || tearingDown.get()) {
      return
    }
    val sent = sendSignal("call_signal", "call accepted", meta, CALL_OFFER_TTL_SEC)
    if (activeCallId != offer.callId || tearingDown.get()) {
      return
    }
    if (!sent) {
      cleanupLocalResources()
      _callEventMessage.value = "Failed to send call accept"
      return
    }

    val hasServer = synchronized(sessionLock) { serverSocket != null }
    if (hasServer) {
      _callState.update { curState ->
        if (curState is CallUiState.Connecting && curState.callId == offer.callId) {
          curState.copy(
            statusDetail = if (mode == CallTransportMode.TOR_ONION) {
              "Waiting for peer over Tor…"
            } else {
              "Waiting for peer on LAN…"
            },
          )
        } else {
          curState
        }
      }
      acceptIncomingDirectSocketAsync(offer.callId, System.currentTimeMillis() + CallRules.connectTimeoutMsFor(mode))
    } else {
      connectToPeerEndpointAsync(offer.callId, ep, mode, torMode, proxyUrl, isDirectCaller = false)
    }
  }

  suspend fun rejectIncomingCall(
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ) {
    val cur = _callState.value as? CallUiState.IncomingRinging ?: return
    val callId = cur.offer.callId
    val senderFp = cur.offer.senderPubFp
    completedCallIds.add(callId)
    declineMuter.recordDecline(senderFp)
    val meta = buildJsonObject {
      put("callId", JsonPrimitive(callId))
      put("callKind", JsonPrimitive(cur.callKind.wireValue))
      put("action", JsonPrimitive("reject"))
      put("targetPubFp", JsonPrimitive(senderFp))
    }
    cleanupLocalResources()
    sendSignal("call_signal", "call declined", meta, CALL_OFFER_TTL_SEC)
  }

  suspend fun hangup(
    sendSignal: (suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean)?,
  ) {
    val callId: String?
    val isHost: Boolean
    val callKind: CallKind
    val targetFp: String
    val wasIncomingRinging: Boolean
    val allGroupFps: List<String>
    val effectiveSend: (suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean)?
    val hostFrames: List<Triple<CallCryptoSession, OutputStream, Any>>

    synchronized(sessionLock) {
      val incoming = _callState.value as? CallUiState.IncomingRinging
      wasIncomingRinging = (activeCallId == null && incoming != null)
      callId = activeCallId ?: incoming?.offer?.callId
      isHost = activeIsGroupHost
      callKind = if (wasIncomingRinging) incoming.callKind else activeCallKind
      targetFp = if (wasIncomingRinging) incoming.offer.senderPubFp else activePeerFp
      allGroupFps = if (isHost) groupSlots.keys.toList() else emptyList()
      effectiveSend = sendSignal ?: lastSendSignal
      hostFrames = if (isHost) {
        groupSlots.values.mapNotNull { s ->
          val cs = s.cryptoSession
          val out = s.output
          if (cs != null && out != null && s.state == CallParticipantState.CONNECTED) Triple(cs, out, s.writeLock) else null
        }
      } else {
        val cs = cryptoSession
        val out = peerOutput
        if (cs != null && out != null) listOf(Triple(cs, out, directWriteLock)) else emptyList()
      }
    }

    if (hostFrames.isNotEmpty()) {
      withTimeoutOrNull(1_500L) {
        withContext(Dispatchers.IO) {
          for ((cs, out, lock) in hostFrames) {
            runCatching {
              synchronized(lock) {
                val pkt = cs.encryptFrame(CallFrameType.HANGUP, ByteArray(0))
                CallNetworkUtils.writeFramedPacket(out, pkt)
              }
            }
          }
        }
      }
    }

    cleanupLocalResources()
    if (callId != null) {
      completedCallIds.add(callId)
      if (effectiveSend != null) {
        val action = when {
          wasIncomingRinging -> "reject"
          !isHost && callKind == CallKind.GROUP -> "leave"
          else -> "hangup"
        }
        val meta = buildJsonObject {
          put("callId", JsonPrimitive(callId))
          put("callKind", JsonPrimitive(callKind.wireValue))
          put("action", JsonPrimitive(action))
          if (isHost && allGroupFps.isNotEmpty()) {
            put("targetPubFps", buildJsonArray { allGroupFps.forEach { add(JsonPrimitive(it)) } })
          } else if (targetFp.isNotEmpty()) {
            put("targetPubFp", JsonPrimitive(targetFp))
          }
        }
        runCatching { effectiveSend("call_signal", "call ended", meta, CALL_OFFER_TTL_SEC) }
      }
    }
  }

  fun toggleMute() {
    var next = false
    _callState.update { cur ->
      if (cur !is CallUiState.Active) return@update cur
      next = !cur.muted
      cur.copy(muted = next)
    }
    audioEngine.muted = next
  }

  fun toggleSpeaker() {
    var next: Boolean? = null
    _callState.update { cur ->
      if (cur !is CallUiState.Active) return@update cur
      val toggled = !cur.speakerOn
      next = toggled
      cur.copy(speakerOn = toggled)
    }
    next?.let { audioEngine.setSpeakerphone(it) }
  }

  fun togglePttMode() {
    var next: Boolean? = null
    _callState.update { cur ->
      if (cur !is CallUiState.Active) return@update cur
      val toggled = !cur.pttMode
      next = toggled
      cur.copy(pttMode = toggled, pttPressed = false)
    }
    next?.let {
      audioEngine.pttMode = it
      audioEngine.pttPressed = false
      hostPttPressed = false
    }
  }

  fun setPttPressed(pressed: Boolean) {
    var applied = false
    _callState.update { cur ->
      if (cur !is CallUiState.Active || !cur.pttMode) return@update cur
      applied = true
      cur.copy(pttPressed = pressed)
    }
    if (!applied) return
    audioEngine.pttPressed = pressed
    hostPttPressed = pressed
    if (!activeIsGroupHost) {
      txQueue.offer(if (pressed) byteArrayOf(CallFrameType.PTT_START) else byteArrayOf(CallFrameType.PTT_END))
    }
  }

  private fun startConnectTimeout(callId: String, mode: CallTransportMode) {
    val timeoutMs = CallRules.connectTimeoutMsFor(mode)
    connectTimeoutJob?.cancel()
    connectTimeoutJob = scope.launch {
      delay(timeoutMs)
      val cur = _callState.value
      if (activeCallId == callId && cur is CallUiState.Connecting && !tearingDown.get()) {
        val sendRef = lastSendSignal
        completedCallIds.add(callId)
        _callEventMessage.value = if (mode == CallTransportMode.TOR_ONION) {
          "Tor .onion call connection timed out (${timeoutMs / 1000L}s)"
        } else {
          "Call connection timed out (${timeoutMs / 1000L}s)"
        }
        hangup(sendRef)
      }
    }
  }

  private fun cancelConnectTimeout() {
    connectTimeoutJob?.cancel()
    connectTimeoutJob = null
  }

  private fun acceptIncomingDirectSocketAsync(callId: String, ringDeadlineMs: Long) {
    val ss = synchronized(sessionLock) { serverSocket } ?: return
    ioJob?.cancel()
    ioJob = scope.launch {
      try {
        while (isActive && activeCallId == callId && !tearingDown.get()) {
          if (synchronized(sessionLock) { peerSocket != null }) return@launch
          val effectiveDeadlineMs = maxOf(ringDeadlineMs, activeConnectDeadlineMs)
          val remainingMs = effectiveDeadlineMs - System.currentTimeMillis()
          if (remainingMs <= 0L) break
          ss.soTimeout = remainingMs.coerceIn(500L, 45_000L).toInt()
          val sock = try {
            ss.accept()
          } catch (_: java.net.SocketTimeoutException) {
            if (System.currentTimeMillis() < maxOf(ringDeadlineMs, activeConnectDeadlineMs)) {
              continue
            }
            break
          }
          if (activeCallId != callId || tearingDown.get()) {
            runCatching { sock.close() }
            break
          }
          if (directAuthAttempts.incrementAndGet() > 4) {
            directAuthAttempts.decrementAndGet()
            runCatching { sock.close() }
            continue
          }
          scope.launch {
            try {
              val verified = authenticateDirectSocket(callId, sock)
              if (verified) {
                var closeServer: ServerSocket? = null
                val keepSocket = synchronized(sessionLock) {
                  if (activeCallId != callId || tearingDown.get() || peerSocket != null) {
                    false
                  } else {
                    peerSocket = sock
                    peerOutput = sock.getOutputStream()
                    closeServer = serverSocket
                    serverSocket = null
                    true
                  }
                }
                if (!keepSocket) {
                  runCatching { sock.close() }
                } else {
                  runCatching { closeServer?.close() }
                  tryStartDirectMediaLoopIfReady(callId)
                }
              } else {
                runCatching { sock.close() }
              }
            } finally {
              directAuthAttempts.decrementAndGet()
            }
          }
        }
        val waitUntil = minOf(
          maxOf(ringDeadlineMs, activeConnectDeadlineMs),
          System.currentTimeMillis() + CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS,
        )
        while (activeCallId == callId && !tearingDown.get() && !mediaLoopStarted && directAuthAttempts.get() > 0 && System.currentTimeMillis() < waitUntil) {
          delay(100L)
        }
        if (activeCallId == callId && !tearingDown.get() && !mediaLoopStarted && synchronized(sessionLock) { peerSocket == null }) {
          cleanupLocalResources()
          _callEventMessage.value = "Call connection timed out"
        }
      } catch (e: Exception) {
        if (activeCallId == callId && !tearingDown.get() && !mediaLoopStarted && synchronized(sessionLock) { peerSocket == null }) {
          cleanupLocalResources()
          _callEventMessage.value = "Call connection closed: ${e.message ?: "timeout"}"
        }
      }
    }
  }

  private suspend fun authenticateDirectSocket(callId: String, sock: Socket): Boolean {
    return try {
      sock.soTimeout = CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS.toInt()
      val firstPacket = CallNetworkUtils.readFramedPacket(sock.getInputStream()) ?: return false
      val deadline = System.currentTimeMillis() + CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS
      while (activeCallId == callId && !tearingDown.get() && System.currentTimeMillis() < deadline) {
        val cs = synchronized(sessionLock) { cryptoSession }
        if (cs != null) {
          val dec = cs.decryptFrame(firstPacket)
          return dec != null && dec.frameType == CallFrameType.HELLO
        }
        delay(200L)
      }
      false
    } catch (_: Exception) {
      false
    }
  }

  private fun acceptGroupSocketsLoop(callId: String, ringDeadlineMs: Long) {
    val ss = synchronized(sessionLock) { serverSocket } ?: return
    val maxDeadlineMs = ringDeadlineMs + CallRules.connectTimeoutMsFor(activeMode) + 1_000L
    ioJob?.cancel()
    ioJob = scope.launch {
      try {
        while (isActive && activeCallId == callId && !tearingDown.get()) {
          val nowMs = System.currentTimeMillis()
          if (nowMs >= maxDeadlineMs) break
          val awaitingConnect = synchronized(sessionLock) {
            groupSlots.values.any { it.state == CallParticipantState.CONNECTING && it.socket == null }
          }
          val remainingMs = if (nowMs < ringDeadlineMs) {
            ringDeadlineMs - nowMs
          } else if (awaitingConnect) {
            maxDeadlineMs - nowMs
          } else {
            break
          }
          ss.soTimeout = remainingMs.coerceIn(500L, 45_000L).toInt()
          val sock = try {
            ss.accept()
          } catch (_: java.net.SocketTimeoutException) {
            val nowAfter = System.currentTimeMillis()
            val stillAwaiting = synchronized(sessionLock) {
              groupSlots.values.any { it.state == CallParticipantState.CONNECTING && it.socket == null }
            }
            if (nowAfter < ringDeadlineMs || (stillAwaiting && nowAfter < maxDeadlineMs)) {
              continue
            }
            break
          }
          if (activeCallId != callId || tearingDown.get()) {
            sock.close()
            break
          }
          if (activeAuthAttempts.incrementAndGet() > CallRules.MAX_GROUP_CALL_PARTICIPANTS * 2) {
            activeAuthAttempts.decrementAndGet()
            runCatching { sock.close() }
            continue
          }
          scope.launch {
            try {
              authenticateGroupSocket(callId, sock)
            } finally {
              activeAuthAttempts.decrementAndGet()
            }
          }
        }
      } catch (_: Exception) {
        // ServerSocket closed by timeout or teardown
      }
    }
  }

  private suspend fun authenticateGroupSocket(callId: String, sock: Socket) {
    var matchedSlot: GroupPeerSlot? = null
    try {
      sock.soTimeout = CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS.toInt()
      val firstPacket = CallNetworkUtils.readFramedPacket(sock.getInputStream()) ?: run {
        sock.close()
        return
      }
      val deadline = System.currentTimeMillis() + CallRules.CALL_SOCKET_HELLO_TIMEOUT_MS
      while (activeCallId == callId && !tearingDown.get() && System.currentTimeMillis() < deadline) {
        val candidates = synchronized(sessionLock) {
          groupSlots.values
            .filter { it.state == CallParticipantState.CONNECTING && it.cryptoSession != null && it.socket == null }
            .toList()
        }
        for (slot in candidates) {
          val cs = synchronized(sessionLock) { slot.cryptoSession } ?: continue
          val dec = cs.decryptFrame(firstPacket)
          if (dec != null && dec.frameType == CallFrameType.HELLO) {
            val bound = synchronized(sessionLock) {
              if (activeCallId == callId && !tearingDown.get() && slot.state == CallParticipantState.CONNECTING && slot.socket == null) {
                slot.socket = sock
                slot.output = sock.getOutputStream()
                slot.state = CallParticipantState.CONNECTED
                slot.connectTimeoutJob?.cancel()
                slot.connectTimeoutJob = null
                true
              } else {
                false
              }
            }
            if (bound) {
              matchedSlot = slot
              break
            }
          }
        }
        if (matchedSlot != null) break
        delay(200L)
      }
      val slot = matchedSlot
      if (slot == null) {
        runCatching { sock.close() }
        return
      }
      startGroupPeerLoops(callId, slot)
      ensureGroupHostMixerStarted(callId)
      refreshGroupUiRoster(callId, forceBroadcast = true)
      closeGroupServerIfNoRingingPeers(callId)
    } catch (_: Exception) {
      val s = matchedSlot
      if (s == null) {
        runCatching { sock.close() }
      } else {
        handleGroupSlotDisconnect(callId, s.pubFp, "disconnected")
      }
    }
  }

  private fun connectToPeerEndpointAsync(
    callId: String,
    ep: CallEndpointBox,
    mode: CallTransportMode,
    torMode: TorMode,
    proxyUrl: String,
    isDirectCaller: Boolean,
  ) {
    ioJob?.cancel()
    ioJob = scope.launch {
      val sendRef = lastSendSignal
      val targetFpSnapshot = activePeerFp
      val callKindSnapshot = activeCallKind
      try {
        val sock: Socket = if (mode == CallTransportMode.LAN_DIRECT) {
          val lanHost = ep.lanHost.orEmpty()
          require(CallNetworkUtils.isPrivateLanIpv4(lanHost, allowLoopback = true) && ep.port in 1..65535) {
            "Rejected non-LAN IP in LAN Direct call signal"
          }
          _callState.update { cur ->
            if (cur is CallUiState.Connecting && cur.callId == callId) {
              cur.copy(statusDetail = "Connecting over LAN ($lanHost:${ep.port})…")
            } else {
              cur
            }
          }
          Socket().apply {
            connect(InetSocketAddress(lanHost, ep.port), 12_000)
          }
        } else {
          val rawOnion = ep.onionHost?.trim()?.removeSuffix(".onion")?.lowercase(Locale.US).orEmpty()
          require(TorBridgeProtocol.isValidOnionServiceId(rawOnion) && ep.port in 1..65535) {
            "Invalid Tor .onion endpoint in call signal"
          }
          val proxyStr = when (torMode) {
            TorMode.BUILTIN -> (torRuntime.state.value as? TorState.Ready)?.proxyUrl ?: proxyUrl
            TorMode.EXTERNAL_PROXY -> proxyUrl
            TorMode.DIRECT -> throw IllegalStateException("Tor proxy required for .onion call")
          }
          val proxy = Socks5HttpClient.parseProxyUrl(proxyStr)
            ?: throw IllegalStateException("Invalid SOCKS5h proxy for call")
          val deadlineMs = System.currentTimeMillis() + CallRules.CALL_TOR_CONNECT_TIMEOUT_MS
          val res = CallRules.connectTorWithRetry(
            deadlineMs = deadlineMs,
            onAttempt = { attempt, _ ->
              _callState.update { cur ->
                if (cur is CallUiState.Connecting && cur.callId == callId) {
                  cur.copy(statusDetail = "Connecting over Tor (attempt $attempt/${CallRules.CALL_TOR_MAX_RETRY_ATTEMPTS})…")
                } else {
                  cur
                }
              }
            },
            dialFn = { _, remainingMs ->
              if (!isActive || activeCallId != callId || tearingDown.get()) {
                throw kotlinx.coroutines.CancellationException("Call cancelled")
              }
              Socks5HttpClient.openSocks5Socket(
                proxy = proxy,
                targetHost = "$rawOnion.onion",
                targetPort = ep.port,
                useTls = false,
                soTimeoutMs = remainingMs.coerceIn(1_000L, 25_000L).toInt(),
                connectTimeoutMs = remainingMs.coerceIn(1_000L, 12_000L).toInt(),
              )
            },
          )
          res.getOrThrow().first
        }
        val session = synchronized(sessionLock) {
          if (activeCallId != callId || tearingDown.get()) null else cryptoSession
        }
        if (session == null) {
          sock.close()
          return@launch
        }
        _callState.update { cur ->
          if (cur is CallUiState.Connecting && cur.callId == callId) {
            cur.copy(statusDetail = "Authenticating encrypted call…")
          } else {
            cur
          }
        }
        val out = sock.getOutputStream()
        // Authenticate socket immediately with encrypted HELLO frame so host can bind this peer securely.
        val hello = session.encryptFrame(CallFrameType.HELLO, ByteArray(0))
        CallNetworkUtils.writeFramedPacket(out, hello)

        val keepSocket = synchronized(sessionLock) {
          if (activeCallId != callId || tearingDown.get()) {
            false
          } else {
            peerSocket = sock
            peerOutput = out
            true
          }
        }
        if (!keepSocket) {
          sock.close()
          return@launch
        }
        tryStartDirectMediaLoopIfReady(callId)
      } catch (ce: kotlinx.coroutines.CancellationException) {
        throw ce
      } catch (e: Exception) {
        if (activeCallId == callId && !tearingDown.get()) {
          completedCallIds.add(callId)
          cleanupLocalResources()
          _callEventMessage.value = "Unable to connect call: ${e.message ?: "unreachable"}"
          if (sendRef != null) {
            withContext(kotlinx.coroutines.NonCancellable) {
              val meta = buildJsonObject {
                put("callId", JsonPrimitive(callId))
                put("callKind", JsonPrimitive(callKindSnapshot.wireValue))
                put("action", JsonPrimitive(if (callKindSnapshot == CallKind.GROUP) "leave" else "hangup"))
                if (targetFpSnapshot.isNotEmpty()) {
                  put("targetPubFp", JsonPrimitive(targetFpSnapshot))
                }
              }
              runCatching { sendRef("call_signal", "call failed", meta, CALL_OFFER_TTL_SEC) }
            }
          }
        }
      }
    }
  }

  private fun tryStartDirectMediaLoopIfReady(callId: String) {
    val sock: Socket
    val out: OutputStream
    val session: CallCryptoSession
    val peerAlias: String
    val peerFp: String
    val safety: String
    val peerVerified: Boolean
    val mode: CallTransportMode
    val callKind: CallKind
    synchronized(sessionLock) {
      if (mediaLoopStarted || tearingDown.get() || activeCallId != callId) return
      sock = peerSocket ?: return
      out = peerOutput ?: return
      session = cryptoSession ?: return
      mediaLoopStarted = true
      peerAlias = activePeerAlias
      peerFp = activePeerFp
      safety = activeSafetyNumber.ifBlank { ChainEngine.computePeerSafetyNumber(peerFp) }
      peerVerified = activePeerVerified
      mode = activeMode
      callKind = activeCallKind
    }
    cancelConnectTimeout()
    beginDirectMediaLoop(callId, sock, out, session, peerAlias, peerFp, safety, peerVerified, mode, callKind)
  }

  private fun beginDirectMediaLoop(
    callId: String,
    sock: Socket,
    out: OutputStream,
    session: CallCryptoSession,
    peerAlias: String,
    peerFp: String,
    safetyNumber: String,
    peerVerified: Boolean,
    mode: CallTransportMode,
    callKind: CallKind,
  ) {
    audioEngine.muted = false
    audioEngine.pttMode = false
    audioEngine.pttPressed = false
    val audioErr = audioEngine.start { adpcmBytes ->
      val frame = ByteArray(1 + adpcmBytes.size)
      frame[0] = CallFrameType.AUDIO
      System.arraycopy(adpcmBytes, 0, frame, 1, adpcmBytes.size)
      if (!txQueue.offer(frame)) {
        txQueue.poll()
        txQueue.offer(frame)
      }
    }
    if (audioErr != null) {
      val sendRef = lastSendSignal
      _callEventMessage.value = "Call audio failed: $audioErr"
      scope.launch { hangup(sendRef) }
      return
    }

    val svcLabel = if (callKind == CallKind.GROUP) "GROUP · ${mode.label}" else mode.label
    CallForegroundService.start(appContext, svcLabel)
    _callState.value = CallUiState.Active(
      callId = callId,
      peerAlias = peerAlias,
      peerPubFp = peerFp,
      safetyNumber = safetyNumber,
      peerVerified = peerVerified,
      mode = mode,
      connectedAtMs = System.currentTimeMillis(),
      callKind = callKind,
      isHost = false,
      pttMode = false,
    )

    txJob?.cancel()
    txJob = scope.launch {
      try {
        while (isActive && activeCallId == callId && !tearingDown.get()) {
          val item = txQueue.poll(1500, TimeUnit.MILLISECONDS)
          val wire = if (item == null) {
            session.encryptFrame(CallFrameType.KEEPALIVE, ByteArray(0))
          } else {
            val fType = item[0]
            val body = if (item.size > 1) item.copyOfRange(1, item.size) else ByteArray(0)
            session.encryptFrame(fType, body)
          }
          synchronized(directWriteLock) {
            CallNetworkUtils.writeFramedPacket(out, wire)
          }
          if (item != null && item[0] == CallFrameType.AUDIO) {
            _callState.update { cur ->
              if (cur is CallUiState.Active && cur.callId == callId) cur.copy(txFrames = cur.txFrames + 1L) else cur
            }
          }
        }
      } catch (_: Exception) {
        if (activeCallId == callId && !tearingDown.get()) {
          cleanupLocalResources()
          _callEventMessage.value = "Call disconnected"
        }
      }
    }

    rxJob?.cancel()
    rxJob = scope.launch {
      try {
        sock.soTimeout = 15_000
        val inp = sock.getInputStream()
        while (isActive && activeCallId == callId && !tearingDown.get()) {
          val packet = CallNetworkUtils.readFramedPacket(inp) ?: break
          val dec = session.decryptFrame(packet) ?: continue
          when (dec.frameType) {
            CallFrameType.AUDIO -> {
              audioEngine.playEncodedFrame(dec.payload)
              _callState.update { cur ->
                if (cur is CallUiState.Active && cur.callId == callId) cur.copy(rxFrames = cur.rxFrames + 1L) else cur
              }
            }
            CallFrameType.PTT_START -> {
              _callState.update { cur ->
                if (cur is CallUiState.Active && cur.callId == callId) cur.copy(peerTransmitting = true) else cur
              }
            }
            CallFrameType.PTT_END -> {
              _callState.update { cur ->
                if (cur is CallUiState.Active && cur.callId == callId) cur.copy(peerTransmitting = false) else cur
              }
            }
            CallFrameType.PARTICIPANTS -> {
              val roster = ParticipantRosterCodec.decode(dec.payload) ?: continue
              val otherTalking = roster.any { !it.pubFp.equals(activeMyPubFp, ignoreCase = true) && it.transmitting }
              _callState.update { cur ->
                if (cur is CallUiState.Active && cur.callId == callId) {
                  cur.copy(participants = roster, peerTransmitting = otherTalking)
                } else {
                  cur
                }
              }
            }
            CallFrameType.HANGUP -> {
              _callEventMessage.value = if (callKind == CallKind.GROUP) {
                "Group call ended by @$peerAlias"
              } else {
                "Call ended by @$peerAlias"
              }
              break
            }
            CallFrameType.HELLO, CallFrameType.KEEPALIVE -> Unit
          }
        }
      } catch (_: Exception) {
      } finally {
        if (activeCallId == callId && !tearingDown.get()) {
          cleanupLocalResources()
        }
      }
    }
  }

  private fun ensureGroupHostMixerStarted(callId: String) {
    val startNow: Boolean
    val mode: CallTransportMode
    val initialRoster: List<CallParticipantUi>
    synchronized(sessionLock) {
      if (mediaLoopStarted || tearingDown.get() || activeCallId != callId) return
      mediaLoopStarted = true
      startNow = true
      mode = activeMode
      initialRoster = buildHostRosterLocked()
    }
    if (!startNow) return

    audioEngine.muted = false
    audioEngine.pttMode = false
    audioEngine.pttPressed = false
    val audioErr = audioEngine.startRawPcmCapture { pcm ->
      if (!hostMicQueue.offer(pcm)) {
        hostMicQueue.poll()
        hostMicQueue.offer(pcm)
      }
    }
    if (audioErr != null) {
      val sendRef = lastSendSignal
      _callEventMessage.value = "Group call audio failed: $audioErr"
      scope.launch { hangup(sendRef) }
      return
    }

    CallForegroundService.start(appContext, "GROUP HOST · ${mode.label}")
    _callState.value = CallUiState.Active(
      callId = callId,
      peerAlias = activePeerAlias,
      peerPubFp = activeMyPubFp,
      safetyNumber = "",
      peerVerified = activePeerVerified,
      mode = mode,
      connectedAtMs = System.currentTimeMillis(),
      callKind = CallKind.GROUP,
      isHost = true,
      participants = initialRoster,
      pttMode = false,
    )

    mixerJob?.cancel()
    mixerJob = scope.launch {
      var lastRosterPushMs = 0L
      var lastRosterSig = ""
      var nextTickMs = System.currentTimeMillis()
      while (isActive && activeCallId == callId && !tearingDown.get()) {
        val nowMs = System.currentTimeMillis()
        val hostMic = hostMicQueue.poll() ?: ShortArray(CallAudioEngine.FRAME_SAMPLES)
        val hostRms = AudioMixer.computeRms(hostMic)
        if (!audioEngine.muted && (!audioEngine.pttMode || hostPttPressed) && hostRms >= AudioMixer.SPEAKING_RMS_THRESHOLD) {
          hostLastSpeakingAtMs = nowMs
        }

        val connectedSlots = synchronized(sessionLock) {
          groupSlots.values.filter { it.state == CallParticipantState.CONNECTED }.toList()
        }
        val remoteFrames = ArrayList<Pair<String, ShortArray>>(connectedSlots.size)
        for (slot in connectedSlots) {
          val frame = slot.rxPcmQueue.poll()
          if (frame != null) {
            remoteFrames.add(slot.pubFp to frame)
          }
        }

        // Play mix of all remote peers on host speaker (excludes host's own mic -> zero echo).
        if (remoteFrames.isNotEmpty()) {
          val localMix = AudioMixer.mixFrames(remoteFrames.map { it.second }, CallAudioEngine.FRAME_SAMPLES)
          audioEngine.playPcmFrame(localMix)
          _callState.update { cur ->
            if (cur is CallUiState.Active && cur.callId == callId) cur.copy(rxFrames = cur.rxFrames + 1L) else cur
          }
        }

        // Send personalized mix to each peer excluding that peer's own voice (zero echo).
        var sentAny = false
        for (recipient in connectedSlots) {
          val sources = ArrayList<ShortArray>(remoteFrames.size + 1)
          if (!audioEngine.muted && (!audioEngine.pttMode || hostPttPressed)) {
            sources.add(hostMic)
          }
          for ((fp, pcm) in remoteFrames) {
            if (fp != recipient.pubFp) {
              sources.add(pcm)
            }
          }
          if (sources.isNotEmpty()) {
            val mixed = AudioMixer.mixFrames(sources, CallAudioEngine.FRAME_SAMPLES)
            val adpcm = ImaAdpcmCodec.encode(mixed)
            if (adpcm.isNotEmpty()) {
              val wireBody = ByteArray(1 + adpcm.size)
              wireBody[0] = CallFrameType.AUDIO
              System.arraycopy(adpcm, 0, wireBody, 1, adpcm.size)
              if (!recipient.txQueue.offer(wireBody)) {
                recipient.txQueue.poll()
                recipient.txQueue.offer(wireBody)
              }
              sentAny = true
            }
          }
        }
        if (sentAny) {
          _callState.update { cur ->
            if (cur is CallUiState.Active && cur.callId == callId) cur.copy(txFrames = cur.txFrames + 1L) else cur
          }
        }

        // Throttle speaking-indicator roster updates cleanly.
        val roster = buildHostRosterSnapshot(nowMs)
        val sig = roster.joinToString("|") { "${it.pubFp.take(8)}:${it.state}:${it.transmitting}" }
        if (sig != lastRosterSig && nowMs - lastRosterPushMs >= ROSTER_MIN_PUSH_INTERVAL_MS) {
          lastRosterSig = sig
          lastRosterPushMs = nowMs
          refreshGroupUiRoster(callId, forceBroadcast = true, prebuilt = roster)
        }

        nextTickMs += MIXER_TICK_MS
        val sleepMs = nextTickMs - System.currentTimeMillis()
        if (sleepMs > 0L) {
          delay(sleepMs)
        } else {
          nextTickMs = System.currentTimeMillis()
        }
      }
    }
  }

  private fun startGroupPeerLoops(callId: String, slot: GroupPeerSlot) {
    val sock = slot.socket ?: return
    val out = slot.output ?: return
    val session = slot.cryptoSession ?: return

    slot.txJob?.cancel()
    slot.txJob = scope.launch {
      try {
        while (isActive && activeCallId == callId && !tearingDown.get() && slot.state == CallParticipantState.CONNECTED) {
          val item = slot.txQueue.poll(1500, TimeUnit.MILLISECONDS)
          val wire = if (item == null) {
            session.encryptFrame(CallFrameType.KEEPALIVE, ByteArray(0))
          } else {
            val fType = item[0]
            val body = if (item.size > 1) item.copyOfRange(1, item.size) else ByteArray(0)
            session.encryptFrame(fType, body)
          }
          synchronized(slot.writeLock) {
            CallNetworkUtils.writeFramedPacket(out, wire)
          }
        }
      } catch (_: Exception) {
        handleGroupSlotDisconnect(callId, slot.pubFp, "disconnected")
      }
    }

    slot.rxJob?.cancel()
    slot.rxJob = scope.launch {
      try {
        sock.soTimeout = 15_000
        val inp = sock.getInputStream()
        while (isActive && activeCallId == callId && !tearingDown.get() && slot.state == CallParticipantState.CONNECTED) {
          val packet = CallNetworkUtils.readFramedPacket(inp) ?: break
          val dec = session.decryptFrame(packet) ?: continue
          when (dec.frameType) {
            CallFrameType.AUDIO -> {
              if (dec.payload.size in 4..1024) {
                val pcm = ImaAdpcmCodec.decode(dec.payload)
                if (pcm.isNotEmpty()) {
                  if (AudioMixer.computeRms(pcm) >= AudioMixer.SPEAKING_RMS_THRESHOLD) {
                    slot.lastSpeakingAtMs = System.currentTimeMillis()
                  }
                  if (!slot.rxPcmQueue.offer(pcm)) {
                    slot.rxPcmQueue.poll()
                    slot.rxPcmQueue.offer(pcm)
                  }
                }
              }
            }
            CallFrameType.PTT_START -> slot.pttTransmitting = true
            CallFrameType.PTT_END -> slot.pttTransmitting = false
            CallFrameType.HANGUP -> {
              handleGroupSlotDisconnect(callId, slot.pubFp, "left the group call")
              return@launch
            }
            CallFrameType.HELLO, CallFrameType.KEEPALIVE, CallFrameType.PARTICIPANTS -> Unit
          }
        }
      } catch (_: Exception) {
      }
      handleGroupSlotDisconnect(callId, slot.pubFp, "disconnected")
    }
  }

  private fun buildHostRosterSnapshot(nowMs: Long = System.currentTimeMillis()): List<CallParticipantUi> =
    synchronized(sessionLock) { buildHostRosterLocked(nowMs) }

  private fun buildHostRosterLocked(nowMs: Long = System.currentTimeMillis()): List<CallParticipantUi> {
    val list = ArrayList<CallParticipantUi>(groupSlots.size + 1)
    list.add(
      CallParticipantUi(
        pubFp = activeMyPubFp,
        alias = activeMyAlias.ifBlank { "host" },
        safetyNumber = ChainEngine.computePeerSafetyNumber(activeMyPubFp),
        verified = true,
        state = CallParticipantState.CONNECTED,
        isHost = true,
        transmitting = !audioEngine.muted && if (audioEngine.pttMode) hostPttPressed else (nowMs - hostLastSpeakingAtMs < CallRules.SPEAKING_HANGOVER_MS),
      ),
    )
    for (s in groupSlots.values) {
      list.add(
        CallParticipantUi(
          pubFp = s.pubFp,
          alias = s.alias,
          safetyNumber = s.safetyNumber,
          verified = s.verified,
          state = s.state,
          isHost = false,
          transmitting = s.state == CallParticipantState.CONNECTED && (s.pttTransmitting || nowMs - s.lastSpeakingAtMs < CallRules.SPEAKING_HANGOVER_MS),
        ),
      )
    }
    return list
  }

  private fun refreshGroupUiRoster(
    callId: String,
    forceBroadcast: Boolean,
    prebuilt: List<CallParticipantUi>? = null,
  ) {
    val roster = prebuilt ?: buildHostRosterSnapshot()
    val anyPeerTransmitting = roster.any { !it.isHost && it.transmitting }
    _callState.update { cur ->
      when (cur) {
        is CallUiState.OutgoingRinging -> if (cur.callId == callId) cur.copy(participants = roster) else cur
        is CallUiState.Active -> if (cur.callId == callId) cur.copy(participants = roster, peerTransmitting = anyPeerTransmitting) else cur
        else -> cur
      }
    }
    if (forceBroadcast) {
      val encoded = ParticipantRosterCodec.encode(roster)
      val body = ByteArray(1 + encoded.size)
      body[0] = CallFrameType.PARTICIPANTS
      System.arraycopy(encoded, 0, body, 1, encoded.size)
      val targets = synchronized(sessionLock) {
        groupSlots.values.filter { it.state == CallParticipantState.CONNECTED }.toList()
      }
      for (t in targets) {
        if (!t.txQueue.offer(body)) {
          t.txQueue.poll()
          t.txQueue.offer(body)
        }
      }
    }
  }

  private suspend fun startCallOnionLocked(
    callId: String,
    localPort: Int,
    virtualPort: Int,
  ): OnionRendezvousState {
    val myGen = torOnionGen.incrementAndGet()
    return torOnionMutex.withLock {
      if (torOnionGen.get() != myGen || activeCallId != callId || tearingDown.get()) {
        return@withLock OnionRendezvousState.Error("Call cancelled")
      }
      val res = torRuntime.startCallOnionService(localPort, virtualPort)
      if (res is OnionRendezvousState.Active) {
        if (torOnionGen.get() != myGen || activeCallId != callId || tearingDown.get()) {
          runCatching { torRuntime.stopCallOnionService() }
          return@withLock OnionRendezvousState.Error("Call cancelled")
        }
        hasActiveCallOnion = true
      }
      res
    }
  }

  private fun cleanupLocalResources() {
    val sockToClose: Socket?
    val serverToClose: ServerSocket?
    val csToWipe: CallCryptoSession?
    val kpToWipe: X25519Keypair?
    val slotsToClose: List<GroupPeerSlot>
    val stopOnionGen: Long?
    synchronized(sessionLock) {
      if (!tearingDown.compareAndSet(false, true)) {
        if (_callState.value !is CallUiState.Idle) {
          _callState.value = CallUiState.Idle
        }
        return
      }
      ringTimeoutJob?.cancel()
      ringTimeoutJob = null
      connectTimeoutJob?.cancel()
      connectTimeoutJob = null
      ioJob?.cancel()
      ioJob = null
      txJob?.cancel()
      txJob = null
      rxJob?.cancel()
      rxJob = null
      mixerJob?.cancel()
      mixerJob = null
      txQueue.clear()
      hostMicQueue.clear()

      slotsToClose = groupSlots.values.toList()
      groupSlots.clear()

      sockToClose = peerSocket
      peerSocket = null
      peerOutput = null
      serverToClose = serverSocket
      serverSocket = null
      csToWipe = cryptoSession
      cryptoSession = null
      kpToWipe = myEphKeypair
      myEphKeypair = null
      lastSendSignal = null
      mediaLoopStarted = false
      hostLastSpeakingAtMs = 0L
      hostPttPressed = false

      stopOnionGen = if (hasActiveCallOnion) {
        hasActiveCallOnion = false
        torOnionGen.incrementAndGet()
      } else {
        torOnionGen.incrementAndGet()
        null
      }

      activeCallId = null
      activeCallKind = CallKind.DIRECT
      activeIsGroupHost = false
      activeConnectDeadlineMs = 0L
      activePeerFp = ""
      activePeerAlias = ""
      activePeerVerified = false
      activeSafetyNumber = ""
      _callState.value = CallUiState.Idle
    }

    audioEngine.stop()
    CallForegroundService.stop(appContext)
    for (slot in slotsToClose) {
      slot.closeResources()
    }
    try {
      sockToClose?.close()
    } catch (_: Exception) {
    }
    try {
      serverToClose?.close()
    } catch (_: Exception) {
    }
    if (stopOnionGen != null) {
      scope.launch {
        torOnionMutex.withLock {
          if (torOnionGen.get() == stopOnionGen) {
            torRuntime.stopCallOnionService()
          }
        }
      }
    }
    csToWipe?.wipe()
    kpToWipe?.wipe()
  }

  fun wipeAll() {
    handledSignalIds.clear()
    completedCallIds.clear()
    declineMuter.clear()
    _callEventMessage.value = null
    cleanupLocalResources()
  }
}
