package io.openbit.net

import android.content.Context
import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.X25519Keypair
import io.openbit.state.CallSignalEvent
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
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class CallSessionManager(
  context: Context,
  private val torRuntime: TorRuntime,
) {
  companion object {
    const val CALL_OFFER_TTL_SEC = 45
    const val CALL_OFFER_MAX_AGE_MS = 45_000L
    const val CALL_ONION_VIRTUAL_PORT = 8788
  }

  private val appContext = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val audioEngine = CallAudioEngine(appContext)
  private val sessionLock = Any()

  private val _callState = MutableStateFlow<CallUiState>(CallUiState.Idle)
  val callState: StateFlow<CallUiState> = _callState.asStateFlow()

  private val _callEventMessage = MutableStateFlow<String?>(null)
  val callEventMessage: StateFlow<String?> = _callEventMessage.asStateFlow()

  private val handledSignalIds = Collections.synchronizedSet(LinkedHashSet<String>())
  private val completedCallIds = Collections.synchronizedSet(LinkedHashSet<String>())

  @Volatile private var activeCallId: String? = null
  @Volatile private var activeMode: CallTransportMode = CallTransportMode.TOR_ONION
  @Volatile private var activePeerFp: String = ""
  @Volatile private var activePeerAlias: String = ""
  @Volatile private var activePeerVerified: Boolean = false
  @Volatile private var activeSafetyNumber: String = ""
  @Volatile private var mediaLoopStarted: Boolean = false
  private var myEphKeypair: X25519Keypair? = null
  private var cryptoSession: CallCryptoSession? = null
  private var lastSendSignal: (suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean)? = null

  private var serverSocket: ServerSocket? = null
  private var peerSocket: Socket? = null
  private var peerOutput: OutputStream? = null
  private val txQueue = LinkedBlockingQueue<ByteArray>(64)

  private var ringTimeoutJob: Job? = null
  private var ioJob: Job? = null
  private var txJob: Job? = null
  private var rxJob: Job? = null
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
    verifiedPeers: Set<String>,
    myPubFp: String,
    torMode: TorMode,
    proxyUrl: String,
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ) {
    if (_callState.value !is CallUiState.Idle) {
      _callEventMessage.value = "A call is already in progress"
      return
    }
    if (mode == CallTransportMode.TOR_ONION && torMode == TorMode.DIRECT) {
      _callEventMessage.value = "Tor is off — enable Tor for .onion calls or choose LAN Direct"
      return
    }

    tearingDown.set(false)
    mediaLoopStarted = false
    val callId = CryptoEngine.randomHex(16)
    val kp = CryptoEngine.generateX25519Keypair()
    synchronized(sessionLock) {
      activeCallId = callId
      activeMode = mode
      activePeerFp = targetPeerFp?.lowercase(Locale.US).orEmpty()
      activePeerAlias = targetAlias.ifBlank { "room peer" }
      activePeerVerified = activePeerFp.isNotEmpty() && verifiedPeers.contains(activePeerFp)
      activeSafetyNumber = ""
      myEphKeypair = kp
      lastSendSignal = sendSignal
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
          return
        }
        val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("0.0.0.0")) }
        serverSocket = ss
        hostedLanIp = lanIp
        hostedPort = ss.localPort
      } else if (torMode == TorMode.BUILTIN) {
        val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) }
        serverSocket = ss
        val onion = torRuntime.startCallOnionService(ss.localPort, CALL_ONION_VIRTUAL_PORT)
        if (onion is OnionRendezvousState.Active) {
          hostedOnionId = onion.serviceId
          hostedPort = CALL_ONION_VIRTUAL_PORT
        } else {
          val msg = (onion as? OnionRendezvousState.Error)?.message ?: "Tor .onion call setup failed"
          cleanupLocalResources()
          _callEventMessage.value = msg
          return
        }
      } else {
        // External Tor proxy (Orbot): caller cannot run ADD_ONION; callee with Built-in Tor can host on accept.
        if (Socks5HttpClient.parseProxyUrl(proxyUrl) == null) {
          cleanupLocalResources()
          _callEventMessage.value = "SOCKS5h proxy required for Tor call"
          return
        }
      }

      val safety = activePeerFp.takeIf { it.length == 64 }?.let {
        io.openbit.state.ChainEngine.computePeerSafetyNumber(it)
      }
      _callState.value = CallUiState.OutgoingRinging(
        callId = callId,
        peerAlias = activePeerAlias,
        peerPubFp = activePeerFp.ifEmpty { null },
        safetyNumber = safety,
        peerVerified = activePeerVerified,
        mode = mode,
        startedAtMs = System.currentTimeMillis(),
      )

      val meta = buildJsonObject {
        put("callId", JsonPrimitive(callId))
        put("action", JsonPrimitive("offer"))
        put("mode", JsonPrimitive(mode.wireValue))
        put("epk", JsonPrimitive(kp.pubB64))
        if (activePeerFp.isNotEmpty()) put("targetPubFp", JsonPrimitive(activePeerFp))
        if (hostedOnionId != null) put("onionHost", JsonPrimitive(hostedOnionId))
        if (hostedLanIp != null) put("lanHost", JsonPrimitive(hostedLanIp))
        if (hostedPort > 0) put("port", JsonPrimitive(hostedPort))
      }
      val ok = sendSignal("call_signal", "encrypted call offer", meta, CALL_OFFER_TTL_SEC)
      if (!ok) {
        cleanupLocalResources()
        _callEventMessage.value = "Failed to send encrypted call offer"
        return
      }

      if (serverSocket != null) {
        acceptIncomingPeerSocketAsync(callId)
      }

      ringTimeoutJob?.cancel()
      ringTimeoutJob = scope.launch {
        delay(CALL_OFFER_MAX_AGE_MS)
        if (activeCallId == callId && _callState.value is CallUiState.OutgoingRinging) {
          _callEventMessage.value = "No answer from $activePeerAlias"
          hangup(sendSignal)
        }
      }
    } catch (e: Exception) {
      cleanupLocalResources()
      _callEventMessage.value = "Call failed: ${e.message ?: "error"}"
    }
  }

  fun onSignalsObserved(
    signals: List<CallSignalEvent>,
    myPubFp: String,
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
      if (!sig.targetPubFp.isNullOrEmpty() && !sig.targetPubFp.equals(selfFp, ignoreCase = true)) continue

      when (sig.action) {
        "offer" -> {
          if (sig.createdAtMs > 0L && nowMs - sig.createdAtMs > CALL_OFFER_MAX_AGE_MS) continue
          if (completedCallIds.contains(sig.callId)) continue
          if (_callState.value !is CallUiState.Idle) continue
          if (sig.ephemeralX25519Pub.isBlank()) continue

          tearingDown.set(false)
          val mode = CallTransportMode.fromWire(sig.callMode)
          val peerVerified = verifiedPeers.contains(sig.senderPubFp.lowercase(Locale.US))
          _callState.value = CallUiState.IncomingRinging(
            offer = sig,
            mode = mode,
            peerVerified = peerVerified,
          )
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
          val cur = _callState.value
          if (cur is CallUiState.OutgoingRinging && cur.callId == sig.callId) {
            if (sig.ephemeralX25519Pub.isBlank()) continue
            if (activePeerFp.isNotEmpty() && !activePeerFp.equals(sig.senderPubFp, ignoreCase = true)) continue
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
            )

            if (needsClientConnect) {
              // Callee hosted the rendezvous socket
              connectToPeerEndpointAsync(sig, activeMode, torMode, proxyUrl)
            } else {
              // ServerSocket already listening; if socket already arrived, start engine now
              tryStartMediaLoopIfReady(sig.callId)
            }
          }
        }
        "reject", "hangup" -> {
          val cur = _callState.value
          val matchesCur = when (cur) {
            is CallUiState.OutgoingRinging -> cur.callId == sig.callId
            is CallUiState.IncomingRinging -> cur.offer.callId == sig.callId
            is CallUiState.Connecting -> cur.callId == sig.callId
            is CallUiState.Active -> cur.callId == sig.callId
            CallUiState.Idle -> false
          }
          if (matchesCur) {
            completedCallIds.add(sig.callId)
            cleanupLocalResources()
            _callEventMessage.value = if (sig.action == "reject") {
              "${sig.senderAlias} declined the call"
            } else {
              "Call ended by ${sig.senderAlias}"
            }
          }
        }
      }
    }
  }

  suspend fun acceptIncomingCall(
    roomFp: String,
    myPubFp: String,
    torMode: TorMode,
    proxyUrl: String,
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ) {
    val cur = _callState.value as? CallUiState.IncomingRinging ?: return
    val offer = cur.offer
    val mode = cur.mode
    if (mode == CallTransportMode.TOR_ONION && torMode == TorMode.DIRECT) {
      _callEventMessage.value = "Tor is off — enable Tor before accepting a .onion call"
      return
    }
    ringTimeoutJob?.cancel()
    tearingDown.set(false)
    mediaLoopStarted = false

    val kp = CryptoEngine.generateX25519Keypair()
    val callerFp = offer.senderPubFp.lowercase(Locale.US)
    val session = try {
      CallCryptoSession.establish(
        myEphemeralPriv = kp.privBytes,
        peerEphemeralPubB64 = offer.ephemeralX25519Pub,
        roomFp = roomFp,
        callIdHex = offer.callId,
        callerPubFp = callerFp,
        calleePubFp = myPubFp.lowercase(Locale.US),
        isCaller = false,
      )
    } catch (_: Exception) {
      kp.wipe()
      cleanupLocalResources()
      _callEventMessage.value = "Call key agreement failed"
      return
    }

    synchronized(sessionLock) {
      activeCallId = offer.callId
      activeMode = mode
      activePeerFp = callerFp
      activePeerAlias = offer.senderAlias
      activePeerVerified = cur.peerVerified
      activeSafetyNumber = offer.safetyNumber
      myEphKeypair = kp
      lastSendSignal = sendSignal
      cryptoSession?.wipe()
      cryptoSession = session
    }

    _callState.value = CallUiState.Connecting(
      callId = offer.callId,
      peerAlias = activePeerAlias,
      peerPubFp = activePeerFp,
      safetyNumber = offer.safetyNumber,
      peerVerified = activePeerVerified,
      mode = mode,
    )

    var hostedOnionId: String? = null
    var hostedPort = 0
    val callerHasEndpoint = (!offer.onionHost.isNullOrBlank() || !offer.lanHost.isNullOrBlank()) && offer.port in 1..65535
    if (!callerHasEndpoint && mode == CallTransportMode.TOR_ONION && torMode == TorMode.BUILTIN) {
      val ss = withContext(Dispatchers.IO) { ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")) }
      synchronized(sessionLock) { serverSocket = ss }
      val onion = torRuntime.startCallOnionService(ss.localPort, CALL_ONION_VIRTUAL_PORT)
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
      put("action", JsonPrimitive("accept"))
      put("mode", JsonPrimitive(mode.wireValue))
      put("epk", JsonPrimitive(kp.pubB64))
      put("targetPubFp", JsonPrimitive(activePeerFp))
      if (hostedOnionId != null) put("onionHost", JsonPrimitive(hostedOnionId))
      if (hostedPort > 0) put("port", JsonPrimitive(hostedPort))
    }
    val sent = sendSignal("call_signal", "call accepted", meta, CALL_OFFER_TTL_SEC)
    if (!sent) {
      cleanupLocalResources()
      _callEventMessage.value = "Failed to send call accept"
      return
    }

    val hasServer = synchronized(sessionLock) { serverSocket != null }
    if (hasServer) {
      acceptIncomingPeerSocketAsync(offer.callId)
    } else {
      connectToPeerEndpointAsync(offer, mode, torMode, proxyUrl)
    }
  }

  suspend fun rejectIncomingCall(
    sendSignal: suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean,
  ) {
    val cur = _callState.value as? CallUiState.IncomingRinging ?: return
    val callId = cur.offer.callId
    completedCallIds.add(callId)
    val meta = buildJsonObject {
      put("callId", JsonPrimitive(callId))
      put("action", JsonPrimitive("reject"))
      put("targetPubFp", JsonPrimitive(cur.offer.senderPubFp))
    }
    cleanupLocalResources()
    sendSignal("call_signal", "call declined", meta, CALL_OFFER_TTL_SEC)
  }

  suspend fun hangup(
    sendSignal: (suspend (kind: String, text: String, meta: JsonObject, ttl: Int) -> Boolean)?,
  ) {
    val callId = activeCallId ?: (_callState.value as? CallUiState.IncomingRinging)?.offer?.callId
    val targetFp = activePeerFp
    val effectiveSend = sendSignal ?: lastSendSignal
    try {
      val (cs, out) = synchronized(sessionLock) { cryptoSession to peerOutput }
      if (cs != null && out != null) {
        runCatching {
          val pkt = cs.encryptFrame(CallFrameType.HANGUP, ByteArray(0))
          CallNetworkUtils.writeFramedPacket(out, pkt)
        }
      }
    } catch (_: Exception) {
    }
    cleanupLocalResources()
    if (callId != null) {
      completedCallIds.add(callId)
      if (effectiveSend != null) {
        val meta = buildJsonObject {
          put("callId", JsonPrimitive(callId))
          put("action", JsonPrimitive("hangup"))
          if (targetFp.isNotEmpty()) put("targetPubFp", JsonPrimitive(targetFp))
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
    txQueue.offer(if (pressed) byteArrayOf(CallFrameType.PTT_START) else byteArrayOf(CallFrameType.PTT_END))
  }

  private fun acceptIncomingPeerSocketAsync(callId: String) {
    val ss = synchronized(sessionLock) { serverSocket } ?: return
    ioJob?.cancel()
    ioJob = scope.launch {
      try {
        ss.soTimeout = 45_000
        val sock = ss.accept()
        val keepSocket = synchronized(sessionLock) {
          if (activeCallId != callId || tearingDown.get()) {
            false
          } else {
            peerSocket = sock
            peerOutput = sock.getOutputStream()
            true
          }
        }
        if (!keepSocket) {
          sock.close()
          return@launch
        }
        tryStartMediaLoopIfReady(callId)
      } catch (e: Exception) {
        if (activeCallId == callId && !tearingDown.get()) {
          cleanupLocalResources()
          _callEventMessage.value = "Call connection closed: ${e.message ?: "timeout"}"
        }
      }
    }
  }

  private fun connectToPeerEndpointAsync(
    sig: CallSignalEvent,
    mode: CallTransportMode,
    torMode: TorMode,
    proxyUrl: String,
  ) {
    ioJob?.cancel()
    ioJob = scope.launch {
      try {
        val sock: Socket = if (mode == CallTransportMode.LAN_DIRECT) {
          val lanHost = sig.lanHost.orEmpty()
          require(CallNetworkUtils.isPrivateLanIpv4(lanHost, allowLoopback = true) && sig.port in 1..65535) {
            "Rejected non-LAN IP in LAN Direct call signal"
          }
          Socket().apply {
            connect(InetSocketAddress(lanHost, sig.port), 12_000)
          }
        } else {
          val rawOnion = sig.onionHost?.trim()?.removeSuffix(".onion")?.lowercase(Locale.US).orEmpty()
          require(TorBridgeProtocol.isValidOnionServiceId(rawOnion) && sig.port in 1..65535) {
            "Invalid Tor .onion endpoint in call signal"
          }
          val proxyStr = when (torMode) {
            TorMode.BUILTIN -> (torRuntime.state.value as? TorState.Ready)?.proxyUrl ?: proxyUrl
            TorMode.EXTERNAL_PROXY -> proxyUrl
            TorMode.DIRECT -> throw IllegalStateException("Tor proxy required for .onion call")
          }
          val proxy = Socks5HttpClient.parseProxyUrl(proxyStr)
            ?: throw IllegalStateException("Invalid SOCKS5h proxy for call")
          Socks5HttpClient.openSocks5Socket(
            proxy = proxy,
            targetHost = "$rawOnion.onion",
            targetPort = sig.port,
            useTls = false,
            soTimeoutMs = 45_000,
          )
        }
        val keepSocket = synchronized(sessionLock) {
          if (activeCallId != sig.callId || tearingDown.get()) {
            false
          } else {
            peerSocket = sock
            peerOutput = sock.getOutputStream()
            if (activeSafetyNumber.isEmpty()) activeSafetyNumber = sig.safetyNumber
            true
          }
        }
        if (!keepSocket) {
          sock.close()
          return@launch
        }
        tryStartMediaLoopIfReady(sig.callId)
      } catch (e: Exception) {
        if (activeCallId == sig.callId && !tearingDown.get()) {
          cleanupLocalResources()
          _callEventMessage.value = "Unable to connect call: ${e.message ?: "unreachable"}"
        }
      }
    }
  }

  private fun tryStartMediaLoopIfReady(callId: String) {
    val sock: Socket
    val out: OutputStream
    val session: CallCryptoSession
    val peerAlias: String
    val peerFp: String
    val safety: String
    val peerVerified: Boolean
    val mode: CallTransportMode
    synchronized(sessionLock) {
      if (mediaLoopStarted || tearingDown.get() || activeCallId != callId) return
      sock = peerSocket ?: return
      out = peerOutput ?: return
      session = cryptoSession ?: return
      mediaLoopStarted = true
      peerAlias = activePeerAlias
      peerFp = activePeerFp
      safety = activeSafetyNumber.ifBlank { io.openbit.state.ChainEngine.computePeerSafetyNumber(peerFp) }
      peerVerified = activePeerVerified
      mode = activeMode
    }
    beginActiveMediaLoop(callId, sock, out, session, peerAlias, peerFp, safety, peerVerified, mode)
  }

  private fun beginActiveMediaLoop(
    callId: String,
    sock: Socket,
    out: OutputStream,
    session: CallCryptoSession,
    peerAlias: String,
    peerFp: String,
    safetyNumber: String,
    peerVerified: Boolean,
    mode: CallTransportMode,
  ) {
    CallForegroundService.start(appContext, mode.label)
    _callState.value = CallUiState.Active(
      callId = callId,
      peerAlias = peerAlias,
      peerPubFp = peerFp,
      safetyNumber = safetyNumber,
      peerVerified = peerVerified,
      mode = mode,
      connectedAtMs = System.currentTimeMillis(),
      pttMode = false,
    )

    audioEngine.muted = false
    audioEngine.pttMode = false
    audioEngine.pttPressed = false
    audioEngine.start { adpcmBytes ->
      val frame = ByteArray(1 + adpcmBytes.size)
      frame[0] = CallFrameType.AUDIO
      System.arraycopy(adpcmBytes, 0, frame, 1, adpcmBytes.size)
      if (!txQueue.offer(frame)) {
        txQueue.poll()
        txQueue.offer(frame)
      }
    }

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
          CallNetworkUtils.writeFramedPacket(out, wire)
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
            CallFrameType.HANGUP -> {
              _callEventMessage.value = "Call ended by $peerAlias"
              break
            }
            CallFrameType.KEEPALIVE -> Unit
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

  private fun cleanupLocalResources() {
    val sockToClose: Socket?
    val serverToClose: ServerSocket?
    val csToWipe: CallCryptoSession?
    val kpToWipe: X25519Keypair?
    synchronized(sessionLock) {
      if (!tearingDown.compareAndSet(false, true)) {
        if (_callState.value !is CallUiState.Idle) {
          _callState.value = CallUiState.Idle
        }
        return
      }
      ringTimeoutJob?.cancel()
      ringTimeoutJob = null
      ioJob?.cancel()
      ioJob = null
      txJob?.cancel()
      txJob = null
      rxJob?.cancel()
      rxJob = null
      txQueue.clear()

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

      activeCallId = null
      activePeerFp = ""
      activePeerAlias = ""
      activePeerVerified = false
      activeSafetyNumber = ""
      _callState.value = CallUiState.Idle
    }

    audioEngine.stop()
    CallForegroundService.stop(appContext)
    try {
      sockToClose?.close()
    } catch (_: Exception) {
    }
    try {
      serverToClose?.close()
    } catch (_: Exception) {
    }
    scope.launch {
      torRuntime.stopCallOnionService()
    }
    csToWipe?.wipe()
    kpToWipe?.wipe()
  }

  fun wipeAll() {
    handledSignalIds.clear()
    completedCallIds.clear()
    _callEventMessage.value = null
    cleanupLocalResources()
  }
}
