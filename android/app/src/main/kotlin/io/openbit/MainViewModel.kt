package io.openbit

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.DEFAULT_MIN_CONFIRMATIONS
import io.openbit.btc.NwcClient
import io.openbit.btc.NwcConfig
import io.openbit.btc.ParsedCommand
import io.openbit.btc.SettlementState
import io.openbit.btc.WalletVault
import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.IdentityKeys
import io.openbit.crypto.RoomBundle
import io.openbit.media.MediaAssembler
import io.openbit.media.MediaProcessor
import io.openbit.media.MediaTempCache
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.PreparedMediaUpload
import io.openbit.media.VoiceAudioManager
import io.openbit.media.VoicePlaybackUiState
import io.openbit.media.VoiceRecordingUiState
import io.openbit.net.BleActivationDecision
import io.openbit.net.BleAssembledBlock
import io.openbit.net.BleMeshStatus
import io.openbit.net.BleMeshTransport
import io.openbit.net.CallSessionManager
import io.openbit.net.CallTransportMode
import io.openbit.net.CallUiState
import io.openbit.net.EmbeddedTorManager
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.NostrWrappedBlock
import io.openbit.net.OnionRendezvousServer
import io.openbit.net.OnionRendezvousState
import io.openbit.net.RawBlock
import io.openbit.net.RoomInfo
import io.openbit.net.TorBridgeConfig
import io.openbit.net.TorBridgeMode
import io.openbit.net.TorMode
import io.openbit.net.TorRuntime
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.net.TransportClient
import io.openbit.state.ChainEngine
import io.openbit.state.ClientRateLimiter
import io.openbit.state.DagLedger
import io.openbit.state.DagNode
import io.openbit.state.DecodedBlock
import io.openbit.state.FoldedChainState
import io.openbit.state.GraceKey
import io.openbit.state.PayloadV2
import io.openbit.state.PayloadV4
import io.openbit.state.RateLimitResult
import io.openbit.state.SettlementEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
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
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.util.Locale

enum class ChatStyle(val prefValue: String) {
  BUBBLES("bubbles"),
  TERMINAL("terminal");

  companion object {
    fun fromPref(raw: String?): ChatStyle =
      entries.firstOrNull { it.prefValue == raw } ?: BUBBLES
  }
}

data class TransportSettings(
  val relayUrl: String = "",
  val torMode: TorMode = TorMode.BUILTIN,
  val proxyUrl: String = TransportClient.DEFAULT_TOR_PROXY,
  val allowLegacyV2: Boolean = false,
  val showInvalid: Boolean = false,
  val allowUnverifiedPay: Boolean = false,
  val backend: TransportBackend = TransportBackend.NOSTR_MESH,
  val nostrRelays: List<String> = NostrMeshProtocol.DEFAULT_NOSTR_RELAYS,
  val chatStyle: ChatStyle = ChatStyle.BUBBLES,
  val bleMeshEnabled: Boolean = false,
  val torBridgeMode: TorBridgeMode = TorBridgeMode.OFF,
  val torBridgeLines: List<String> = emptyList(),
  val torPtPath: String = "",
  val esploraMirrors: List<String> = TransportClient.DEFAULT_ESPLORA_MIRRORS,
  val electrumUrl: String = "",
  val btcRpcUrl: String = "",
) {
  val torEnabled: Boolean get() = torMode != TorMode.DIRECT
  val effectiveBackend: TransportBackend
    get() = if (relayUrl.trim().isNotEmpty()) TransportBackend.RELAY else backend
  val torBridgeConfig: TorBridgeConfig
    get() = TorBridgeConfig(torBridgeMode, torBridgeLines, torPtPath)
}

data class VaultSession(
  val room: RoomInfo,
  val bundle: RoomBundle,
  val identity: IdentityKeys,
  val alias: String,
  val transport: TransportClient,
)

data class NoticeBanner(
  val text: String,
  val isError: Boolean = false,
)

data class GatePromptState(
  val phrase: String,
  val label: String,
  val nick: String = "",
  val isNewChannel: Boolean = true,
  val lockedSeconds: Int = 0,
  val gateSupported: Boolean = true,
  val kdfVersion: Int = 3,
  val kdfSalt: String? = null,
  val shareableSecret: String? = null,
  val submitting: Boolean = false,
  val error: String? = null,
)

data class NwcUiState(
  val connected: Boolean = false,
  val lud16: String? = null,
  val walletPubkey: String? = null,
  val balanceSats: Long? = null,
  val loading: Boolean = false,
  val payingBlockHeight: Long? = null,
  val error: String? = null,
)

data class DecryptedMediaBlob(
  val mediaId: String,
  val plainSha256: String,
  val bytes: ByteArray,
) {
  override fun equals(other: Any?): Boolean =
    other is DecryptedMediaBlob && mediaId == other.mediaId && plainSha256 == other.plainSha256

  override fun hashCode(): Int = 31 * mediaId.hashCode() + plainSha256.hashCode()
}

data class MainUiState(
  val onboardingDone: Boolean = false,
  val unlocked: Boolean = false,
  val dialDigits: String = "",
  val connecting: Boolean = false,
  val dialStatus: String? = null,
  val gatePrompt: GatePromptState? = null,
  val transportSettings: TransportSettings = TransportSettings(),
  val torState: TorState = TorState.Stopped,
  val roomLabel: String = "",
  val shareRoomSecret: String? = null,
  val fingerprint: String = "",
  val epoch: Int = 0,
  val alias: String = "",
  val pubFp: String = "",
  val modeLabel: String = "nostr+tor",
  val nostrHealthyRelays: Int = 0,
  val nostrTotalRelays: Int = NostrMeshProtocol.DEFAULT_NOSTR_RELAYS.size,
  val totalHeight: Long = 0,
  val folded: FoldedChainState = ChainEngine.foldBlocks(emptyList()),
  val btcUsd: Double? = null,
  val nwc: NwcUiState = NwcUiState(),
  val notice: NoticeBanner? = null,
  val sending: Boolean = false,
  val paySheetInitialTab: String? = null,
  val defaultTtlSeconds: Int? = 300,
  val autoRekeyEvery: Int = 20,
  val bleStatus: BleMeshStatus = BleMeshStatus.Disabled,
  val blePermissionPromptNonce: Int = 0,
  val bleEnablePromptNonce: Int = 0,
  val bleFeedback: NoticeBanner? = null,
  val bleNeedsAppSettings: Boolean = false,
  val bleNeedsLocationSettings: Boolean = false,
  val onionRendezvousState: OnionRendezvousState = OnionRendezvousState.Idle,
  val decryptedMedia: Map<String, DecryptedMediaBlob> = emptyMap(),
  val mediaUploadProgress: Pair<Int, Int>? = null,
  val voiceRecording: VoiceRecordingUiState = VoiceRecordingUiState(),
  val voicePlayback: VoicePlaybackUiState = VoicePlaybackUiState(),
  val callState: CallUiState = CallUiState.Idle,
)

class MainViewModel internal constructor(
  application: Application,
  private val torRuntime: TorRuntime,
) : AndroidViewModel(application) {
  constructor(application: Application) : this(application, EmbeddedTorManager(application))

  private val prefs = application.getSharedPreferences("openbit_transport", Context.MODE_PRIVATE)
  private val json = Json {
    encodeDefaults = true
    explicitNulls = false
    ignoreUnknownKeys = true
  }

  private fun loadInitialTransportSettings(): TransportSettings {
    val savedRelay = prefs.getString("relayUrl", "").orEmpty()
    val savedProxy = prefs.getString("proxyUrl", TransportClient.DEFAULT_TOR_PROXY)
      .orEmpty().ifBlank { TransportClient.DEFAULT_TOR_PROXY }
    val savedModeRaw = prefs.getString("torMode", null)
    val resolvedMode = when {
      savedModeRaw != null -> TorMode.fromPref(savedModeRaw)
      prefs.contains("torEnabled") &&
        prefs.getBoolean("torEnabled", false) &&
        savedProxy != TransportClient.DEFAULT_TOR_PROXY -> TorMode.EXTERNAL_PROXY
      else -> TorMode.BUILTIN
    }
    val savedRelaysRaw = prefs.getString("nostrRelays", null)
    val parsedRelays = savedRelaysRaw
      ?.split("\n")
      ?.map { it.trim() }
      ?.filter { it.isNotEmpty() }
      ?.takeIf { it.isNotEmpty() }
      ?: NostrMeshProtocol.DEFAULT_NOSTR_RELAYS
    val savedBackend = TransportBackend.fromPref(prefs.getString("backend", null))
    val savedChatStyle = ChatStyle.fromPref(prefs.getString("chatStyle", null))
    val savedBridgeMode = TorBridgeMode.fromPref(prefs.getString("torBridgeMode", null))
    val savedBridgeLines = prefs.getString("torBridgeLines", "")
      .orEmpty()
      .split("\n")
      .map { it.trim() }
      .filter { it.isNotEmpty() }
    val savedEsplora = prefs.getString("esploraMirrors", null)
      ?.split("\n")
      ?.map { it.trim() }
      ?.filter { it.isNotEmpty() }
      ?.takeIf { it.isNotEmpty() }
      ?: TransportClient.DEFAULT_ESPLORA_MIRRORS
    return TransportSettings(
      relayUrl = savedRelay,
      torMode = resolvedMode,
      proxyUrl = savedProxy,
      allowLegacyV2 = prefs.getBoolean("allowLegacyV2", false),
      showInvalid = prefs.getBoolean("showInvalid", false),
      allowUnverifiedPay = prefs.getBoolean("allowUnverifiedPay", false),
      backend = savedBackend,
      nostrRelays = parsedRelays,
      chatStyle = savedChatStyle,
      bleMeshEnabled = prefs.getBoolean("bleMeshEnabled", false),
      torBridgeMode = savedBridgeMode,
      torBridgeLines = savedBridgeLines,
      torPtPath = prefs.getString("torPtPath", "").orEmpty(),
      esploraMirrors = savedEsplora,
      electrumUrl = prefs.getString("electrumUrl", "").orEmpty(),
      btcRpcUrl = prefs.getString("btcRpcUrl", "").orEmpty(),
    )
  }

  private val _uiState = MutableStateFlow(
    MainUiState(
      onboardingDone = prefs.getBoolean("onboardingDone", false),
      transportSettings = loadInitialTransportSettings(),
    ),
  )
  val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

  private var session: VaultSession? = null
  private var nwcConfig: NwcConfig? = null
  private var graceKey: GraceKey? = null
  private val priorEpochKeys = LinkedHashMap<Int, GraceKey>()
  private val seenSenderSeq = HashSet<String>()
  private val verifiedPeers = HashSet<String>()
  private val decodedHistory = ArrayList<DecodedBlock>()
  private val seenIds = HashSet<String>()
  private val failedDecryptEpoch = LinkedHashMap<String, Int>()
  private val localVerifications = LinkedHashMap<String, SettlementEntry>()
  private var lastHeight = 0L
  private var nostrSinceSec = 0L
  private var nostrHeightCounter = 0L
  private val nostrAssignedHeights = LinkedHashMap<String, Long>()
  private var expectedPrevHash: String? = null
  private var expectedNextHeight = 1L
  private var localBrokenAt: Long? = null
  private var forgedSigCount = 0
  private var sentSinceRekey = 0
  private var rekeyInFlight = false
  private var userSetExplicitTtl = false
  private val rateLimiter = ClientRateLimiter()
  private val dagLedger = DagLedger()
  private val requestedDagParents = LinkedHashMap<String, Long>()
  private val respondedDagRequests = HashSet<String>()
  private var backgroundedAtMs: Long? = null
  private var pollJob: Job? = null
  private var ttlJob: Job? = null
  private val syncMutex = Mutex()
  private var onionRendezvousServer: OnionRendezvousServer? = null
  private val bleMeshTransport = BleMeshTransport(application) { assembled ->
    handleBleAssembledBlock(assembled)
  }
  private val mediaTempCache = MediaTempCache(application.cacheDir)
  private val voiceAudioManager = VoiceAudioManager(application, mediaTempCache)
  private val callSessionManager = CallSessionManager(application, torRuntime)
  private var pendingCameraFile: java.io.File? = null
  private val decryptedMediaCache = LinkedHashMap<String, DecryptedMediaBlob>()
  private val mediaDecryptLock = Any()

  companion object {
    private val PERSISTENT_KINDS = setOf("rekey", "wallet", "pay", "split", "settle", "vote", "rsvp", "ack", "dag_sync")
    private const val BACKGROUND_AUTO_LOCK_MS = 30_000L
    private const val TOR_BOOTSTRAP_TIMEOUT_MS = 45_000L
  }

  init {
    mediaTempCache.wipeAll()
    viewModelScope.launch {
      torRuntime.state.collect { st ->
        _uiState.update { it.copy(torState = st) }
      }
    }
    viewModelScope.launch {
      torRuntime.onionState.collect { st ->
        _uiState.update { it.copy(onionRendezvousState = st) }
      }
    }
    viewModelScope.launch {
      bleMeshTransport.status.collect { st ->
        _uiState.update { it.copy(bleStatus = st) }
      }
    }
    viewModelScope.launch {
      voiceAudioManager.recordingState.collect { rec ->
        _uiState.update { it.copy(voiceRecording = rec) }
      }
    }
    viewModelScope.launch {
      voiceAudioManager.playbackState.collect { pb ->
        _uiState.update { it.copy(voicePlayback = pb) }
      }
    }
    viewModelScope.launch {
      callSessionManager.callState.collect { cs ->
        _uiState.update { it.copy(callState = cs) }
      }
    }
    viewModelScope.launch {
      callSessionManager.callEventMessage.collect { msg ->
        if (!msg.isNullOrEmpty()) {
          callSessionManager.clearEventMessage()
          _uiState.update { it.copy(notice = NoticeBanner(msg)) }
        }
      }
    }
    val initialSettings = _uiState.value.transportSettings
    if (initialSettings.torMode == TorMode.BUILTIN) {
      if (initialSettings.torBridgeMode != TorBridgeMode.OFF) {
        torRuntime.configureBridges(initialSettings.torBridgeConfig)
      }
      torRuntime.start()
    }
    refreshBlePrerequisiteStatus()
  }

  private fun isLoopbackRelay(relayUrl: String): Boolean {
    val clean = relayUrl.trim()
    if (clean.isEmpty()) return false
    return try {
      TransportClient.isLoopbackHost(java.net.URI(clean).host.orEmpty())
    } catch (_: Exception) {
      false
    }
  }

  private suspend fun resolveActiveProxy(
    settings: TransportSettings = _uiState.value.transportSettings,
    onWaiting: ((String) -> Unit)? = null,
  ): String {
    if (isLoopbackRelay(settings.relayUrl) && settings.torMode != TorMode.EXTERNAL_PROXY) {
      return ""
    }
    return when (settings.torMode) {
      TorMode.DIRECT -> ""
      TorMode.EXTERNAL_PROXY -> settings.proxyUrl
      TorMode.BUILTIN -> {
        val current = torRuntime.state.value
        if (current is TorState.Ready) return current.proxyUrl
        val statusWatcher = viewModelScope.launch {
          torRuntime.state.collect { st ->
            when (st) {
              is TorState.Starting -> {
                val pct = if (st.percent > 0) " (${st.percent}%)" else ""
                onWaiting?.invoke("Connecting privately via Tor$pct…")
              }
              else -> Unit
            }
          }
        }
        try {
          when (val ready = torRuntime.awaitReady(TOR_BOOTSTRAP_TIMEOUT_MS)) {
            is TorState.Ready -> ready.proxyUrl
            is TorState.Error -> throw IllegalStateException(
              "Built-in Tor failed (${ready.message}). Retry or turn off Tor in Options.",
            )
            else -> throw IllegalStateException(
              "Built-in Tor is not ready. Retry or turn off Tor in Options.",
            )
          }
        } finally {
          statusWatcher.cancel()
        }
      }
    }
  }

  @Volatile private var externalPickerLaunchedAtMs: Long = 0L

  fun markExternalPickerLaunched() {
    externalPickerLaunchedAtMs = System.currentTimeMillis()
  }

  fun onAppBackgrounded() {
    backgroundedAtMs = System.currentTimeMillis()
  }

  fun onAppForegrounded() {
    if (_uiState.value.transportSettings.torMode == TorMode.BUILTIN &&
      torRuntime.state.value is TorState.Stopped
    ) {
      torRuntime.start()
    }
    refreshBlePrerequisiteStatus()
    val bgAt = backgroundedAtMs ?: return
    backgroundedAtMs = null
    val pickerMs = externalPickerLaunchedAtMs
    externalPickerLaunchedAtMs = 0L
    val now = System.currentTimeMillis()
    val inRecentPicker = pickerMs > 0L && (now - pickerMs) < 180_000L
    if (!inRecentPicker &&
      session != null &&
      callSessionManager.callState.value is CallUiState.Idle &&
      now - bgAt >= BACKGROUND_AUTO_LOCK_MS
    ) {
      panicLock()
    }
  }

  fun onDialDigit(d: String) {
    if (_uiState.value.connecting) return
    _uiState.update { st ->
      if (st.dialDigits.length >= 12) st
      else st.copy(
        dialDigits = CryptoEngine.normalizeDialDigits(st.dialDigits + d),
        dialStatus = null,
      )
    }
  }

  fun onDialBackspace() {
    if (_uiState.value.connecting) return
    _uiState.update { st ->
      st.copy(dialDigits = st.dialDigits.dropLast(1), dialStatus = null)
    }
  }

  fun onDialClear() {
    if (_uiState.value.connecting) return
    _uiState.update { it.copy(dialDigits = "", dialStatus = null) }
  }

  fun completeOnboarding() {
    prefs.edit().putBoolean("onboardingDone", true).apply()
    _uiState.update { it.copy(onboardingDone = true) }
  }

  fun setChatStyle(style: ChatStyle) {
    prefs.edit().putString("chatStyle", style.prefValue).apply()
    _uiState.update { st ->
      st.copy(transportSettings = st.transportSettings.copy(chatStyle = style))
    }
  }

  fun setDefaultTtlSeconds(ttlSeconds: Int?) {
    val clean = ttlSeconds?.coerceIn(5, 86400)
    userSetExplicitTtl = true
    _uiState.update { it.copy(defaultTtlSeconds = clean) }
  }

  private fun resolveMediaTtlSeconds(explicitTtl: Int? = null): Int {
    if (explicitTtl != null) return explicitTtl.coerceIn(5, 86400)
    val configured = _uiState.value.defaultTtlSeconds
    if (userSetExplicitTtl && configured != null && configured < ClientRateLimiter.DEFAULT_MEDIA_TTL_SECONDS) {
      return configured.coerceIn(5, 86400)
    }
    return ClientRateLimiter.DEFAULT_MEDIA_TTL_SECONDS
  }

  fun setAutoRekeyEvery(every: Int) {
    val clean = if (every <= 0) 0 else every.coerceIn(1, 1000)
    _uiState.update { it.copy(autoRekeyEvery = clean) }
  }

  fun rotateNick(rawNick: String) {
    val active = session ?: return
    val next = rawNick.trim().replace(Regex("[^\\w-]"), "").take(24)
    if (next.isEmpty()) return
    session = active.copy(alias = next)
    val folded = ChainEngine.foldBlocks(
      decodedHistory,
      active.identity.pubFp,
      next,
      localVerifications = localVerifications,
      showInvalid = _uiState.value.transportSettings.showInvalid,
      verifiedPeers = verifiedPeers,
    )
    _uiState.update {
      it.copy(alias = next, folded = folded, notice = NoticeBanner("Alias rotated → @$next"))
    }
  }

  private fun buildTransportClient(settings: TransportSettings, activeProxy: String): TransportClient =
    TransportClient(
      relayUrl = settings.relayUrl,
      proxyUrl = activeProxy,
      backend = settings.effectiveBackend,
      nostrRelays = settings.nostrRelays,
      allowDirect = settings.torMode == TorMode.DIRECT,
      esploraMirrors = settings.esploraMirrors,
      electrumUrl = settings.electrumUrl,
      btcRpcUrl = settings.btcRpcUrl,
    )

  private fun refreshBlePrerequisiteStatus() {
    if (!_uiState.value.transportSettings.bleMeshEnabled) return
    when (val decision = BleMeshTransport.evaluateActivation(BleMeshTransport.readPrerequisites(getApplication()))) {
      is BleActivationDecision.HardwareUnavailable -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleNeedsAppSettings = false,
            bleNeedsLocationSettings = false,
          )
        }
      }
      BleActivationDecision.RequestPermissions -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.PermissionRequired,
            bleFeedback = NoticeBanner(
              "Offline Bluetooth Mesh needs '${BleMeshTransport.requiredPermissionLabel()}' permission",
              true,
            ),
            bleNeedsAppSettings = false,
            bleNeedsLocationSettings = false,
          )
        }
      }
      BleActivationDecision.RequestEnableBluetooth -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable("Bluetooth is turned off"),
            bleFeedback = NoticeBanner("Turn on Bluetooth to activate Offline BLE Mesh", true),
            bleNeedsAppSettings = false,
            bleNeedsLocationSettings = false,
          )
        }
      }
      is BleActivationDecision.LocationServiceRequired -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = NoticeBanner(decision.reason, true),
            bleNeedsAppSettings = false,
            bleNeedsLocationSettings = true,
          )
        }
      }
      BleActivationDecision.Ready -> {
        _uiState.update { st ->
          st.copy(
            bleFeedback = null,
            bleNeedsAppSettings = false,
            bleNeedsLocationSettings = false,
          )
        }
        maybeStartBleMeshForActiveSession()
      }
    }
  }

  private fun maybeStartBleMeshForActiveSession() {
    val active = session ?: return
    if (!_uiState.value.transportSettings.bleMeshEnabled) {
      bleMeshTransport.stop()
      return
    }
    when (val decision = BleMeshTransport.evaluateActivation(BleMeshTransport.readPrerequisites(getApplication()))) {
      BleActivationDecision.Ready -> {
        bleMeshTransport.start(active.bundle.tagKeyBytes)
      }
      BleActivationDecision.RequestPermissions -> {
        _uiState.update { it.copy(bleStatus = BleMeshStatus.PermissionRequired) }
      }
      BleActivationDecision.RequestEnableBluetooth -> {
        bleMeshTransport.stop()
        _uiState.update { it.copy(bleStatus = BleMeshStatus.Unavailable("Bluetooth is turned off")) }
      }
      is BleActivationDecision.LocationServiceRequired -> {
        bleMeshTransport.stop()
        _uiState.update { it.copy(bleStatus = BleMeshStatus.Unavailable(decision.reason)) }
      }
      is BleActivationDecision.HardwareUnavailable -> {
        bleMeshTransport.stop()
        _uiState.update { it.copy(bleStatus = BleMeshStatus.Unavailable(decision.reason)) }
      }
    }
  }

  private fun completeBleActivationWhenReady() {
    prefs.edit().putBoolean("bleMeshEnabled", true).apply()
    _uiState.update { st ->
      st.copy(
        transportSettings = st.transportSettings.copy(bleMeshEnabled = true),
        bleFeedback = null,
        bleNeedsAppSettings = false,
        bleNeedsLocationSettings = false,
      )
    }
    maybeStartBleMeshForActiveSession()
    val msg = if (session != null) {
      "✓ Offline Bluetooth Mesh active (max 5 hops)"
    } else {
      "✓ Offline Bluetooth Mesh ready (Bluetooth ON · starts inside room)"
    }
    _uiState.update {
      it.copy(
        bleFeedback = NoticeBanner(msg),
        notice = NoticeBanner(msg),
      )
    }
  }

  fun setBleMeshEnabled(enabled: Boolean) {
    if (!enabled) {
      prefs.edit().putBoolean("bleMeshEnabled", false).apply()
      bleMeshTransport.stop()
      _uiState.update { st ->
        st.copy(
          transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
          bleStatus = BleMeshStatus.Disabled,
          bleFeedback = null,
          bleNeedsAppSettings = false,
          bleNeedsLocationSettings = false,
        )
      }
      return
    }
    _uiState.update {
      it.copy(
        bleFeedback = null,
        bleNeedsAppSettings = false,
        bleNeedsLocationSettings = false,
      )
    }
    when (val decision = BleMeshTransport.evaluateActivation(BleMeshTransport.readPrerequisites(getApplication()))) {
      is BleActivationDecision.HardwareUnavailable -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            notice = msg,
          )
        }
      }
      BleActivationDecision.RequestPermissions -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.PermissionRequired,
            blePermissionPromptNonce = st.blePermissionPromptNonce + 1,
          )
        }
      }
      BleActivationDecision.RequestEnableBluetooth -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable("Turn on Bluetooth to activate Offline BLE Mesh"),
            bleEnablePromptNonce = st.bleEnablePromptNonce + 1,
          )
        }
      }
      is BleActivationDecision.LocationServiceRequired -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            bleNeedsLocationSettings = true,
            notice = msg,
          )
        }
      }
      BleActivationDecision.Ready -> completeBleActivationWhenReady()
    }
  }

  fun onBlePermissionsResult(granted: Boolean, canAskAgain: Boolean = true) {
    if (!granted) {
      prefs.edit().putBoolean("bleMeshEnabled", false).apply()
      bleMeshTransport.stop()
      val permLabel = BleMeshTransport.requiredPermissionLabel()
      val msgText = if (!canAskAgain) {
        "Allow '$permLabel' in App Settings to enable Offline BLE Mesh"
      } else {
        "$permLabel permission denied — Offline BLE Mesh stayed off"
      }
      val msg = NoticeBanner(msgText, true)
      _uiState.update { st ->
        st.copy(
          transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
          bleStatus = BleMeshStatus.PermissionRequired,
          bleFeedback = msg,
          bleNeedsAppSettings = !canAskAgain,
          bleNeedsLocationSettings = false,
          notice = msg,
        )
      }
      return
    }
    when (val decision = BleMeshTransport.evaluateActivation(BleMeshTransport.readPrerequisites(getApplication()))) {
      BleActivationDecision.RequestEnableBluetooth -> {
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable("Turn on Bluetooth to activate Offline BLE Mesh"),
            bleEnablePromptNonce = st.bleEnablePromptNonce + 1,
          )
        }
      }
      is BleActivationDecision.LocationServiceRequired -> {
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            bleNeedsLocationSettings = true,
            notice = msg,
          )
        }
      }
      is BleActivationDecision.HardwareUnavailable -> {
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            notice = msg,
          )
        }
      }
      BleActivationDecision.RequestPermissions -> {
        val msg = NoticeBanner("Bluetooth permission still required — Offline BLE Mesh stayed off", true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.PermissionRequired,
            bleFeedback = msg,
            bleNeedsAppSettings = !canAskAgain,
            notice = msg,
          )
        }
      }
      BleActivationDecision.Ready -> completeBleActivationWhenReady()
    }
  }

  fun onBleEnableResult() {
    when (val decision = BleMeshTransport.evaluateActivation(BleMeshTransport.readPrerequisites(getApplication()))) {
      BleActivationDecision.Ready -> completeBleActivationWhenReady()
      BleActivationDecision.RequestEnableBluetooth -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        bleMeshTransport.stop()
        val msg = NoticeBanner("Bluetooth is turned off — Offline BLE Mesh stayed off", true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable("Bluetooth is turned off"),
            bleFeedback = msg,
            notice = msg,
          )
        }
      }
      is BleActivationDecision.LocationServiceRequired -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            bleNeedsLocationSettings = true,
            notice = msg,
          )
        }
      }
      BleActivationDecision.RequestPermissions -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.PermissionRequired,
            blePermissionPromptNonce = st.blePermissionPromptNonce + 1,
          )
        }
      }
      is BleActivationDecision.HardwareUnavailable -> {
        prefs.edit().putBoolean("bleMeshEnabled", false).apply()
        val msg = NoticeBanner(decision.reason, true)
        _uiState.update { st ->
          st.copy(
            transportSettings = st.transportSettings.copy(bleMeshEnabled = false),
            bleStatus = BleMeshStatus.Unavailable(decision.reason),
            bleFeedback = msg,
            notice = msg,
          )
        }
      }
    }
  }

  fun saveBridgeAndBitcoinSettings(
    torBridgeMode: TorBridgeMode,
    torBridgeLines: List<String>,
    torPtPath: String,
    esploraMirrors: List<String>,
    electrumUrl: String,
    btcRpcUrl: String,
  ) {
    val cur = _uiState.value.transportSettings
    val hasProxy = cur.torMode != TorMode.DIRECT
    val cleanLines = try {
      torBridgeLines.map { io.openbit.net.TorBridgeProtocol.validateBridgeLine(it) }.filter { it.isNotEmpty() }
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid Tor bridge line", true)) }
      return
    }
    val cleanPtPath = try {
      io.openbit.net.TorBridgeProtocol.validatePtPath(torPtPath)
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid PT binary path", true)) }
      return
    }
    val bridgeConfig = TorBridgeConfig(torBridgeMode, cleanLines, cleanPtPath)
    try {
      io.openbit.net.TorBridgeProtocol.buildTorrcContent(
        bridgeConfig,
        requirePtBinary = cur.torMode == TorMode.BUILTIN,
      )
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid Tor bridge setup", true)) }
      return
    }
    val cleanEsplora = try {
      val list = esploraMirrors.map { it.trim() }.filter { it.isNotEmpty() }
        .ifEmpty { TransportClient.DEFAULT_ESPLORA_MIRRORS }
      list.forEach {
        if (!it.lowercase(Locale.US).contains(".onion") || hasProxy) {
          TransportClient.validateEsploraUrl(it, hasProxy)
        }
      }
      list
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid Esplora mirror URL", true)) }
      return
    }
    val cleanElectrum = try {
      electrumUrl.trim().also { if (it.isNotEmpty()) TransportClient.parseElectrumUrl(it) }
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid Electrum URL", true)) }
      return
    }
    val cleanRpc = try {
      btcRpcUrl.trim().also {
        if (it.isNotEmpty()) TransportClient.validateRelayUrl(it, hasProxy)
      }
    } catch (e: Exception) {
      _uiState.update { it.copy(notice = NoticeBanner(e.message ?: "Invalid Bitcoin Core RPC URL", true)) }
      return
    }

    prefs.edit()
      .putString("torBridgeMode", torBridgeMode.prefValue)
      .putString("torBridgeLines", cleanLines.joinToString("\n"))
      .putString("torPtPath", cleanPtPath)
      .putString("esploraMirrors", cleanEsplora.joinToString("\n"))
      .putString("electrumUrl", cleanElectrum)
      .putString("btcRpcUrl", cleanRpc)
      .apply()

    val nextSettings = cur.copy(
      torBridgeMode = torBridgeMode,
      torBridgeLines = cleanLines,
      torPtPath = cleanPtPath,
      esploraMirrors = cleanEsplora,
      electrumUrl = cleanElectrum,
      btcRpcUrl = cleanRpc,
    )
    _uiState.update { it.copy(transportSettings = nextSettings) }
    if (nextSettings.torMode == TorMode.BUILTIN) {
      torRuntime.configureBridges(bridgeConfig)
    }
    if (session != null) {
      applyTorModeToActiveSession(nextSettings)
    } else {
      _uiState.update { it.copy(notice = NoticeBanner("Tor bridge & Bitcoin verification settings saved")) }
    }
  }

  fun toggleOnionRendezvous(enable: Boolean) {
    viewModelScope.launch {
      if (!enable) {
        torRuntime.stopOnionRendezvous()
        onionRendezvousServer?.stop()
        onionRendezvousServer = null
        _uiState.update { it.copy(notice = NoticeBanner("Tor v3 .onion rendezvous stopped")) }
        return@launch
      }
      if (_uiState.value.transportSettings.torMode != TorMode.BUILTIN) {
        _uiState.update {
          it.copy(notice = NoticeBanner("Switch Tor mode to Built-in Tor to host a v3 .onion rendezvous", true))
        }
        return@launch
      }
      val srv = onionRendezvousServer ?: OnionRendezvousServer().also { onionRendezvousServer = it }
      val localPort = withContext(Dispatchers.IO) { srv.start() }
      val state = torRuntime.startOnionRendezvous(localPort, 8787)
      when (state) {
        is OnionRendezvousState.Active -> _uiState.update {
          it.copy(notice = NoticeBanner("✓ Tor v3 .onion rendezvous active: ${state.onionUrl}"))
        }
        is OnionRendezvousState.Error -> _uiState.update {
          it.copy(notice = NoticeBanner("Onion rendezvous failed: ${state.message}", true))
        }
        else -> Unit
      }
    }
  }

  fun nukeAll() {
    bleMeshTransport.stop()
    onionRendezvousServer?.stop()
    onionRendezvousServer = null
    voiceAudioManager.wipeAll()
    mediaTempCache.wipeAll()
    callSessionManager.wipeAll()
    rateLimiter.reset()
    userSetExplicitTtl = false
    clearPendingCameraFile()
    try {
      WalletVault.clear(getApplication())
    } catch (_: Exception) {
    }
    torRuntime.wipeCache()
    prefs.edit().clear().commit()
    _uiState.update { it.copy(transportSettings = TransportSettings(), onboardingDone = false) }
    panicLock()
  }

  fun saveTransportSettings(
    relayUrl: String,
    torMode: TorMode,
    proxyUrl: String,
    backend: TransportBackend = _uiState.value.transportSettings.backend,
    nostrRelays: List<String> = _uiState.value.transportSettings.nostrRelays,
  ) {
    val cleanRelay = relayUrl.trim()
    val cleanProxy = proxyUrl.trim().ifEmpty { TransportClient.DEFAULT_TOR_PROXY }
    val cleanRelays = nostrRelays.map { it.trim() }.filter { it.isNotEmpty() }
      .ifEmpty { NostrMeshProtocol.DEFAULT_NOSTR_RELAYS }
    val effectiveBackend = if (cleanRelay.isNotEmpty()) TransportBackend.RELAY else backend
    val hasProxy = torMode != TorMode.DIRECT
    val validatedRelay = try {
      if (torMode == TorMode.EXTERNAL_PROXY) {
        io.openbit.net.Socks5HttpClient.parseProxyUrl(cleanProxy)
      }
      if (effectiveBackend == TransportBackend.NOSTR_MESH) {
        NostrMeshProtocol.normalizeRelayPool(cleanRelays, hasProxy)
      }
      TransportClient.validateRelayUrl(cleanRelay, hasProxy)
    } catch (e: Exception) {
      val msg = e.message ?: "Invalid network settings"
      _uiState.update {
        it.copy(
          dialStatus = msg,
          notice = NoticeBanner(msg, true),
        )
      }
      return
    }
    val cur = _uiState.value.transportSettings
    prefs.edit()
      .putString("relayUrl", validatedRelay)
      .putString("torMode", torMode.prefValue)
      .putBoolean("torEnabled", torMode != TorMode.DIRECT)
      .putString("proxyUrl", cleanProxy)
      .putString("backend", effectiveBackend.prefValue)
      .putString("nostrRelays", cleanRelays.joinToString("\n"))
      .apply()
    val nextSettings = cur.copy(
      relayUrl = validatedRelay,
      torMode = torMode,
      proxyUrl = cleanProxy,
      backend = effectiveBackend,
      nostrRelays = cleanRelays,
    )
    _uiState.update { it.copy(transportSettings = nextSettings) }
    if (torMode == TorMode.BUILTIN) {
      if (nextSettings.torBridgeMode != TorBridgeMode.OFF) {
        torRuntime.configureBridges(nextSettings.torBridgeConfig)
      }
      torRuntime.start()
    } else {
      torRuntime.stop()
    }
    if (session != null) {
      if (effectiveBackend != cur.effectiveBackend || validatedRelay != cur.relayUrl.trim()) {
        _uiState.update {
          it.copy(notice = NoticeBanner("Network backend saved — switch or rejoin room to apply"))
        }
      } else {
        if (cleanRelays != cur.nostrRelays) {
          nostrSinceSec = 0L
        }
        applyTorModeToActiveSession(nextSettings)
      }
    }
  }

  fun setTorMode(torMode: TorMode) {
    val cur = _uiState.value.transportSettings
    val cleanRelay = cur.relayUrl.trim()
    if (torMode == TorMode.DIRECT && cleanRelay.isNotEmpty()) {
      val host = try {
        java.net.URI(cleanRelay).host.orEmpty().lowercase(Locale.US)
      } catch (_: Exception) {
        ""
      }
      if (host.endsWith(".onion")) {
        _uiState.update {
          it.copy(notice = NoticeBanner("Cannot disable Tor while connected to a .onion relay (fail-closed)", true))
        }
        return
      }
    }
    saveTransportSettings(cur.relayUrl, torMode, cur.proxyUrl, cur.backend, cur.nostrRelays)
  }

  private fun applyTorModeToActiveSession(settings: TransportSettings) {
    val active = session ?: return
    viewModelScope.launch {
      try {
        if (settings.torMode == TorMode.BUILTIN) {
          _uiState.update { it.copy(notice = NoticeBanner("Starting built-in Tor…")) }
        }
        val activeProxy = resolveActiveProxy(settings) { msg ->
          _uiState.update { it.copy(notice = NoticeBanner(msg)) }
        }
        val newTransport = buildTransportClient(settings, activeProxy)
        val cur = session ?: run {
          newTransport.close()
          return@launch
        }
        cur.transport.close()
        session = cur.copy(transport = newTransport)
        _uiState.update {
          it.copy(
            modeLabel = newTransport.modeLabel,
            nostrTotalRelays = newTransport.nostrMesh?.relays?.size ?: 0,
            notice = NoticeBanner(
              if (newTransport.proxyUrl.isEmpty() && !isLoopbackRelay(newTransport.relayUrl)) {
                "Tor OFF (Direct mode — IP visible to relays/Mempool)"
              } else {
                "✓ Tor active (${newTransport.modeLabel})"
              },
              isError = newTransport.proxyUrl.isEmpty() && !isLoopbackRelay(newTransport.relayUrl),
            ),
          )
        }
      } catch (e: Exception) {
        _uiState.update {
          it.copy(notice = NoticeBanner(e.message ?: "Tor switch failed", true))
        }
      }
    }
  }

  fun setAllowLegacyV2(enabled: Boolean) {
    prefs.edit().putBoolean("allowLegacyV2", enabled).apply()
    _uiState.update { st ->
      st.copy(transportSettings = st.transportSettings.copy(allowLegacyV2 = enabled))
    }
  }

  fun setAllowUnverifiedPay(enabled: Boolean) {
    prefs.edit().putBoolean("allowUnverifiedPay", enabled).apply()
    _uiState.update { st ->
      st.copy(transportSettings = st.transportSettings.copy(allowUnverifiedPay = enabled))
    }
  }

  fun verifyPeer(pubFp: String) {
    val norm = pubFp.trim().lowercase(Locale.US)
    if (!Regex("^[0-9a-f]{64}$").matches(norm)) return
    verifiedPeers.add(norm)
    val s = session
    if (s != null) {
      val folded = ChainEngine.foldBlocks(
        decodedHistory,
        s.identity.pubFp,
        s.alias,
        localVerifications = localVerifications,
        showInvalid = _uiState.value.transportSettings.showInvalid,
        verifiedPeers = verifiedPeers,
      )
      _uiState.update {
        it.copy(
          folded = folded,
          notice = NoticeBanner(
            "✓ Verified key (${ChainEngine.computePeerSafetyNumber(norm)}) — session-only (ephemeral keys)",
          ),
        )
      }
    }
  }

  fun setShowInvalid(enabled: Boolean) {
    prefs.edit().putBoolean("showInvalid", enabled).apply()
    _uiState.update { st ->
      val nextSt = st.transportSettings.copy(showInvalid = enabled)
      val s = session
      val nextFolded = if (s != null) {
        ChainEngine.foldBlocks(
          decodedHistory,
          s.identity.pubFp,
          s.alias,
          localVerifications = localVerifications,
          showInvalid = enabled,
          verifiedPeers = verifiedPeers,
        )
      } else {
        st.folded
      }
      st.copy(transportSettings = nextSt, folded = nextFolded)
    }
  }

  fun createNewPrivateRoom(nick: String = "", pin: String = "") {
    if (_uiState.value.connecting) return
    val invite = CryptoEngine.createV4Invite()
    val label = "rand-${invite.secretHex.take(8)}"
    beginGateEntry(
      phrase = invite.secretHex,
      label = label,
      prefilledPin = pin,
      nick = nick,
      shareableSecret = invite.inviteUri,
      kdfSalt = invite.saltHex,
    )
  }

  fun joinRoomInput(rawInput: String, pin: String = "", nick: String = "") {
    val rawTrimmed = rawInput.trim()
    if (rawTrimmed.isEmpty()) {
      createNewPrivateRoom(nick = nick, pin = pin)
      return
    }
    if (rawTrimmed.lowercase(Locale.US).startsWith("openbit://")) {
      val invite = CryptoEngine.parseV4Invite(rawTrimmed)
      if (invite == null) {
        val msg = "Invalid or corrupted OpenBit v4 invite"
        _uiState.update {
          it.copy(
            dialStatus = msg,
            notice = if (session != null) NoticeBanner(msg, true) else it.notice,
          )
        }
        return
      }
      beginGateEntry(
        phrase = invite.secretHex,
        label = "rand-${invite.secretHex.take(8)}",
        prefilledPin = pin,
        nick = nick,
        shareableSecret = invite.inviteUri,
        kdfSalt = invite.saltHex,
      )
      return
    }
    val trimmed = rawTrimmed
    val digitsOnly = CryptoEngine.normalizeDialDigits(trimmed)
    if (Regex("^[0-9*#]{4,12}$").matches(trimmed) && digitsOnly.length >= 4) {
      if (digitsOnly == "*#06#" || digitsOnly == "*#21#") {
        _uiState.update {
          it.copy(
            dialStatus = "Invalid room code.",
            notice = if (session != null) NoticeBanner("Invalid room code.", true) else it.notice,
          )
        }
        return
      }
      val phrase = CryptoEngine.dialCodeToPhrase(digitsOnly)
      beginGateEntry(phrase = phrase, label = "dial-$digitsOnly", prefilledPin = pin, nick = nick)
      return
    }
    val normalized = CryptoEngine.normalizePhrase(trimmed)
    if (normalized.length < 4) {
      val msg = "Enter a room secret, invite, or 4+ char phrase."
      _uiState.update {
        it.copy(
          dialStatus = msg,
          notice = if (session != null) NoticeBanner(msg, true) else it.notice,
        )
      }
      return
    }
    val isHex64 = Regex("^[0-9a-f]{64}$").matches(normalized)
    val label = if (isHex64) "rand-${normalized.take(8)}" else normalized.split(" ").firstOrNull().orEmpty().ifEmpty { "room" }
    beginGateEntry(
      phrase = normalized,
      label = label,
      prefilledPin = pin,
      nick = nick,
      shareableSecret = if (isHex64) normalized else null,
    )
  }

  fun unlockWithDial(pin: String = "", nick: String = "") {
    val raw = _uiState.value.dialDigits
    val digits = CryptoEngine.normalizeDialDigits(raw)
    if (digits.length < 4 || digits == "*#06#" || digits == "*#21#") {
      _uiState.update { it.copy(dialStatus = "Connection problem or invalid MMI code.") }
      return
    }
    val phrase = CryptoEngine.dialCodeToPhrase(digits)
    beginGateEntry(phrase = phrase, label = "dial-$digits", prefilledPin = pin, nick = nick)
  }

  fun unlockWithPhrase(phraseInput: String, pin: String = "", nick: String = "") {
    joinRoomInput(phraseInput, pin = pin, nick = nick)
  }

  fun dismissGatePrompt() {
    _uiState.update { it.copy(gatePrompt = null, connecting = false, dialStatus = null) }
  }

  private fun beginGateEntry(
    phrase: String,
    label: String,
    prefilledPin: String,
    nick: String,
    shareableSecret: String? = null,
    kdfSalt: String = "",
  ) {
    if (_uiState.value.connecting) return
    val cleanPrefill = prefilledPin.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")
    if (cleanPrefill.isNotEmpty() && (cleanPrefill.length !in 8..64 || cleanPrefill.toSet().size < 2)) {
      _uiState.update { it.copy(dialStatus = "Passcode must be 8-64 characters (not all identical).") }
      return
    }
    val settings = _uiState.value.transportSettings
    val isNostrBackend = settings.effectiveBackend == TransportBackend.NOSTR_MESH
    _uiState.update {
      it.copy(
        connecting = true,
        dialStatus = if (settings.torMode == TorMode.BUILTIN && torRuntime.state.value !is TorState.Ready) {
          "Connecting privately via Tor…"
        } else if (isNostrBackend) {
          "Connecting to Nostr mesh…"
        } else {
          "Checking channel…"
        },
      )
    }

    viewModelScope.launch {
      var client: TransportClient? = null
      try {
        val activeProxy = resolveActiveProxy(settings) { statusMsg ->
          _uiState.update { it.copy(dialStatus = statusMsg) }
        }
        client = buildTransportClient(settings, activeProxy)

        if (client.isNostrMesh) {
          val isHighEntropy = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE).matches(phrase.trim()) ||
            phrase.trim().split(Regex("\\s+")).size >= 12
          if (cleanPrefill.isEmpty() && !isHighEntropy) {
            client.close()
            _uiState.update {
              it.copy(
                connecting = false,
                dialStatus = null,
                gatePrompt = GatePromptState(
                  phrase = phrase,
                  label = label,
                  nick = nick,
                  isNewChannel = false,
                  lockedSeconds = 0,
                  gateSupported = false,
                  kdfVersion = 4,
                  kdfSalt = kdfSalt.ifEmpty { null },
                ),
              )
            }
            return@launch
          }
          enterNostrMeshRoom(
            client = client,
            phrase = phrase,
            label = label,
            passcode = cleanPrefill,
            nick = nick,
            shareableSecret = shareableSecret,
            kdfSalt = kdfSalt,
          )
          return@launch
        }

        _uiState.update { it.copy(dialStatus = "Checking channel…") }
        val gateId = CryptoEngine.computeGateId(phrase)
        val probe = client.probeGate(gateId)
        val gateSupported = probe != null
        val isNew = probe == null || !probe.exists
        val lockedSec = probe?.lockedSeconds ?: 0
        val kdfVersion = probe?.kdfVersion ?: 3
        val effectiveSalt = if (isNew) {
          kdfSalt.ifEmpty { null }
        } else {
          probe?.kdfSalt ?: kdfSalt.ifEmpty { null }
        }

        if (cleanPrefill.isNotEmpty()) {
          performGateJoin(
            client = client,
            phrase = phrase,
            label = label,
            passcode = cleanPrefill,
            nick = nick,
            isNewChannel = isNew,
            gateSupported = gateSupported,
            kdfVersion = kdfVersion,
            kdfSalt = effectiveSalt,
            shareableSecret = shareableSecret,
            fromDialog = false,
          )
        } else {
          client.close()
          _uiState.update {
            it.copy(
              connecting = false,
              dialStatus = null,
              gatePrompt = GatePromptState(
                phrase = phrase,
                label = label,
                nick = nick,
                isNewChannel = isNew,
                lockedSeconds = lockedSec,
                gateSupported = gateSupported,
                kdfVersion = kdfVersion,
                kdfSalt = effectiveSalt,
                shareableSecret = shareableSecret,
              ),
            )
          }
        }
      } catch (e: Exception) {
        client?.close()
        val msg = "Connection error: ${e.message ?: "unreachable"}"
        _uiState.update {
          it.copy(
            connecting = false,
            dialStatus = msg,
            notice = if (session != null) NoticeBanner(msg, true) else it.notice,
          )
        }
      }
    }
  }

  private suspend fun enterNostrMeshRoom(
    client: TransportClient,
    phrase: String,
    label: String,
    passcode: String,
    nick: String,
    shareableSecret: String?,
    kdfSalt: String = "",
  ) {
    val bundle = withContext(Dispatchers.Default) {
      CryptoEngine.deriveRoomBundle(phrase, pin = passcode, version = "v4", saltHex = kdfSalt)
    }
    val identity = withContext(Dispatchers.Default) {
      CryptoEngine.createIdentity()
    }
    val alias = nick.trim().replace(Regex("[^\\w-]"), "").take(24)
      .ifEmpty { CryptoEngine.makeAlias() }
    val room = RoomInfo(
      id = bundle.fingerprint,
      label = "nostr-mesh",
      genesisHash = "",
      createdAt = java.time.Instant.now().toString(),
      height = 0L,
    )

    session?.transport?.close()
    session?.bundle?.wipe()
    session?.identity?.wipe()
    graceKey?.wipe()
    priorEpochKeys.values.forEach { it.wipe() }
    priorEpochKeys.clear()
    seenSenderSeq.clear()
    verifiedPeers.clear()
    localVerifications.clear()
    dagLedger.wipe()
    requestedDagParents.clear()
    respondedDagRequests.clear()
    session = VaultSession(room, bundle, identity, alias, client)
    graceKey = null
    decodedHistory.clear()
    seenIds.clear()
    failedDecryptEpoch.clear()
    failedDecryptEpoch.clear()
    lastHeight = 0L
    nostrSinceSec = 0L
    nostrHeightCounter = 0L
    nostrAssignedHeights.clear()
    expectedPrevHash = null
    expectedNextHeight = 1L
    localBrokenAt = null
    forgedSigCount = 0
    sentSinceRekey = 0
    rekeyInFlight = false

    val loadedNwc = withContext(Dispatchers.IO) {
      try {
        WalletVault.load(getApplication())
      } catch (_: Exception) {
        null
      }
    }
    nwcConfig = loadedNwc
    val relayCount = client.nostrMesh?.relays?.size ?: 0

    _uiState.update {
      it.copy(
        unlocked = true,
        connecting = false,
        dialDigits = "",
        dialStatus = null,
        gatePrompt = null,
        roomLabel = label,
        shareRoomSecret = shareableSecret,
        fingerprint = bundle.fingerprint,
        epoch = bundle.epoch,
        alias = alias,
        pubFp = identity.pubFp,
        modeLabel = client.modeLabel,
        nostrTotalRelays = relayCount,
        nostrHealthyRelays = relayCount,
        totalHeight = 0L,
        folded = ChainEngine.foldBlocks(emptyList(), identity.pubFp, alias, verifiedPeers = verifiedPeers),
        nwc = if (loadedNwc != null) {
          NwcUiState(
            connected = true,
            lud16 = loadedNwc.lud16,
            walletPubkey = loadedNwc.walletPubkey,
          )
        } else {
          NwcUiState()
        },
        notice = NoticeBanner(
          if (client.proxyUrl.isEmpty()) {
            "Connected via ${client.modeLabel} ($relayCount relays · DIRECT — IP visible)"
          } else {
            "Connected via ${client.modeLabel} ($relayCount relays · AES-256-GCM · P-256)"
          },
          isError = client.proxyUrl.isEmpty(),
        ),
      )
    }

    startLoops()
    maybeStartBleMeshForActiveSession()
    viewModelScope.launch {
      val price = client.fetchBtcPriceUsd()
      if (price != null) {
        _uiState.update { it.copy(btcUsd = price) }
      }
    }
    if (loadedNwc != null) {
      refreshNwcBalance()
    }
  }

  fun submitGatePasscode(passcode: String, confirmPasscode: String = "", decoyPasscode: String = "") {
    val prompt = _uiState.value.gatePrompt ?: return
    if (prompt.submitting) return
    val cleanPass = passcode.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")
    if (cleanPass.length !in 8..64 || cleanPass.toSet().size < 2) {
      _uiState.update {
        it.copy(gatePrompt = prompt.copy(error = "Passcode must be 8-64 chars (case-sensitive, not all identical)"))
      }
      return
    }
    var cleanDecoy = ""
    if (prompt.isNewChannel) {
      val cleanConfirm = confirmPasscode.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")
      if (cleanPass != cleanConfirm) {
        _uiState.update {
          it.copy(gatePrompt = prompt.copy(error = "Passcodes did not match — try again"))
        }
        return
      }
      val rawDecoy = decoyPasscode.replace(Regex("^[\\r\\n]+|[\\r\\n]+$"), "")
      if (rawDecoy.isNotEmpty()) {
        if (rawDecoy.length !in 8..64 || rawDecoy.toSet().size < 2) {
          _uiState.update {
            it.copy(gatePrompt = prompt.copy(error = "Decoy passcode must be 8-64 chars (not all identical)"))
          }
          return
        }
        if (rawDecoy == cleanPass) {
          _uiState.update {
            it.copy(gatePrompt = prompt.copy(error = "Decoy passcode must differ from primary passcode"))
          }
          return
        }
        cleanDecoy = rawDecoy
      }
    }

    val settings = _uiState.value.transportSettings
    _uiState.update { it.copy(gatePrompt = prompt.copy(submitting = true, error = null)) }

    viewModelScope.launch {
      val client = try {
        val activeProxy = resolveActiveProxy(settings)
        buildTransportClient(settings, activeProxy)
      } catch (e: Exception) {
        _uiState.update {
          it.copy(gatePrompt = prompt.copy(submitting = false, error = e.message ?: "Invalid transport"))
        }
        return@launch
      }
      if (client.isNostrMesh) {
        try {
          enterNostrMeshRoom(
            client = client,
            phrase = prompt.phrase,
            label = prompt.label,
            passcode = cleanPass,
            nick = prompt.nick,
            shareableSecret = prompt.shareableSecret,
            kdfSalt = prompt.kdfSalt.orEmpty(),
          )
        } catch (e: Exception) {
          client.close()
          _uiState.update {
            it.copy(gatePrompt = it.gatePrompt?.copy(submitting = false, error = e.message ?: "Connection failed"))
          }
        }
        return@launch
      }
      performGateJoin(
        client = client,
        phrase = prompt.phrase,
        label = prompt.label,
        passcode = cleanPass,
        decoyPasscode = cleanDecoy,
        nick = prompt.nick,
        isNewChannel = prompt.isNewChannel,
        gateSupported = prompt.gateSupported,
        kdfVersion = prompt.kdfVersion,
        kdfSalt = prompt.kdfSalt,
        shareableSecret = prompt.shareableSecret,
        fromDialog = true,
      )
    }
  }

  private suspend fun performGateJoin(
    client: TransportClient,
    phrase: String,
    label: String,
    passcode: String,
    decoyPasscode: String = "",
    nick: String,
    isNewChannel: Boolean,
    gateSupported: Boolean,
    kdfVersion: Int = 3,
    kdfSalt: String? = null,
    shareableSecret: String? = null,
    fromDialog: Boolean,
  ) {
    try {
      val creds = withContext(Dispatchers.Default) {
        if (isNewChannel && gateSupported) {
          CryptoEngine.computeGateCredentials(phrase, passcode, version = "v4", kdfSalt = kdfSalt.orEmpty())
        } else if (kdfVersion == 4 && !kdfSalt.isNullOrEmpty()) {
          CryptoEngine.computeGateCredentials(phrase, passcode, version = "v4", kdfSalt = kdfSalt)
        } else {
          CryptoEngine.computeGateCredentials(phrase, passcode, version = "v3")
        }
      }
      val decoyCreds = if (isNewChannel && decoyPasscode.isNotEmpty()) {
        withContext(Dispatchers.Default) {
          if (gateSupported) {
            CryptoEngine.computeGateCredentials(
              phrase,
              decoyPasscode,
              version = "v4",
              kdfSalt = creds.kdfSalt.orEmpty(),
            )
          } else {
            CryptoEngine.computeGateCredentials(phrase, decoyPasscode, version = "v3")
          }
        }
      } else {
        null
      }
      val identity = withContext(Dispatchers.Default) {
        CryptoEngine.createIdentity()
      }
      val room = if (!gateSupported) {
        client.joinRoom(creds.bundle.fingerprint, null)
      } else if (isNewChannel) {
        try {
          client.claimGateAndJoin(
            creds.gateId,
            creds.verifier,
            creds.bundle.fingerprint,
            null,
            decoyVerifier = decoyCreds?.verifier,
            decoyCodeHash = decoyCreds?.bundle?.fingerprint,
            kdfVersion = creds.kdfVersion,
            kdfSalt = creds.kdfSalt,
          )
        } catch (e: Exception) {
          if (Regex("already exists", RegexOption.IGNORE_CASE).containsMatchIn(e.message.orEmpty())) {
            if (fromDialog) {
              client.close()
              _uiState.update { st ->
                st.copy(
                  gatePrompt = st.gatePrompt?.copy(
                    isNewChannel = false,
                    submitting = false,
                    error = "Channel was just claimed — enter creator passcode",
                  ),
                )
              }
              return
            }
            client.verifyGateAndJoin(creds.gateId, creds.verifier, creds.bundle.fingerprint, null)
          } else {
            throw e
          }
        }
      } else {
        client.verifyGateAndJoin(creds.gateId, creds.verifier, creds.bundle.fingerprint, null)
      }

      val alias = nick.trim().replace(Regex("[^\\w-]"), "").take(24)
        .ifEmpty { CryptoEngine.makeAlias() }

      session?.transport?.close()
      session?.bundle?.wipe()
      session?.identity?.wipe()
      wipeMediaAndCallState()
      graceKey?.wipe()
      priorEpochKeys.values.forEach { it.wipe() }
      priorEpochKeys.clear()
      seenSenderSeq.clear()
      verifiedPeers.clear()
      localVerifications.clear()
      dagLedger.wipe()
      requestedDagParents.clear()
      respondedDagRequests.clear()
      session = VaultSession(room, creds.bundle, identity, alias, client)
      graceKey = null
      decodedHistory.clear()
      seenIds.clear()
      failedDecryptEpoch.clear()
      lastHeight = 0L
      expectedPrevHash = room.genesisHash.ifEmpty { null }
      expectedNextHeight = 1L
      localBrokenAt = null
      forgedSigCount = 0
      sentSinceRekey = 0
      rekeyInFlight = false

      val loadedNwc = withContext(Dispatchers.IO) {
        try {
          WalletVault.load(getApplication())
        } catch (_: Exception) {
          null
        }
      }
      nwcConfig = loadedNwc

      _uiState.update {
        it.copy(
          unlocked = true,
          connecting = false,
          dialDigits = "",
          dialStatus = null,
          gatePrompt = null,
          roomLabel = label,
          shareRoomSecret = shareableSecret,
          fingerprint = creds.bundle.fingerprint,
          epoch = creds.bundle.epoch,
          alias = alias,
          pubFp = identity.pubFp,
          modeLabel = client.modeLabel,
          totalHeight = room.height,
          folded = ChainEngine.foldBlocks(emptyList(), identity.pubFp, alias, verifiedPeers = verifiedPeers),
          decryptedMedia = emptyMap(),
          mediaUploadProgress = null,
          nwc = if (loadedNwc != null) {
            NwcUiState(
              connected = true,
              lud16 = loadedNwc.lud16,
              walletPubkey = loadedNwc.walletPubkey,
            )
          } else {
            NwcUiState()
          },
          notice = NoticeBanner(
            if (client.proxyUrl.isEmpty() && (client.relayUrl.isBlank() || !TransportClient.isLoopbackHost(java.net.URI(client.relayUrl).host.orEmpty()))) {
              "Connected via ${client.modeLabel} (DIRECT — IP visible without Tor)"
            } else {
              "Connected via ${client.modeLabel} · AES-256-GCM · P-256"
            },
          ),
        )
      }

      startLoops()
      maybeStartBleMeshForActiveSession()
      viewModelScope.launch {
        val price = client.fetchBtcPriceUsd()
        if (price != null) {
          _uiState.update { it.copy(btcUsd = price) }
        }
      }
      if (loadedNwc != null) {
        refreshNwcBalance()
      }
    } catch (e: Exception) {
      client.close()
      val msg = e.message ?: "unreachable"
      if (fromDialog) {
        _uiState.update { st ->
          st.copy(
            gatePrompt = st.gatePrompt?.copy(
              submitting = false,
              error = msg,
            ),
          )
        }
      } else {
        _uiState.update {
          it.copy(
            connecting = false,
            dialStatus = msg,
            notice = if (session != null) NoticeBanner(msg, true) else it.notice,
          )
        }
      }
    }
  }

  private fun startLoops() {
    pollJob?.cancel()
    ttlJob?.cancel()

    pollJob = viewModelScope.launch {
      while (isActive && session != null) {
        pullOnce()
        delay(2000L)
      }
    }

    ttlJob = viewModelScope.launch {
      while (isActive && session != null) {
        delay(1000L)
        syncMutex.withLock {
          val s = session ?: return@withLock
          val now = System.currentTimeMillis()
          val hasActiveDrop = decodedHistory.any { b ->
            val ttl = b.ttl ?: 0
            ttl > 0 && !b.burnedLocally
          }
          if (hasActiveDrop) {
            dagLedger.purgeExpired(now)
            val folded = ChainEngine.foldBlocks(
              decodedHistory,
              s.identity.pubFp,
              s.alias,
              now,
              localVerifications,
              showInvalid = _uiState.value.transportSettings.showInvalid,
              verifiedPeers = verifiedPeers,
            )
            for (i in decodedHistory.indices) {
              if (decodedHistory[i].height in folded.burnedHeights && !decodedHistory[i].burnedLocally) {
                decodedHistory[i] = decodedHistory[i].copy(text = "", meta = null, burnedLocally = true)
              }
            }
            _uiState.update { it.copy(folded = folded) }
            onFoldedUpdated(folded, s)
          }
        }
      }
    }
  }

  private fun handleBleAssembledBlock(assembled: BleAssembledBlock) {
    viewModelScope.launch {
      val openedItem = syncMutex.withLock {
        val active = session ?: return@launch
        val nowMs = System.currentTimeMillis()
        if (assembled.expiresAtMs != null && nowMs >= assembled.expiresAtMs) return@launch
        if (seenIds.contains(assembled.innerHash)) return@launch

        val wrapped = NostrWrappedBlock(
          innerHash = assembled.innerHash,
          ciphertext = assembled.ciphertext,
          iv = assembled.iv,
          createdAtSec = nowMs / 1000L,
          eventId = assembled.innerHash,
          outerPubkey = "",
        )
        processNostrWrappedBlocks(listOf(wrapped), fromBle = true).firstOrNull()?.let { active to it }
      } ?: return@launch

      val (active, item) = openedItem
      if (active.transport.isNostrMesh) {
        val mesh = active.transport.nostrMesh
        var bridged = false
        if (mesh != null) {
          try {
            mesh.publishSealedBlock(item.ciphertext, item.iv, active.bundle.tagKeyBytes)
            bridged = true
          } catch (_: Exception) {
          }
        }
        if (!bridged) {
          bleMeshTransport.queuePendingBridge(item.ciphertext, item.iv, assembled.expiresAtMs)
        }
      }
    }
  }

  private suspend fun processNostrWrappedBlocks(
    blocks: List<NostrWrappedBlock>,
    fromBle: Boolean = false,
  ): List<NostrWrappedBlock> {
    val active = session ?: return emptyList()
    val nowMs = System.currentTimeMillis()
    val curEpoch = active.bundle.epoch
    val pending = blocks.filter {
      !seenIds.contains(it.innerHash) && failedDecryptEpoch[it.innerHash] != curEpoch
    }
    if (pending.isEmpty()) return emptyList()

    val validOpenedForBridge = ArrayList<NostrWrappedBlock>()
    var remaining = pending
    for (pass in 0 until 4) {
      if (remaining.isEmpty()) break
      val curSession = session ?: return validOpenedForBridge
      val openedEntries = ArrayList<Pair<DagNode, RawBlock>>()
      val stillLocked = ArrayList<NostrWrappedBlock>()
      val currentAad = CryptoEngine.epochAad(curSession.bundle)

      withContext(Dispatchers.Default) {
        for (b in remaining) {
          var plain = CryptoEngine.openRaw(curSession.bundle.aesKeyBytes, b.ciphertext, b.iv, currentAad)
          if (plain == null && priorEpochKeys.isNotEmpty()) {
            for (entry in priorEpochKeys.values) {
              plain = CryptoEngine.openRaw(entry.aesKeyBytes, b.ciphertext, b.iv, entry.aad)
              if (plain != null) break
            }
          }
          if (plain != null) {
            val parsed = try {
              json.parseToJsonElement(plain) as? JsonObject
            } catch (_: Exception) {
              null
            }
            val tsPrim = parsed?.get("ts") as? JsonPrimitive
            val innerTs = tsPrim?.takeIf { !it.isString }?.longOrNull ?: (b.createdAtSec * 1000L)
            val vPrim = parsed?.get("v") as? JsonPrimitive
            val vNum = vPrim?.takeIf { !it.isString }?.intOrNull ?: 3
            val computedId = if (vNum == 4 && parsed != null) {
              try {
                CryptoEngine.computeBlockIdV4(parsed)
              } catch (_: Exception) {
                b.innerHash
              }
            } else {
              b.innerHash
            }
            val parents = (parsed?.get("parentHashes") as? JsonArray)
              ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
              .orEmpty()
            val powStr = (parsed?.get("clientPow") as? JsonPrimitive)?.contentOrNull.orEmpty()
            val rawRow = RawBlock(
              id = b.innerHash,
              height = 0L,
              alias = (parsed?.get("alias") as? JsonPrimitive)?.contentOrNull ?: "anon",
              kind = (parsed?.get("kind") as? JsonPrimitive)?.contentOrNull ?: "msg",
              ciphertext = b.ciphertext,
              iv = b.iv,
              prevHash = "",
              hash = b.innerHash,
              nonce = 0L,
              createdAt = java.time.Instant.ofEpochMilli(innerTs).toString(),
              hashVersion = 1,
              shredded = false,
            )
            val dagNode = DagNode(
              blockId = computedId,
              parentHashes = parents,
              ts = innerTs,
              clientPow = powStr,
            )
            openedEntries.add(dagNode to rawRow)
          } else {
            stillLocked.add(b)
          }
        }
      }

      if (openedEntries.isEmpty()) break
      openedEntries.forEach { failedDecryptEpoch.remove(it.second.id) }
      val byId = openedEntries.associate { it.first.blockId.lowercase(Locale.US) to it.second }
      val sortedNodes = DagLedger.sortDagNodes(
        openedEntries.map { it.first },
        dagLedger.burnedHashes.keys,
      )
      val sortedRows = sortedNodes.ordered.mapNotNull { node ->
        val r = byId[node.blockId] ?: return@mapNotNull null
        val assigned = nostrAssignedHeights.getOrPut(r.id) { ++nostrHeightCounter }
        r.copy(height = assigned)
      }

      val decoded = withContext(Dispatchers.Default) {
        ChainEngine.decodeRawBlocksWithRatchet(
          rows = sortedRows,
          bundle = curSession.bundle,
          myPubFp = curSession.identity.pubFp,
          myAlias = curSession.alias,
          graceKey = graceKey,
          nowMs = System.currentTimeMillis(),
          priorEpochKeys = priorEpochKeys,
          seenSenderSeq = seenSenderSeq,
          allowLegacyV2 = _uiState.value.transportSettings.allowLegacyV2,
          myIdentity = curSession.identity,
          burnedHashes = dagLedger.burnedHashes,
        )
      }
      if (session == null) return validOpenedForBridge
      val rawMap = sortedRows.associateBy { it.id }
      val decodedIds = decoded.blocks.mapTo(HashSet()) { it.id }
      for (r in sortedRows) {
        if (r.id !in decodedIds) {
          seenIds.add(r.id)
        }
      }
      val selfFpLower = curSession.identity.pubFp.lowercase(Locale.US)
      val mesh = curSession.transport.nostrMesh
      for (b in decoded.blocks) {
        if (!b.sigValid) forgedSigCount += 1
        seenIds.add(b.id)
        lastHeight = maxOf(lastHeight, b.height)
        decodedHistory.add(b)
        val rawRow = rawMap[b.id]
        val dagId = b.blockId
        if (b.sigValid && !b.replayAttack && dagId != null) {
          dagLedger.addBlock(
            DagNode(
              blockId = dagId,
              parentHashes = b.parentHashes,
              ts = ChainEngine.parseIsoMillis(b.createdAt) ?: nowMs,
              clientPow = b.clientPow.orEmpty(),
              expiresAtMs = b.expiresAtMs,
              sigValid = true,
              replayAttack = false,
            ),
            nowMs = nowMs,
            ciphertext = rawRow?.ciphertext,
            iv = rawRow?.iv,
          )
          if (rawRow != null) {
            val isNotExpired = b.expiresAtMs == null || nowMs < b.expiresAtMs
            if (isNotExpired) {
              if (!fromBle) {
                bleMeshTransport.markKnownFromInternet(rawRow.ciphertext, rawRow.iv)
                if (_uiState.value.transportSettings.bleMeshEnabled) {
                  bleMeshTransport.broadcastSealedBlock(rawRow.ciphertext, rawRow.iv, b.expiresAtMs)
                }
              } else {
                validOpenedForBridge.add(
                  NostrWrappedBlock(
                    innerHash = b.id,
                    ciphertext = rawRow.ciphertext,
                    iv = rawRow.iv,
                    createdAtSec = nowMs / 1000L,
                    eventId = b.id,
                    outerPubkey = "",
                  ),
                )
              }
            }
          }
          if (
            mesh != null &&
            b.kind == "dag_sync" &&
            b.pubFp?.lowercase(Locale.US) != selfFpLower &&
            respondedDagRequests.add(dagId)
          ) {
            val wants = (b.meta?.get("want") as? JsonArray)
              ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
              ?.take(4)
              .orEmpty()
            for (wHash in wants) {
              val gossipPair = dagLedger.getSealedForGossip(wHash, nowMs)
              if (gossipPair != null) {
                viewModelScope.launch {
                  try {
                    mesh.publishSealedBlock(
                      gossipPair.first,
                      gossipPair.second,
                      curSession.bundle.tagKeyBytes,
                    )
                  } catch (_: Exception) {
                  }
                }
              }
            }
          }
        }
      }
      reorderHistoryByDag()
      graceKey = decoded.graceKey
      priorEpochKeys.clear()
      priorEpochKeys.putAll(decoded.priorEpochKeys)
      if (decoded.ratcheted) {
        session = curSession.copy(bundle = decoded.bundle)
        curSession.bundle.wipe()
        sentSinceRekey = 0
        maybeStartBleMeshForActiveSession()
      }
      val s = session ?: return validOpenedForBridge
      val folded = ChainEngine.foldBlocks(
        decodedHistory,
        s.identity.pubFp,
        s.alias,
        localVerifications = localVerifications,
        showInvalid = _uiState.value.transportSettings.showInvalid,
        verifiedPeers = verifiedPeers,
      )
      _uiState.update {
        it.copy(
          epoch = s.bundle.epoch,
          totalHeight = maxOf(it.totalHeight, lastHeight),
          folded = folded,
        )
      }
      onFoldedUpdated(folded, s)
      remaining = stillLocked
      if (!decoded.ratcheted) break
    }
    val activeEpochAfter = session?.bundle?.epoch ?: curEpoch
    for (b in remaining) {
      failedDecryptEpoch[b.innerHash] = activeEpochAfter
    }
    return validOpenedForBridge
  }

  private suspend fun pullOnce() {
    syncMutex.withLock {
      val active = session ?: return@withLock
    val nowMs = System.currentTimeMillis()
    dagLedger.purgeExpired(nowMs)
    try {
      if (active.transport.isNostrMesh) {
        val mesh = active.transport.nostrMesh ?: return@withLock
        // Drain any offline BLE blocks queued for Tor/Nostr relay bridge
        val pendingBridge = bleMeshTransport.getPendingBridgeItems()
        for (item in pendingBridge) {
          try {
            mesh.publishSealedBlock(item.ciphertext, item.iv, active.bundle.tagKeyBytes)
            bleMeshTransport.markBridged(item.innerHash)
          } catch (_: Exception) {
            break
          }
        }
        val fetchRes = mesh.fetchSealedBlocks(active.bundle.tagKeyBytes, nostrSinceSec)
        if (fetchRes.healthyRelays > 0) {
          nostrSinceSec = maxOf(0L, (System.currentTimeMillis() / 1000L) - 900L)
        }
        _uiState.update {
          it.copy(
            nostrHealthyRelays = fetchRes.healthyRelays,
            nostrTotalRelays = fetchRes.queriedRelays,
          )
        }
        processNostrWrappedBlocks(fetchRes.blocks, fromBle = false)
        val missing = dagLedger.getOrderedState().missingParents
        val nowReq = System.currentTimeMillis()
        val need = missing.filter { h -> nowReq - (requestedDagParents[h] ?: 0L) > 60_000L }.take(4)
        if (need.isNotEmpty() && session != null) {
          need.forEach { requestedDagParents[it] = nowReq }
          viewModelScope.launch {
            commitEnvelopeSuspend(
              kind = "dag_sync",
              text = "dag backfill request",
              meta = buildJsonObject {
                put("want", buildJsonArray { need.forEach { add(JsonPrimitive(it)) } })
              },
              ttl = 30,
            )
          }
        }
        return
      }

      for (batch in 0 until 10) {
        val rows: List<RawBlock> = active.transport.fetchBlocks(active.bundle.fingerprint, lastHeight)
        if (rows.isEmpty()) break
        val ordered = rows.sortedBy { it.height }
        val fresh = ordered.filter { !seenIds.contains(it.id) }

        if (fresh.isNotEmpty()) {
          val curActive = session ?: return
          val decoded = withContext(Dispatchers.Default) {
            ChainEngine.decodeRawBlocksWithRatchet(
              rows = fresh,
              bundle = curActive.bundle,
              myPubFp = curActive.identity.pubFp,
              myAlias = curActive.alias,
              graceKey = graceKey,
              nowMs = System.currentTimeMillis(),
              priorEpochKeys = priorEpochKeys,
              seenSenderSeq = seenSenderSeq,
              allowLegacyV2 = _uiState.value.transportSettings.allowLegacyV2,
              myIdentity = curActive.identity,
              burnedHashes = dagLedger.burnedHashes,
            )
          }
          if (session == null) return@withLock
          val decodedById = decoded.blocks.associateBy { it.id }
          var hitDeferred = false
          for (r in fresh) {
            val b = decodedById[r.id]
            val defer = b != null && decoded.ratcheted && b.sealed && !b.shredded
            if (defer) {
              hitDeferred = true
              break
            }
            if (r.height != expectedNextHeight && localBrokenAt == null) {
              localBrokenAt = r.height
            }
            if (expectedPrevHash != null && r.prevHash != expectedPrevHash && localBrokenAt == null) {
              localBrokenAt = r.height
            }
            if (r.hashVersion == 2 && !r.shredded && r.ciphertext.isNotEmpty() && r.ciphertext != "__shredded__") {
              val tsMs = ChainEngine.parseIsoMillis(r.createdAt)
              if (tsMs == null || tsMs < 0L || !Regex("^[0-9a-fA-F]{64}$").matches(r.hash)) {
                if (localBrokenAt == null) localBrokenAt = r.height
              } else {
                val expectedSeed = CryptoEngine.canonicalBlockSeedV2(
                  prevHash = r.prevHash,
                  height = r.height,
                  alias = r.alias,
                  kind = r.kind,
                  ciphertext = r.ciphertext,
                  iv = r.iv,
                  createdAtMs = tsMs,
                  nonce = r.nonce,
                )
                if (CryptoEngine.sha256Hex(expectedSeed) != r.hash.lowercase(Locale.US) && localBrokenAt == null) {
                  localBrokenAt = r.height
                }
              }
            }
            if (r.hash.isNotEmpty()) expectedPrevHash = r.hash
            expectedNextHeight = r.height + 1L
            seenIds.add(r.id)
            lastHeight = maxOf(lastHeight, r.height)
            if (b != null) {
              if (!b.sigValid) forgedSigCount += 1
              decodedHistory.add(b)
              val dagId = b.blockId
              if (b.sigValid && !b.replayAttack && dagId != null) {
                dagLedger.addBlock(
                  DagNode(
                    blockId = dagId,
                    parentHashes = b.parentHashes,
                    ts = ChainEngine.parseIsoMillis(b.createdAt) ?: nowMs,
                    clientPow = b.clientPow.orEmpty(),
                    expiresAtMs = b.expiresAtMs,
                    sigValid = true,
                    replayAttack = false,
                  ),
                  nowMs = nowMs,
                  ciphertext = r.ciphertext,
                  iv = r.iv,
                )
              }
            }
          }
          graceKey = decoded.graceKey
          priorEpochKeys.clear()
          priorEpochKeys.putAll(decoded.priorEpochKeys)
          if (decoded.ratcheted) {
            session = curActive.copy(bundle = decoded.bundle)
            curActive.bundle.wipe()
            sentSinceRekey = 0
          }
          val s = session ?: return@withLock
          val folded = ChainEngine.foldBlocks(
            decodedHistory,
            s.identity.pubFp,
            s.alias,
            localVerifications = localVerifications,
            showInvalid = _uiState.value.transportSettings.showInvalid,
            verifiedPeers = verifiedPeers,
          )
          _uiState.update {
            it.copy(
              epoch = s.bundle.epoch,
              totalHeight = maxOf(it.totalHeight, lastHeight),
              folded = folded,
            )
          }
          onFoldedUpdated(folded, s)
          if (hitDeferred) break
        }
        if (rows.size < 500) break
      }
    } catch (_: Exception) {
      // Silent retry on next poll tick
    }
    }
  }

  fun openPaySheet(tab: String?) {
    _uiState.update { it.copy(paySheetInitialTab = tab) }
  }

  fun dismissNotice() {
    _uiState.update { it.copy(notice = null) }
  }

  fun submitInput(rawInput: String) {
    val active = session ?: return
    val state = _uiState.value.folded
    val parsed = BtcEngine.parseCommand(rawInput) { targetAlias ->
      val lower = targetAlias.lowercase(Locale.US)
      val matches = state.peers.values.filter { it.alias.lowercase(Locale.US) == lower }
      if (matches.size == 1) {
        val fp = matches[0].pubFp
        fp to state.wallets[fp]?.address
      } else {
        null
      }
    }

    when (parsed) {
      is ParsedCommand.Error -> _uiState.update { it.copy(notice = NoticeBanner(parsed.message, true)) }
      is ParsedCommand.OpenPaySheet -> openPaySheet(parsed.tab)
      is ParsedCommand.Commit -> {
        if (rateLimiter.tryAcquireMessageSend() is RateLimitResult.Throttled) {
          _uiState.update { it.copy(notice = NoticeBanner("Sending too fast — wait a moment", true)) }
          return
        }
        if (parsed.kind == "pay") {
          val toPubFp = parsed.meta?.get("toPubFp")?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US)
          if (
            !toPubFp.isNullOrEmpty() &&
            toPubFp != active.identity.pubFp.lowercase(Locale.US) &&
            !verifiedPeers.contains(toPubFp) &&
            !_uiState.value.transportSettings.allowUnverifiedPay
          ) {
            val safety = ChainEngine.computePeerSafetyNumber(toPubFp)
            _uiState.update {
              it.copy(
                notice = NoticeBanner(
                  "⚠ UNVERIFIED KEY (safety $safety) — Blocked payment to unverified key. Verify via /verifypeer first.",
                  true,
                ),
              )
            }
            return
          }
        }
        if (parsed.kind == "split") {
          val sats = parsed.meta?.get("sats")?.jsonPrimitive?.longOrNull
          if (sats != null && sats > 0L) {
            val (snapParticipants, snapCount, snapPerPeer) =
              ChainEngine.createSplitSnapshot(state, sats, active.identity.pubFp)
            val enrichedMeta = buildJsonObject {
              parsed.meta.forEach { (k, v) -> put(k, v) }
              put("participants", buildJsonArray { snapParticipants.forEach { add(JsonPrimitive(it)) } })
              put("participantCount", JsonPrimitive(snapCount))
              put("perPeerSats", JsonPrimitive(snapPerPeer))
            }
            sendEnvelope(parsed.kind, parsed.text, enrichedMeta, parsed.ttl)
          } else {
            sendEnvelope(parsed.kind, parsed.text, parsed.meta, parsed.ttl)
          }
        } else {
          sendEnvelope(parsed.kind, parsed.text, parsed.meta, parsed.ttl)
        }
      }
      is ParsedCommand.VerifyTx -> verifyTxOnChain(parsed.height, parsed.txid, parsed.blockHash)
      is ParsedCommand.Settle -> settleBlock(parsed.height)
      is ParsedCommand.Local -> handleLocalCommand(parsed.command, parsed.rest, active)
    }
  }

  private fun handleLocalCommand(cmd: String, rest: String, active: VaultSession) {
    when (cmd) {
      "/lock" -> panicLock()
      "/nuke" -> nukeAll()
      "/tor" -> {
        val arg = rest.trim().lowercase(Locale.US)
        val settings = _uiState.value.transportSettings
        when (arg) {
          "", "status" -> {
            val stText = when (settings.torMode) {
              TorMode.DIRECT -> "Tor OFF (Direct mode — IP visible). Use /tor on to enable."
              TorMode.EXTERNAL_PROXY -> "Tor active (external proxy ${settings.proxyUrl})"
              TorMode.BUILTIN -> when (val ts = torRuntime.state.value) {
                is TorState.Ready -> "Built-in Tor active (${ts.proxyUrl}) · Kill switch ON"
                is TorState.Starting -> "Built-in Tor starting (${ts.percent}%)… · Kill switch ON"
                is TorState.Error -> "Built-in Tor error: ${ts.message} · Kill switch blocking traffic"
                is TorState.Stopped -> "Built-in Tor stopped"
              }
            }
            _uiState.update { it.copy(notice = NoticeBanner(stText, settings.torMode == TorMode.DIRECT)) }
          }
          "off", "direct" -> setTorMode(TorMode.DIRECT)
          "on", "builtin" -> setTorMode(TorMode.BUILTIN)
          else -> _uiState.update { it.copy(notice = NoticeBanner("usage: /tor [on|off|status]", true)) }
        }
      }
      "/clear" -> {
        decodedHistory.clear()
        _uiState.update {
          it.copy(
            folded = ChainEngine.foldBlocks(emptyList(), active.identity.pubFp, active.alias, verifiedPeers = verifiedPeers),
            notice = NoticeBanner("Local view wiped (chain untouched)"),
          )
        }
      }
      "/nick" -> {
        val next = rest.trim().replace(Regex("[^\\w-]"), "").take(24)
        if (next.isEmpty()) {
          _uiState.update { it.copy(notice = NoticeBanner("usage: /nick <alias>", true)) }
        } else {
          session = active.copy(alias = next)
          val folded = ChainEngine.foldBlocks(
            decodedHistory,
            active.identity.pubFp,
            next,
            localVerifications = localVerifications,
            showInvalid = _uiState.value.transportSettings.showInvalid,
            verifiedPeers = verifiedPeers,
          )
          _uiState.update {
            it.copy(alias = next, folded = folded, notice = NoticeBanner("Alias rotated → @$next"))
          }
        }
      }
      "/who" -> {
        val selfFp = active.identity.pubFp.lowercase(Locale.US)
        val peers = _uiState.value.folded.peers.values
        val summary = peers.joinToString(" · ") { p ->
          val tag = when {
            p.pubFp.lowercase(Locale.US) == selfFp -> "you"
            verifiedPeers.contains(p.pubFp.lowercase(Locale.US)) -> "verified"
            else -> "unverified"
          }
          "@${p.alias}#${p.pubFp.take(4)} ($tag)"
        }
        _uiState.update { it.copy(notice = NoticeBanner("Peers (${peers.size}): $summary")) }
      }
      "/verifypeer" -> {
        val selfFp = active.identity.pubFp.lowercase(Locale.US)
        val otherPeers = _uiState.value.folded.peers.values
          .filter { it.pubFp.lowercase(Locale.US) != selfFp }
          .sortedBy { it.pubFp }
        if (rest.isBlank()) {
          if (otherPeers.isEmpty()) {
            _uiState.update { it.copy(notice = NoticeBanner("No other peers observed yet")) }
          } else {
            val lines = otherPeers.mapIndexed { idx, p ->
              val safety = ChainEngine.computePeerSafetyNumber(p.pubFp)
              val mark = if (verifiedPeers.contains(p.pubFp.lowercase(Locale.US))) "✓" else "⚠"
              "#${idx + 1} @${p.alias}: $safety ($mark)"
            }
            _uiState.update {
              it.copy(notice = NoticeBanner("Peers: ${lines.joinToString(" · ")} · /verifypeer #N confirm"))
            }
          }
        } else {
          val tokens = rest.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
          val confirm = tokens.size >= 2 && tokens.last().lowercase(Locale.US) in setOf("confirm", "yes", "verify")
          val selector = if (confirm) tokens.dropLast(1).joinToString(" ").trim() else rest.trim()
          val matched = when {
            Regex("^#?\\d+$").matches(selector) -> {
              val idx = selector.removePrefix("#").toIntOrNull()?.minus(1) ?: -1
              if (idx in otherPeers.indices) otherPeers[idx] else null
            }
            Regex("^[0-9a-fA-F]{64}$").matches(selector) -> {
              otherPeers.firstOrNull { it.pubFp.equals(selector, ignoreCase = true) }
            }
            else -> {
              val name = selector.removePrefix("@").lowercase(Locale.US)
              val ms = otherPeers.filter { it.alias.lowercase(Locale.US) == name }
              if (ms.size == 1) ms[0] else null
            }
          }
          if (matched == null) {
            _uiState.update { it.copy(notice = NoticeBanner("Peer not found — run /verifypeer to list", true)) }
          } else if (!confirm) {
            val safety = ChainEngine.computePeerSafetyNumber(matched.pubFp)
            _uiState.update {
              it.copy(notice = NoticeBanner("Safety for @${matched.alias}: $safety — run /verifypeer $selector confirm"))
            }
          } else {
            verifyPeer(matched.pubFp)
          }
        }
      }
      "/verify" -> verifyChainIntegrity()
      "/ttl" -> {
        val arg = rest.trim().lowercase(Locale.US)
        if (arg.isEmpty()) {
          val cur = _uiState.value.defaultTtlSeconds
          val txt = if (cur != null) "Default burn TTL: ${cur}s (/ttl <5s..24h|off>)" else "Default burn TTL: off"
          _uiState.update { it.copy(notice = NoticeBanner(txt)) }
        } else if (arg == "off" || arg == "0" || arg == "none") {
          userSetExplicitTtl = true
          _uiState.update { it.copy(defaultTtlSeconds = null, notice = NoticeBanner("Default message auto-burn disabled (media defaults to 1h)")) }
        } else {
          val parsedTtl = BtcEngine.parseTtlSeconds(arg) ?: arg.toIntOrNull()?.coerceIn(5, 86400)
          if (parsedTtl == null || parsedTtl < 5) {
            _uiState.update { it.copy(notice = NoticeBanner("usage: /ttl <5s..24h|off>", true)) }
          } else {
            userSetExplicitTtl = true
            _uiState.update { it.copy(defaultTtlSeconds = parsedTtl, notice = NoticeBanner("Default burn TTL → ${parsedTtl}s")) }
          }
        }
      }
      "/invite" -> {
        val inv = _uiState.value.shareRoomSecret
        if (!inv.isNullOrEmpty()) {
          _uiState.update { it.copy(notice = NoticeBanner("Invite: $inv")) }
        } else {
          _uiState.update { it.copy(notice = NoticeBanner("Room #${_uiState.value.roomLabel} · fp ${active.bundle.fingerprint.take(12)}…")) }
        }
      }
      "/revoke" -> {
        val selfFp = active.identity.pubFp.lowercase(Locale.US)
        val otherPeers = _uiState.value.folded.peers.values
          .filter { it.pubFp.lowercase(Locale.US) != selfFp }
          .sortedBy { it.pubFp }
        val selector = rest.trim()
        if (selector.isEmpty()) {
          _uiState.update { it.copy(notice = NoticeBanner("usage: /revoke <#N|@alias|pubFp>", true)) }
          return
        }
        val matched = when {
          Regex("^#?\\d+$").matches(selector) -> {
            val idx = selector.removePrefix("#").toIntOrNull()?.minus(1) ?: -1
            if (idx in otherPeers.indices) otherPeers[idx] else null
          }
          Regex("^[0-9a-fA-F]{64}$").matches(selector) -> {
            otherPeers.firstOrNull { it.pubFp.equals(selector, ignoreCase = true) }
          }
          else -> {
            val name = selector.removePrefix("@").lowercase(Locale.US)
            val ms = otherPeers.filter { it.alias.lowercase(Locale.US) == name }
            if (ms.size == 1) ms[0] else null
          }
        }
        if (matched == null) {
          _uiState.update { it.copy(notice = NoticeBanner("Peer not found — run /verifypeer to list", true)) }
          return
        }
        revokePeerAndRekey(matched.pubFp, matched.alias)
      }
      "/rekey" -> {
        val arg = rest.trim().lowercase(Locale.US)
        if (arg.startsWith("auto")) {
          val sub = arg.removePrefix("auto").trim()
          if (sub.isEmpty()) {
            val n = _uiState.value.autoRekeyEvery
            _uiState.update { it.copy(notice = NoticeBanner(if (n > 0) "Auto-rekey: every $n messages" else "Auto-rekey: off")) }
          } else if (sub == "off" || sub == "0") {
            _uiState.update { it.copy(autoRekeyEvery = 0, notice = NoticeBanner("Auto-rekey disabled")) }
          } else {
            val n = sub.toIntOrNull()
            if (n == null || n !in 1..1000) {
              _uiState.update { it.copy(notice = NoticeBanner("usage: /rekey [pcs|psk|auto <1..1000|off>]", true)) }
            } else {
              _uiState.update { it.copy(autoRekeyEvery = n, notice = NoticeBanner("Auto-rekey → every $n messages")) }
            }
          }
        } else if (arg == "psk") {
          triggerRekey("manual", forceMode = "psk")
        } else {
          triggerRekey("manual", forceMode = "pcs")
        }
      }
      "/help" -> {
        _uiState.update {
          it.copy(notice = NoticeBanner("Commands: /pay /split /wallet /verifytx /ttl /drop /rekey /revoke /invite /tor /verify /lock /nuke"))
        }
      }
    }
  }

  fun revokePeerAndRekey(pubFp: String, aliasName: String = "peer") {
    val norm = pubFp.trim().lowercase(Locale.US)
    if (!Regex("^[0-9a-f]{64}$").matches(norm)) return
    verifiedPeers.remove(norm)
    val s = session
    if (s != null) {
      val folded = ChainEngine.foldBlocks(
        decodedHistory,
        s.identity.pubFp,
        s.alias,
        localVerifications = localVerifications,
        showInvalid = _uiState.value.transportSettings.showInvalid,
        verifiedPeers = verifiedPeers,
      )
      _uiState.update {
        it.copy(
          folded = folded,
          notice = NoticeBanner("⚠ Revoked @$aliasName — rotating epoch key via PCS…"),
        )
      }
    }
    triggerRekey("revoke", forceMode = "pcs")
  }

  private fun reorderHistoryByDag() {
    val orderedIds = dagLedger.getOrderedState().ordered.map { it.blockId }
    if (orderedIds.isEmpty() || decodedHistory.size <= 1) return
    val rank = HashMap<String, Int>(orderedIds.size)
    orderedIds.forEachIndexed { idx, id -> rank[id] = idx }
    decodedHistory.sortWith(
      compareBy<DecodedBlock>(
        { b -> if (b.blockId != null && rank.containsKey(b.blockId)) 0 else 1 },
        { b -> b.blockId?.let { rank[it] } ?: 0 },
        { it.height },
      ),
    )
  }

  private suspend fun commitEnvelopeSuspend(
    kind: String,
    text: String,
    meta: JsonObject? = null,
    ttl: Int? = null,
    pullAfter: Boolean = true,
  ): Boolean = commitEnvelopeWithError(
    kind = kind,
    text = text,
    meta = meta,
    ttl = ttl,
    pullAfter = pullAfter,
    setNoticeOnError = true,
    maxTransientRetries = 0,
    allowCompactFallback = false,
  ) == null

  private suspend fun commitEnvelopeWithError(
    kind: String,
    text: String,
    meta: JsonObject? = null,
    ttl: Int? = null,
    pullAfter: Boolean = true,
    setNoticeOnError: Boolean = true,
    maxTransientRetries: Int = 0,
    allowCompactFallback: Boolean = false,
    fixedExpiresAtMs: Long? = null,
  ): String? {
    val active = session ?: return "Session closed"
    val defaultTtl = _uiState.value.defaultTtlSeconds
    val effectiveTtl = ttl ?: if (kind !in PERSISTENT_KINDS) defaultTtl else null

    return try {
      val bleEnabled = _uiState.value.transportSettings.bleMeshEnabled
      val (sealed, createdExpiresAtMs, relayTtlSeconds) = withContext(Dispatchers.Default) {
        val clientSeq = CryptoEngine.randomHex(12)
        val ts = System.currentTimeMillis()
        if (fixedExpiresAtMs != null && ts >= fixedExpiresAtMs) {
          throw IllegalStateException("Media burn timer elapsed before upload completed")
        }
        val expiresAtMs = fixedExpiresAtMs
          ?: if (effectiveTtl != null && effectiveTtl > 0) ts + effectiveTtl.toLong() * 1000L else null
        val remainingTtlSec = if (fixedExpiresAtMs != null) {
          (((fixedExpiresAtMs - ts) + 999L) / 1000L).toInt().coerceIn(1, 86400)
        } else {
          effectiveTtl
        }
        val parentHashes = dagLedger.getParentHashes(4)
        val canonical = CryptoEngine.canonicalEnvelopeV4(
          version = 4,
          kind = kind,
          alias = active.alias,
          pubFp = active.identity.pubFp,
          clientSeq = clientSeq,
          t = text,
          meta = meta,
          ttl = remainingTtlSec,
          expiresAtMs = expiresAtMs,
          epoch = active.bundle.epoch,
          parentHashes = parentHashes,
          ts = ts,
          encPub = active.identity.encPub,
          roomFp = active.bundle.fingerprint,
        )
        val sig = CryptoEngine.signEnvelope(active.identity.privateKey, canonical)
        val pow = CryptoEngine.mineClientCommitment(clientSeq, 2)
        val env = PayloadV4(
          v = 4,
          kind = kind,
          t = text,
          alias = active.alias,
          pub = active.identity.pub,
          pubFp = active.identity.pubFp,
          encPub = active.identity.encPub,
          sig = sig,
          clientSeq = clientSeq,
          clientNonce = pow.nonce,
          clientPow = pow.hash,
          ts = ts,
          parentHashes = parentHashes,
          ttl = remainingTtlSec,
          expiresAtMs = expiresAtMs,
          epoch = active.bundle.epoch,
          meta = meta,
        )
        val envObj = json.parseToJsonElement(json.encodeToString(env)).jsonObject
        val blockId = CryptoEngine.computeBlockIdV4(envObj)
        val fullObj = JsonObject(envObj + ("blockId" to JsonPrimitive(blockId)))
        val envJson = json.encodeToString(JsonObject.serializer(), fullObj)
        Triple(
          CryptoEngine.sealRaw(
            keyBytes = active.bundle.aesKeyBytes,
            jsonString = envJson,
            aad = CryptoEngine.epochAad(active.bundle),
          ),
          expiresAtMs,
          remainingTtlSec,
        )
      }

      if (bleEnabled) {
        bleMeshTransport.broadcastSealedBlock(sealed.ciphertext, sealed.iv, createdExpiresAtMs)
      }

      if (active.transport.isNostrMesh) {
        var attempt = 0
        while (true) {
          try {
            active.transport.nostrMesh!!.publishSealedBlock(
              ciphertext = sealed.ciphertext,
              iv = sealed.iv,
              tagKeyBytes = active.bundle.tagKeyBytes,
            )
            break
          } catch (pubErr: Exception) {
            if (bleEnabled) {
              val innerHash = NostrMeshProtocol.computeInnerPayloadHash(sealed.ciphertext, sealed.iv)
              bleMeshTransport.queuePendingBridge(sealed.ciphertext, sealed.iv, createdExpiresAtMs)
              syncMutex.withLock {
                processNostrWrappedBlocks(
                  listOf(
                    NostrWrappedBlock(
                      innerHash = innerHash,
                      ciphertext = sealed.ciphertext,
                      iv = sealed.iv,
                      createdAtSec = System.currentTimeMillis() / 1000L,
                      eventId = innerHash,
                      outerPubkey = "",
                    ),
                  ),
                  fromBle = true,
                )
              }
              return null
            }
            val msg = pubErr.message ?: "error"
            if (
              attempt < maxTransientRetries &&
              session === active &&
              MediaUploadPolicy.shouldRetryTransient(msg, allowCompactFallback = allowCompactFallback)
            ) {
              attempt += 1
              delay(400L * attempt)
              if (session !== active) return "Session closed"
              continue
            }
            throw pubErr
          }
        }
      } else {
        active.transport.commitBlock(
          codeHash = active.bundle.fingerprint,
          blindedAlias = CryptoEngine.ephemeralBlockAlias(),
          ciphertext = sealed.ciphertext,
          iv = sealed.iv,
          ttlSeconds = relayTtlSeconds,
        )
      }
      if (pullAfter) {
        pullOnce()
      }
      null
    } catch (e: Exception) {
      val reason = e.message ?: "error"
      if (setNoticeOnError && kind != "dag_sync" && session === active) {
        _uiState.update { it.copy(notice = NoticeBanner("Rejected: $reason", true)) }
      }
      reason
    }
  }

  private fun onFoldedUpdated(folded: FoldedChainState, active: VaultSession) {
    val settings = _uiState.value.transportSettings
    if (folded.callSignals.isNotEmpty()) {
      callSessionManager.onSignalsObserved(
        signals = folded.callSignals,
        myPubFp = active.identity.pubFp,
        myEncPrivBytes = active.identity.encPrivBytes,
        roomFp = active.bundle.fingerprint,
        verifiedPeers = verifiedPeers,
        torMode = settings.torMode,
        proxyUrl = settings.proxyUrl,
      )
    }

    val toEvict = ArrayList<String>()
    val toDecrypt = ArrayList<io.openbit.state.MediaAssemblyEntry>()
    synchronized(mediaDecryptLock) {
      for ((mediaId, entry) in folded.mediaItems) {
        val m = entry.manifest ?: continue
        if (m.burned) {
          if (decryptedMediaCache.containsKey(mediaId)) {
            toEvict.add(mediaId)
          }
          continue
        }
        if (entry.isComplete && !decryptedMediaCache.containsKey(mediaId)) {
          toDecrypt.add(entry)
        }
      }
      if (toEvict.isNotEmpty()) {
        for (id in toEvict) {
          decryptedMediaCache.remove(id)?.let { java.util.Arrays.fill(it.bytes, 0) }
          voiceAudioManager.wipeDecryptedMedia(id)
        }
        _uiState.update { it.copy(decryptedMedia = decryptedMediaCache.toMap()) }
      }
    }

    if (toDecrypt.isNotEmpty()) {
      val roomFp = active.bundle.fingerprint
      viewModelScope.launch(Dispatchers.Default) {
        var addedAny = false
        for (entry in toDecrypt) {
          val m = entry.manifest ?: continue
          val plain = MediaAssembler.reassembleMedia(entry, roomFp) ?: continue
          synchronized(mediaDecryptLock) {
            if (session?.bundle?.fingerprint == roomFp && !decryptedMediaCache.containsKey(m.mediaId)) {
              while (decryptedMediaCache.size >= 24) {
                val oldest = decryptedMediaCache.keys.firstOrNull() ?: break
                decryptedMediaCache.remove(oldest)?.let { java.util.Arrays.fill(it.bytes, 0) }
              }
              decryptedMediaCache[m.mediaId] = DecryptedMediaBlob(
                mediaId = m.mediaId,
                plainSha256 = m.plainSha256,
                bytes = plain,
              )
              addedAny = true
            } else {
              java.util.Arrays.fill(plain, 0)
            }
          }
        }
        if (addedAny) {
          val snapshot = synchronized(mediaDecryptLock) { decryptedMediaCache.toMap() }
          _uiState.update { it.copy(decryptedMedia = snapshot) }
        }
      }
    }
  }

  private fun clearPendingCameraFile() {
    val f = pendingCameraFile
    pendingCameraFile = null
    if (f != null) {
      try {
        if (f.exists()) {
          val len = f.length().toInt().coerceIn(0, 1024 * 1024)
          if (len > 0) f.writeBytes(ByteArray(len))
          f.delete()
        }
      } catch (_: Exception) {
      }
    }
  }

  fun createCameraTempUri(): Uri? {
    if (session == null) return null
    clearPendingCameraFile()
    val file = mediaTempCache.createCameraTempFile()
    pendingCameraFile = file
    val app = getApplication<Application>()
    return FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", file)
  }

  fun onCameraCaptureResult(success: Boolean) {
    val file = pendingCameraFile
    pendingCameraFile = null
    if (!success || file == null || !file.exists()) {
      if (file != null) {
        try {
          file.delete()
        } catch (_: Exception) {
        }
      }
      return
    }
    if (session == null || _uiState.value.sending) {
      try {
        file.delete()
      } catch (_: Exception) {
      }
      return
    }
    val acquiredAt = System.currentTimeMillis()
    val mediaLimit = rateLimiter.tryAcquireMediaUpload(acquiredAt)
    if (mediaLimit is RateLimitResult.Throttled) {
      try {
        file.delete()
      } catch (_: Exception) {
      }
      _uiState.update {
        it.copy(notice = NoticeBanner("Upload limit reached (3/min) — wait ${mediaLimit.retryAfterSeconds}s", true))
      }
      return
    }
    _uiState.update { it.copy(sending = true) }
    viewModelScope.launch {
      var uploadedAttempted = false
      try {
        val compact = _uiState.value.transportSettings.bleMeshEnabled
        val maxImgBytes = if (compact) ClientRateLimiter.MAX_BLE_IMAGE_BYTES else CryptoEngine.MAX_MEDIA_IMAGE_BYTES
        val processed = withContext(Dispatchers.IO) {
          MediaProcessor.processImageFileAndWipe(getApplication(), file, compactMode = compact, maxBytes = maxImgBytes)
        }
        uploadedAttempted = true
        sendProcessedImage(processed, maxBytes = maxImgBytes)
      } catch (e: Exception) {
        if (!uploadedAttempted) rateLimiter.refundMediaUpload(acquiredAt)
        _uiState.update {
          it.copy(notice = NoticeBanner("Camera photo failed: ${e.message ?: "error"}", true))
        }
      } finally {
        _uiState.update { it.copy(sending = false, mediaUploadProgress = null) }
      }
    }
  }

  fun sendImageFromUri(uri: Uri) {
    if (session == null || _uiState.value.sending) return
    val acquiredAt = System.currentTimeMillis()
    val mediaLimit = rateLimiter.tryAcquireMediaUpload(acquiredAt)
    if (mediaLimit is RateLimitResult.Throttled) {
      _uiState.update {
        it.copy(notice = NoticeBanner("Upload limit reached (3/min) — wait ${mediaLimit.retryAfterSeconds}s", true))
      }
      return
    }
    _uiState.update { it.copy(sending = true) }
    viewModelScope.launch {
      var uploadedAttempted = false
      try {
        val compact = _uiState.value.transportSettings.bleMeshEnabled
        val maxImgBytes = if (compact) ClientRateLimiter.MAX_BLE_IMAGE_BYTES else CryptoEngine.MAX_MEDIA_IMAGE_BYTES
        val processed = withContext(Dispatchers.IO) {
          MediaProcessor.processImageUri(getApplication(), uri, compactMode = compact, maxBytes = maxImgBytes)
        }
        uploadedAttempted = true
        sendProcessedImage(processed, maxBytes = maxImgBytes)
      } catch (e: Exception) {
        if (!uploadedAttempted) rateLimiter.refundMediaUpload(acquiredAt)
        _uiState.update {
          it.copy(notice = NoticeBanner("Photo failed: ${e.message ?: "error"}", true))
        }
      } finally {
        _uiState.update { it.copy(sending = false, mediaUploadProgress = null) }
      }
    }
  }

  private suspend fun uploadChunkedMedia(
    rawBytes: ByteArray,
    maxBytes: Int,
    label: String,
    manifestKind: String,
    manifestText: (totalBytes: Int) -> String,
    buildManifestMeta: (PreparedMediaUpload, Int) -> JsonObject,
  ) {
    val active = session ?: return
    val useNostrPacing = active.transport.isNostrMesh && !_uiState.value.transportSettings.bleMeshEnabled
    val mediaTtlSec = resolveMediaTtlSeconds()
    val synchronizedExpiresAtMs = System.currentTimeMillis() + mediaTtlSec.toLong() * 1000L
    var chunkSize = CryptoEngine.MEDIA_CHUNK_BYTES
    var initialFailure: Pair<Int, String>? = null
    while (true) {
      if (session !== active) return
      val isCompactAttempt = chunkSize == MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES
      val canFallbackCompact =
        chunkSize > MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES &&
          rawBytes.size <= MediaUploadPolicy.MAX_COMPACT_MEDIA_BYTES
      val prepared = withContext(Dispatchers.Default) {
        MediaAssembler.prepareEncryptedChunks(
          rawBytes = rawBytes,
          roomFp = active.bundle.fingerprint,
          maxBytes = maxBytes,
          chunkSize = chunkSize,
        )
      }
      try {
        val total = prepared.chunks.size
        _uiState.update { it.copy(mediaUploadProgress = 0 to total) }
        for (i in prepared.chunks.indices) {
          if (session !== active) return
          if (isCompactAttempt && useNostrPacing && i > 0) {
            delay(MediaUploadPolicy.COMPACT_CHUNK_PACING_MS)
            if (session !== active) return
          }
          val box = prepared.chunks[i]
          val err = commitEnvelopeWithError(
            kind = "media_chunk",
            text = "",
            meta = buildJsonObject {
              put("mediaId", JsonPrimitive(prepared.mediaId))
              put("idx", JsonPrimitive(i))
              put("total", JsonPrimitive(total))
              put("iv", JsonPrimitive(box.iv))
              put("ct", JsonPrimitive(box.ct))
              put("sha256", JsonPrimitive(box.cipherSha256))
            },
            ttl = mediaTtlSec,
            pullAfter = false,
            setNoticeOnError = false,
            maxTransientRetries = 1,
            allowCompactFallback = i == 0 && canFallbackCompact,
            fixedExpiresAtMs = synchronizedExpiresAtMs,
          )
          if (err != null) {
            if (i == 0 && canFallbackCompact && session === active && MediaUploadPolicy.shouldFallbackToCompact(err)) {
              initialFailure = total to err
              chunkSize = MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES
              prepared.wipe()
              break
            }
            if (session === active) {
              val sizeHint = if (
                i == 0 &&
                chunkSize > MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES &&
                rawBytes.size > MediaUploadPolicy.MAX_COMPACT_MEDIA_BYTES &&
                MediaUploadPolicy.isSizeRejection(err)
              ) {
                " (${maxOf(1, (rawBytes.size + 1023) / 1024)} KB exceeds 128 KB compact limit)"
              } else {
                ""
              }
              val priorHint = initialFailure?.let { (stdTotal, stdErr) ->
                " (after standard chunk 1/$stdTotal failed: ${MediaUploadPolicy.summarizeError(stdErr)})"
              }.orEmpty()
              _uiState.update {
                it.copy(
                  notice = NoticeBanner(
                    MediaUploadPolicy.formatChunkError(label, i + 1, total, err) + sizeHint + priorHint,
                    true,
                  ),
                )
              }
            }
            return
          }
          _uiState.update { it.copy(mediaUploadProgress = (i + 1) to total) }
          if (i == prepared.chunks.lastIndex) {
            if (session !== active) return
            val manifestErr = commitEnvelopeWithError(
              kind = manifestKind,
              text = manifestText(prepared.totalBytes),
              meta = buildManifestMeta(prepared, total),
              ttl = mediaTtlSec,
              pullAfter = true,
              setNoticeOnError = false,
              maxTransientRetries = 1,
              allowCompactFallback = false,
              fixedExpiresAtMs = synchronizedExpiresAtMs,
            )
            if (manifestErr == null) {
              sentSinceRekey += 1
              val rekeyThreshold = _uiState.value.autoRekeyEvery
              if (rekeyThreshold > 0 && sentSinceRekey >= rekeyThreshold && !rekeyInFlight) {
                sentSinceRekey = 0
                triggerRekey("auto")
              }
            } else if (session === active) {
              _uiState.update {
                it.copy(
                  notice = NoticeBanner(
                    "$label manifest failed ($total/$total chunks sent): $manifestErr",
                    true,
                  ),
                )
              }
            }
            return
          }
        }
      } finally {
        prepared.wipe()
      }
    }
  }

  private suspend fun sendProcessedImage(
    processed: io.openbit.media.ProcessedImageResult,
    maxBytes: Int = CryptoEngine.MAX_MEDIA_IMAGE_BYTES,
  ) {
    try {
      uploadChunkedMedia(
        rawBytes = processed.bytes,
        maxBytes = maxBytes,
        label = "Photo",
        manifestKind = "image",
        manifestText = { totalBytes ->
          val kb = maxOf(1, (totalBytes + 1023) / 1024)
          "📷 Photo (${processed.width}×${processed.height} · $kb KB)"
        },
        buildManifestMeta = { prepared, total ->
          buildJsonObject {
            put("mediaId", JsonPrimitive(prepared.mediaId))
            put("mediaType", JsonPrimitive("image"))
            put("mime", JsonPrimitive(processed.mime))
            put("fileKey", JsonPrimitive(prepared.fileKeyB64))
            put("totalBytes", JsonPrimitive(prepared.totalBytes))
            put("totalChunks", JsonPrimitive(total))
            put("plainSha256", JsonPrimitive(prepared.plainSha256))
            put("width", JsonPrimitive(processed.width))
            put("height", JsonPrimitive(processed.height))
            if (!processed.thumbB64.isNullOrEmpty()) {
              put("thumb", JsonPrimitive(processed.thumbB64))
            }
          }
        },
      )
    } finally {
      java.util.Arrays.fill(processed.bytes, 0)
    }
  }

  fun startVoiceRecording() {
    if (session == null || _uiState.value.sending) return
    val maxMs = if (_uiState.value.transportSettings.bleMeshEnabled) {
      VoiceAudioManager.BLE_MAX_DURATION_MS
    } else {
      VoiceAudioManager.STANDARD_MAX_DURATION_MS
    }
    val started = voiceAudioManager.startRecording(maxDurationMs = maxMs) { note ->
      sendRecordedVoiceNote(note)
    }
    if (!started) {
      _uiState.update { it.copy(notice = NoticeBanner("Unable to start microphone recorder", true)) }
    }
  }

  fun stopAndSendVoiceRecording() {
    val note = voiceAudioManager.stopAndCollect()
    if (note == null) {
      if (voiceAudioManager.consumeAutoStoppedRecently()) return
      _uiState.update { it.copy(notice = NoticeBanner("Voice note too short or empty", true)) }
      return
    }
    sendRecordedVoiceNote(note)
  }

  fun cancelVoiceRecording() {
    voiceAudioManager.cancelRecording()
  }

  private fun sendRecordedVoiceNote(note: io.openbit.media.RecordedVoiceNote) {
    if (session == null || _uiState.value.sending) {
      java.util.Arrays.fill(note.bytes, 0)
      return
    }
    val bleEnabled = _uiState.value.transportSettings.bleMeshEnabled
    val maxVoiceBytes = if (bleEnabled) ClientRateLimiter.MAX_BLE_VOICE_BYTES else CryptoEngine.MAX_MEDIA_VOICE_BYTES
    if (note.bytes.size > maxVoiceBytes) {
      java.util.Arrays.fill(note.bytes, 0)
      _uiState.update {
        it.copy(
          notice = NoticeBanner(
            if (bleEnabled) "Voice note exceeds 64 KB Bluetooth Mesh limit (max 15s)" else "Voice note exceeds 180 KB limit",
            true,
          ),
        )
      }
      return
    }
    val acquiredAt = System.currentTimeMillis()
    val mediaLimit = rateLimiter.tryAcquireMediaUpload(acquiredAt)
    if (mediaLimit is RateLimitResult.Throttled) {
      java.util.Arrays.fill(note.bytes, 0)
      _uiState.update {
        it.copy(notice = NoticeBanner("Upload limit reached (3/min) — wait ${mediaLimit.retryAfterSeconds}s", true))
      }
      return
    }
    _uiState.update { it.copy(sending = true) }
    viewModelScope.launch {
      try {
        uploadChunkedMedia(
          rawBytes = note.bytes,
          maxBytes = maxVoiceBytes,
          label = "Voice",
          manifestKind = "voice",
          manifestText = { totalBytes ->
            val secs = maxOf(1L, (note.durationMs + 500L) / 1000L)
            val kb = maxOf(1, (totalBytes + 1023) / 1024)
            "🎤 Voice note (${secs}s · $kb KB)"
          },
          buildManifestMeta = { prepared, total ->
            buildJsonObject {
              put("mediaId", JsonPrimitive(prepared.mediaId))
              put("mediaType", JsonPrimitive("voice"))
              put("mime", JsonPrimitive(note.mime))
              put("fileKey", JsonPrimitive(prepared.fileKeyB64))
              put("totalBytes", JsonPrimitive(prepared.totalBytes))
              put("totalChunks", JsonPrimitive(total))
              put("plainSha256", JsonPrimitive(prepared.plainSha256))
              put("durationMs", JsonPrimitive(note.durationMs))
              put("waveform", buildJsonArray { note.waveform.forEach { add(JsonPrimitive(it)) } })
            }
          },
        )
      } catch (e: Exception) {
        _uiState.update {
          it.copy(notice = NoticeBanner("Voice note failed: ${e.message ?: "error"}", true))
        }
      } finally {
        java.util.Arrays.fill(note.bytes, 0)
        _uiState.update { it.copy(sending = false, mediaUploadProgress = null) }
      }
    }
  }

  fun togglePlayVoice(mediaId: String) {
    val blob = _uiState.value.decryptedMedia[mediaId] ?: return
    val dur = _uiState.value.folded.mediaItems[mediaId]?.manifest?.durationMs ?: 0L
    voiceAudioManager.togglePlay(mediaId, blob.bytes, dur)
  }

  fun toggleVoicePlaybackSpeed() {
    voiceAudioManager.toggleSpeed()
  }

  fun startCall(mode: CallTransportMode, targetPeerFp: String? = null, targetAlias: String = "") {
    val active = session ?: return
    val selfFp = active.identity.pubFp.lowercase(Locale.US)
    val folded = _uiState.value.folded
    val others = folded.peers.values.filter { !it.pubFp.equals(selfFp, ignoreCase = true) }
    val resolvedFp = targetPeerFp?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotBlank() }
      ?: if (others.size == 1) others[0].pubFp.lowercase(Locale.US) else null
    if (resolvedFp == null) {
      _uiState.update {
        it.copy(
          notice = NoticeBanner(
            if (others.isEmpty()) "No other peers in this room yet" else "Pick a peer or start a group call",
            true,
          ),
        )
      }
      return
    }
    val acquiredAt = System.currentTimeMillis()
    val callLimit = rateLimiter.tryAcquireCall(acquiredAt)
    if (callLimit is RateLimitResult.Throttled) {
      _uiState.update {
        it.copy(notice = NoticeBanner("Please wait ${callLimit.retryAfterSeconds}s before placing another call", true))
      }
      return
    }
    val resolvedAlias = targetAlias.ifBlank {
      others.firstOrNull { it.pubFp.equals(resolvedFp, ignoreCase = true) }?.alias ?: "peer"
    }
    val targetEncPub = folded.encPubs[resolvedFp]
    val settings = _uiState.value.transportSettings
    viewModelScope.launch {
      val started = callSessionManager.startCall(
        mode = mode,
        targetPeerFp = resolvedFp,
        targetAlias = resolvedAlias,
        targetEncPub = targetEncPub,
        verifiedPeers = verifiedPeers,
        myPubFp = active.identity.pubFp,
        myAlias = active.alias,
        roomFp = active.bundle.fingerprint,
        torMode = settings.torMode,
        proxyUrl = settings.proxyUrl,
        sendSignal = { kind, text, meta, ttl ->
          commitEnvelopeSuspend(kind = kind, text = text, meta = meta, ttl = ttl)
        },
      )
      if (!started) {
        rateLimiter.refundCall(acquiredAt)
      }
    }
  }

  fun startGroupCall(mode: CallTransportMode, targetPeerFps: List<String>) {
    val active = session ?: return
    val selfFp = active.identity.pubFp.lowercase(Locale.US)
    val folded = _uiState.value.folded
    val cleanTargets = targetPeerFps
      .map { it.trim().lowercase(Locale.US) }
      .filter { it.isNotEmpty() && it != selfFp }
      .distinct()
    if (cleanTargets.isEmpty()) {
      _uiState.update { it.copy(notice = NoticeBanner("Select at least 1 peer for the group call", true)) }
      return
    }
    val acquiredAt = System.currentTimeMillis()
    val callLimit = rateLimiter.tryAcquireCall(acquiredAt)
    if (callLimit is RateLimitResult.Throttled) {
      _uiState.update {
        it.copy(notice = NoticeBanner("Please wait ${callLimit.retryAfterSeconds}s before placing another call", true))
      }
      return
    }
    val aliasMap = folded.peers.values.associate { it.pubFp.lowercase(Locale.US) to it.alias }
    val settings = _uiState.value.transportSettings
    viewModelScope.launch {
      val started = callSessionManager.startGroupCall(
        mode = mode,
        targetPeerFps = cleanTargets,
        peerAliases = aliasMap,
        peerEncPubs = folded.encPubs,
        verifiedPeers = verifiedPeers,
        myPubFp = active.identity.pubFp,
        myAlias = active.alias,
        roomFp = active.bundle.fingerprint,
        torMode = settings.torMode,
        proxyUrl = settings.proxyUrl,
        sendSignal = { kind, text, meta, ttl ->
          commitEnvelopeSuspend(kind = kind, text = text, meta = meta, ttl = ttl)
        },
      )
      if (!started) {
        rateLimiter.refundCall(acquiredAt)
      }
    }
  }

  fun acceptIncomingCall() {
    val active = session ?: return
    val settings = _uiState.value.transportSettings
    viewModelScope.launch {
      callSessionManager.acceptIncomingCall(
        roomFp = active.bundle.fingerprint,
        myPubFp = active.identity.pubFp,
        myAlias = active.alias,
        torMode = settings.torMode,
        proxyUrl = settings.proxyUrl,
        sendSignal = { kind, text, meta, ttl ->
          commitEnvelopeSuspend(kind = kind, text = text, meta = meta, ttl = ttl)
        },
      )
    }
  }

  fun rejectIncomingCall() {
    viewModelScope.launch {
      callSessionManager.rejectIncomingCall(
        sendSignal = { kind, text, meta, ttl ->
          commitEnvelopeSuspend(kind = kind, text = text, meta = meta, ttl = ttl)
        },
      )
    }
  }

  fun hangupCall() {
    viewModelScope.launch {
      callSessionManager.hangup(
        sendSignal = if (session != null) {
          { kind, text, meta, ttl ->
            commitEnvelopeSuspend(kind = kind, text = text, meta = meta, ttl = ttl)
          }
        } else {
          null
        },
      )
    }
  }

  fun toggleCallMute() = callSessionManager.toggleMute()

  fun toggleCallSpeaker() = callSessionManager.toggleSpeaker()

  fun toggleCallPttMode() = callSessionManager.togglePttMode()

  fun setCallPttPressed(pressed: Boolean) = callSessionManager.setPttPressed(pressed)

  fun sendEnvelope(kind: String, text: String, meta: JsonObject? = null, ttl: Int? = null) {
    if (session == null || _uiState.value.sending) return
    _uiState.update { it.copy(sending = true) }

    viewModelScope.launch {
      try {
        val ok = commitEnvelopeSuspend(kind, text, meta, ttl)
        _uiState.update { it.copy(sending = false) }
        if (ok) {
          if (kind == "rekey" || kind == "dag_sync") {
            if (kind == "rekey") sentSinceRekey = 0
          } else {
            sentSinceRekey += 1
            val rekeyThreshold = _uiState.value.autoRekeyEvery
            if (rekeyThreshold > 0 && sentSinceRekey >= rekeyThreshold && !rekeyInFlight) {
              sentSinceRekey = 0
              triggerRekey("auto")
            }
          }
        }
      } finally {
        _uiState.update { it.copy(sending = false) }
      }
    }
  }

  fun sendWalletAddress(address: String) {
    when (val check = BtcEngine.validateBtcAddress(address)) {
      is BtcAddressResult.Invalid -> _uiState.update { it.copy(notice = NoticeBanner(check.reason, true)) }
      is BtcAddressResult.Valid -> {
        sendEnvelope(
          kind = "wallet",
          text = check.address,
          meta = buildJsonObject {
            put("address", JsonPrimitive(check.address))
            put("type", JsonPrimitive(check.type))
          },
        )
        openPaySheet(null)
      }
    }
  }

  fun triggerRekey(reason: String = "manual", forceMode: String = "auto") {
    if (session == null || rekeyInFlight) return
    if (reason == "manual") {
      val rekeyLimit = rateLimiter.tryAcquireManualRekey()
      if (rekeyLimit is RateLimitResult.Throttled) {
        _uiState.update {
          it.copy(notice = NoticeBanner("Wait ${rekeyLimit.retryAfterSeconds}s before rotating keys again", true))
        }
        return
      }
    }
    rekeyInFlight = true
    viewModelScope.launch {
      try {
        pullOnce()
        val active = session ?: return@launch
        val nextEpoch = active.bundle.epoch + 1
        val selfFp = active.identity.pubFp.lowercase(Locale.US)
        val otherVerified = verifiedPeers.filter { it != selfFp }
        val usePcs = forceMode == "pcs" ||
          (forceMode == "auto" && (reason == "manual" || reason == "revoke" || otherVerified.isNotEmpty()))

        if (!usePcs) {
          val seed = CryptoEngine.randomHex(16)
          commitEnvelopeSuspend(
            kind = "rekey",
            text = "epoch key rotation (legacy PSK) → e$nextEpoch",
            meta = buildJsonObject {
              put("nextEpoch", JsonPrimitive(nextEpoch))
              put("seed", JsonPrimitive(seed))
              put("reason", JsonPrimitive(reason))
            },
          )
          return@launch
        }

        val seedBytes = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        try {
          val encPubs = _uiState.value.folded.encPubs
          val wrapTargets = LinkedHashSet<String>().apply {
            add(selfFp)
            addAll(otherVerified)
          }
          val wrapsObj = withContext(Dispatchers.Default) {
            buildJsonObject {
              for (fp in wrapTargets) {
                val encPub = if (fp == selfFp) active.identity.encPub else encPubs[fp]
                if (encPub.isNullOrEmpty()) continue
                val wrap = CryptoEngine.eciesWrapSeed(
                  seedBytes = seedBytes,
                  recipientEncPubB64 = encPub,
                  senderPubFp = selfFp,
                  recipientPubFp = fp,
                  nextEpoch = nextEpoch,
                  roomFp = active.bundle.fingerprint,
                )
                put(
                  fp,
                  buildJsonObject {
                    put("epk", JsonPrimitive(wrap.epk))
                    put("iv", JsonPrimitive(wrap.iv))
                    put("ct", JsonPrimitive(wrap.ct))
                  },
                )
              }
            }
          }
          val sentOk = commitEnvelopeSuspend(
            kind = "rekey",
            text = "epoch key rotation (PCS) → e$nextEpoch",
            meta = buildJsonObject {
              put("mode", JsonPrimitive("pcs"))
              put("nextEpoch", JsonPrimitive(nextEpoch))
              put("wraps", wrapsObj)
              put("reason", JsonPrimitive(reason))
            },
          )
          val cur = session
          if (sentOk && cur != null && cur.bundle.epoch == nextEpoch - 1) {
            val prevGrace = GraceKey(
              aesKeyBytes = cur.bundle.aesKeyBytes.copyOf(),
              aad = CryptoEngine.epochAad(cur.bundle),
              epoch = cur.bundle.epoch,
            )
            graceKey = prevGrace
            priorEpochKeys[cur.bundle.epoch] = prevGrace
            while (priorEpochKeys.size > 3) {
              val oldestKey = priorEpochKeys.keys.firstOrNull() ?: break
              priorEpochKeys.remove(oldestKey)?.wipe()
            }
            val nextBundle = CryptoEngine.ratchetBundlePcs(cur.bundle, nextEpoch, seedBytes)
            session = cur.copy(bundle = nextBundle)
            cur.bundle.wipe()
            sentSinceRekey = 0
            _uiState.update {
              it.copy(
                epoch = nextBundle.epoch,
                notice = NoticeBanner("↻ Epoch key rotated (e${nextBundle.epoch}, PCS · ${wrapsObj.size} peer(s))"),
              )
            }
          }
        } finally {
          java.util.Arrays.fill(seedBytes, 0)
        }
      } finally {
        rekeyInFlight = false
      }
    }
  }

  fun verifyChainIntegrity() {
    val active = session ?: return
    viewModelScope.launch {
      try {
        pullOnce()
        val dagState = dagLedger.getOrderedState()
        val tipCount = dagState.tips.size
        val missingSuffix = if (dagState.missingParents.isNotEmpty()) {
          " · ${dagState.missingParents.size} missing parent(s)"
        } else {
          ""
        }
        if (active.transport.isNostrMesh) {
          val relayCount = active.transport.nostrMesh?.relays?.size ?: 0
          val banner = if (forgedSigCount > 0) {
            NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          } else {
            NoticeBanner("✓ Mesh intact · ${decodedHistory.size} block(s) · $tipCount DAG tip(s)$missingSuffix ($relayCount relays)")
          }
          _uiState.update { it.copy(notice = banner) }
          return@launch
        }
        val res = active.transport.verifyChain(active.bundle.fingerprint)
        val banner = when {
          localBrokenAt != null -> NoticeBanner("⚠ Local prev_hash mismatch at block #$localBrokenAt", true)
          forgedSigCount > 0 -> NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          res.valid -> NoticeBanner("✓ Chain intact · ${res.blocks} block(s) · $tipCount DAG tip(s)$missingSuffix verified")
          else -> NoticeBanner("⚠ Broken chain at block #${res.brokenAt}", true)
        }
        _uiState.update { it.copy(notice = banner) }
      } catch (e: Exception) {
        _uiState.update { it.copy(notice = NoticeBanner("Verify failed: ${e.message}", true)) }
      }
    }
  }

  fun verifyTxOnChain(requestedHeight: Int?, txid: String) {
    verifyTxOnChain(requestedHeight, txid, null)
  }

  fun verifyTxOnChain(requestedHeight: Int?, txid: String, blockHash: String?) {
    val active = session ?: return
    val folded = _uiState.value.folded
    val candidates = folded.visibleBlocks.filter { it.kind == "pay" || it.kind == "split" }
    val block = if (requestedHeight != null) {
      candidates.lastOrNull { it.height == requestedHeight.toLong() }
    } else {
      candidates.lastOrNull { it.meta?.get("rail")?.jsonPrimitive?.contentOrNull != "lightning" }
        ?: candidates.lastOrNull()
    }
    if (block == null) {
      _uiState.update { it.copy(notice = NoticeBanner("No payment block found to verify", true)) }
      return
    }
    if (!block.sigValid || block.aliasConflict) {
      _uiState.update { it.copy(notice = NoticeBanner("⚠ Key mismatch / forged sig — verification blocked", true)) }
      return
    }
    val cleanTx = txid.trim().lowercase(Locale.US)
    val firstClaim = folded.txIdFirstClaim[cleanTx]
    if (firstClaim != null && (firstClaim.first != block.height || firstClaim.second != active.identity.pubFp)) {
      _uiState.update { it.copy(notice = NoticeBanner("⚠ TxID replay blocked — already used on another payment", true)) }
      return
    }
    val resolved = ChainEngine.resolveTargetAddressForBlock(folded, block)
    val minSats = ChainEngine.getBlockExpectedSats(folded, block)
    if (resolved !is BtcAddressResult.Valid || minSats == null) {
      _uiState.update { it.copy(notice = NoticeBanner("Block #${block.height} has no verified mainnet bc1 address yet", true)) }
      return
    }

    val sourceLabel = when {
      _uiState.value.transportSettings.btcRpcUrl.isNotBlank() -> "Bitcoin Core RPC"
      _uiState.value.transportSettings.electrumUrl.isNotBlank() -> "Electrum + Esplora quorum"
      else -> "multi-source Esplora mirrors"
    }
    _uiState.update { it.copy(notice = NoticeBanner("Verifying txid via $sourceLabel…")) }
    viewModelScope.launch {
      val previouslyConfirmed = localVerifications["${block.height}:$cleanTx"]?.verifiedOnChain == true
      val res = active.transport.verifyTxOnMempool(
        cleanTx,
        resolved.address,
        minSats,
        DEFAULT_MIN_CONFIRMATIONS,
        previouslyConfirmed = previouslyConfirmed,
        blockHash = blockHash,
      )
      if (!res.ok || !res.found) {
        _uiState.update { it.copy(notice = NoticeBanner(res.error ?: "Tx not found", true)) }
        return@launch
      }
      if (!res.exactMatch) {
        _uiState.update {
          it.copy(
            notice = NoticeBanner(
              "Tx paid ${BtcEngine.formatSats(res.paidSats)}, expected ≥ ${BtcEngine.formatSats(minSats)}",
              true,
            ),
          )
        }
        return@launch
      }
      if (!res.confirmed) {
        _uiState.update {
          it.copy(
            notice = NoticeBanner(
              "⏳ ${res.state}: 0-conf seen in mempool (${res.verificationSource}) — wait for confirmation",
              true,
            ),
          )
        }
        return@launch
      }
      localVerifications["${block.height}:${res.txid}"] = SettlementEntry(
        alias = active.alias,
        at = java.time.Instant.now().toString(),
        state = res.state,
        txid = res.txid,
        verifiedOnChain = res.confirmedMatch,
        paidSats = res.paidSats,
        confirmations = res.confirmations,
        verificationSource = res.verificationSource,
      )
      sendEnvelope(
        kind = "settle",
        text = "settled (${res.state})",
        meta = buildJsonObject {
          put("target", JsonPrimitive(block.height))
          put("txid", JsonPrimitive(res.txid))
          put("paidSats", JsonPrimitive(res.paidSats))
          put("confirmations", JsonPrimitive(res.confirmations))
          put("state", JsonPrimitive(res.state.name))
          put("verificationSource", JsonPrimitive(res.verificationSource))
        },
      )
      _uiState.update { it.copy(notice = NoticeBanner("✓ ${res.state}: addr received ${BtcEngine.formatSats(res.paidSats)} (${res.confirmations} conf · claimant self-reported)")) }
    }
  }

  fun settleBlock(requestedHeight: Int?) {
    val folded = _uiState.value.folded
    val candidates = folded.visibleBlocks.filter { it.kind == "pay" || it.kind == "split" }
    val block = if (requestedHeight != null) {
      candidates.lastOrNull { it.height == requestedHeight.toLong() }
    } else {
      candidates.lastOrNull()
    }
    if (block == null) {
      _uiState.update { it.copy(notice = NoticeBanner("No payment block found to settle", true)) }
      return
    }
    if (!block.sigValid || block.aliasConflict) {
      _uiState.update { it.copy(notice = NoticeBanner("⚠ Key mismatch / forged sig — blocked", true)) }
      return
    }
    val rail = block.meta?.get("rail")?.jsonPrimitive?.contentOrNull
    val expectedSats = ChainEngine.getBlockExpectedSats(folded, block)
    if (rail != "lightning" && expectedSats != null) {
      _uiState.update {
        it.copy(
          notice = NoticeBanner(
            "On-chain BTC requires Mempool TxID verification (/verifytx ${block.height} <txid>)",
            true,
          ),
        )
      }
      return
    }
    sendEnvelope(
      kind = "settle",
      text = "settled",
      meta = buildJsonObject { put("target", JsonPrimitive(block.height)) },
    )
  }

  fun connectNwc(rawUri: String) {
    val active = session
    val settings = _uiState.value.transportSettings
    _uiState.update { it.copy(nwc = it.nwc.copy(loading = true, error = null)) }

    viewModelScope.launch {
      try {
        val proxy = resolveActiveProxy(settings)
        val parsed = withContext(Dispatchers.Default) {
          NwcClient.parseNwcUri(rawUri)
        }
        withContext(Dispatchers.IO) {
          WalletVault.save(getApplication(), parsed)
        }
        nwcConfig = parsed
        _uiState.update {
          it.copy(
            nwc = NwcUiState(
              connected = true,
              lud16 = parsed.lud16,
              walletPubkey = parsed.walletPubkey,
              loading = true,
            ),
            notice = NoticeBanner("✓ NWC wallet saved in Android Keystore"),
          )
        }
        val balance = try {
          NwcClient.getBalance(parsed, proxy)
        } catch (e: Exception) {
          _uiState.update {
            it.copy(nwc = it.nwc.copy(loading = false, error = "Balance pending: ${e.message}"))
          }
          return@launch
        }
        _uiState.update {
          it.copy(nwc = it.nwc.copy(loading = false, balanceSats = balance, error = null))
        }
      } catch (e: Exception) {
        _uiState.update {
          it.copy(nwc = it.nwc.copy(loading = false, error = e.message ?: "Invalid NWC URI"))
        }
      }
    }
    if (active == null) return
  }

  fun refreshNwcBalance() {
    val cfg = nwcConfig ?: return
    val settings = _uiState.value.transportSettings
    _uiState.update { it.copy(nwc = it.nwc.copy(loading = true, error = null)) }

    viewModelScope.launch {
      try {
        val proxy = resolveActiveProxy(settings)
        val balance = NwcClient.getBalance(cfg, proxy)
        _uiState.update {
          it.copy(nwc = it.nwc.copy(loading = false, balanceSats = balance, error = null))
        }
      } catch (e: Exception) {
        _uiState.update {
          it.copy(nwc = it.nwc.copy(loading = false, error = e.message ?: "Balance query failed"))
        }
      }
    }
  }

  fun disconnectNwc() {
    nwcConfig = null
    try {
      WalletVault.clear(getApplication())
    } catch (_: Exception) {
    }
    _uiState.update {
      it.copy(
        nwc = NwcUiState(),
        notice = NoticeBanner("NWC wallet disconnected & Keystore entry wiped"),
      )
    }
  }

  fun payBlockWithNwc(block: DecodedBlock) {
    val active = session ?: return
    val cfg = nwcConfig ?: run {
      _uiState.update { it.copy(notice = NoticeBanner("Connect an NWC wallet first (Wallet tab)", true)) }
      return
    }
    if (_uiState.value.nwc.payingBlockHeight != null) return
    if (!block.sigValid || block.aliasConflict) {
      _uiState.update { it.copy(notice = NoticeBanner("⚠ Key mismatch / forged sig — NWC payment blocked", true)) }
      return
    }
    val keyStatus = ChainEngine.getTargetKeyStatus(_uiState.value.folded, block, active.identity.pubFp)
    if (keyStatus.required && !keyStatus.verified && !_uiState.value.transportSettings.allowUnverifiedPay) {
      _uiState.update {
        it.copy(
          notice = NoticeBanner(
            "⚠ UNVERIFIED KEY (safety ${keyStatus.safetyNumber}) — Blocked NWC payment. Verify peer key first.",
            true,
          ),
        )
      }
      return
    }
    val lnCheck = ChainEngine.validateLightningBlockAmount(block)
    if (!lnCheck.valid || lnCheck.invoice == null) {
      _uiState.update { it.copy(notice = NoticeBanner("⚠ ${lnCheck.reason ?: "Invalid BOLT-11 invoice"}", true)) }
      return
    }
    val expectedSats = ChainEngine.getBlockExpectedSats(_uiState.value.folded, block)
    val amountMsats = if (lnCheck.invoiceSats == null && expectedSats != null) expectedSats * 1000L else null
    val settings = _uiState.value.transportSettings

    _uiState.update {
      it.copy(
        nwc = it.nwc.copy(payingBlockHeight = block.height, error = null),
        notice = NoticeBanner("Paying block #${block.height} via NWC…"),
      )
    }

    viewModelScope.launch {
      try {
        val proxy = resolveActiveProxy(settings)
        val paid = NwcClient.payInvoice(cfg, lnCheck.invoice, amountMsats, proxy)
        _uiState.update {
          it.copy(
            nwc = it.nwc.copy(payingBlockHeight = null, balanceSats = null, error = null),
            notice = NoticeBanner("✓ Paid via NWC (preimage ${paid.preimage.take(12)}…)"),
          )
        }
        sendEnvelope(
          kind = "settle",
          text = "paid via NWC",
          meta = buildJsonObject {
            put("target", JsonPrimitive(block.height))
            put("settledVia", JsonPrimitive("nwc"))
            put("preimageHash", JsonPrimitive(paid.preimageHash))
            if (expectedSats != null) put("paidSats", JsonPrimitive(expectedSats))
          },
        )
        refreshNwcBalance()
      } catch (e: Exception) {
        _uiState.update {
          it.copy(
            nwc = it.nwc.copy(payingBlockHeight = null, error = e.message),
            notice = NoticeBanner("NWC payment failed: ${e.message ?: "error"}", true),
          )
        }
      }
    }
  }

  private fun wipeMediaAndCallState() {
    voiceAudioManager.wipeAll()
    mediaTempCache.wipeAll()
    callSessionManager.wipeAll()
    userSetExplicitTtl = false
    clearPendingCameraFile()
    synchronized(mediaDecryptLock) {
      decryptedMediaCache.values.forEach { java.util.Arrays.fill(it.bytes, 0) }
      decryptedMediaCache.clear()
    }
  }

  fun panicLock() {
    pollJob?.cancel()
    ttlJob?.cancel()
    bleMeshTransport.stop()
    onionRendezvousServer?.stop()
    onionRendezvousServer = null
    wipeMediaAndCallState()
    viewModelScope.launch {
      torRuntime.stopOnionRendezvous()
    }
    session?.transport?.close()
    session?.bundle?.wipe()
    session?.identity?.wipe()
    graceKey?.wipe()
    graceKey = null
    priorEpochKeys.values.forEach { it.wipe() }
    priorEpochKeys.clear()
    seenSenderSeq.clear()
    verifiedPeers.clear()
    localVerifications.clear()
    dagLedger.wipe()
    requestedDagParents.clear()
    respondedDagRequests.clear()
    session = null
    nwcConfig?.wipe()
    nwcConfig = null
    decodedHistory.clear()
    seenIds.clear()
    failedDecryptEpoch.clear()
    lastHeight = 0L
    nostrSinceSec = 0L
    nostrHeightCounter = 0L
    nostrAssignedHeights.clear()
    expectedPrevHash = null
    expectedNextHeight = 1L
    localBrokenAt = null
    forgedSigCount = 0
    sentSinceRekey = 0
    rekeyInFlight = false
    backgroundedAtMs = null
    _uiState.update { st ->
      MainUiState(
        onboardingDone = st.onboardingDone,
        transportSettings = st.transportSettings,
        torState = torRuntime.state.value,
      )
    }
  }

  override fun onCleared() {
    panicLock()
    torRuntime.stop()
    super.onCleared()
  }
}
