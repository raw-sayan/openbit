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
import io.openbit.media.MediaFetchStateTracker
import io.openbit.media.MediaFetchUiState
import io.openbit.media.MediaProcessor
import io.openbit.media.MediaReassemblyResult
import io.openbit.media.MediaTempCache
import io.openbit.media.MediaUploadPolicy
import io.openbit.media.MediaUploadSpeedTracker
import io.openbit.media.PreparedMediaUpload
import io.openbit.media.UploadProgressUiState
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
import io.openbit.net.ConnectivityClassifier
import io.openbit.net.EmbeddedTorManager
import io.openbit.net.NetworkMonitor
import io.openbit.net.NetworkSnapshot
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.NostrMeshTransport
import io.openbit.net.NostrWrappedBlock
import io.openbit.net.OfflineException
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
import io.openbit.state.CachedSealedBlock
import io.openbit.state.ChainEngine
import io.openbit.state.ClientRateLimiter
import io.openbit.state.DagLedger
import io.openbit.state.DagNode
import io.openbit.state.DecodedBlock
import io.openbit.state.DeliveryState
import io.openbit.state.FoldedChainState
import io.openbit.state.GraceKey
import io.openbit.state.OutboxManager
import io.openbit.state.PayloadV2
import io.openbit.state.PayloadV4
import io.openbit.state.PendingEnvelopeRecord
import io.openbit.state.RateLimitResult
import io.openbit.state.ResumableUploadRecord
import io.openbit.state.SealedUploadChunk
import io.openbit.state.SettlementEntry
import io.openbit.state.UploadPhase
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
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
  val transport: TransportClient?,
  val backend: TransportBackend = TransportBackend.NOSTR_MESH,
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
  val mediaStatus: Map<String, MediaFetchUiState> = emptyMap(),
  val mediaUploadProgress: Pair<Int, Int>? = null,
  val uploadProgress: UploadProgressUiState? = null,
  val networkSnapshot: NetworkSnapshot = NetworkSnapshot(),
  val connectivityBanner: String? = null,
  val relaysUnreachable: Boolean = false,
  val outboxItems: List<PendingEnvelopeRecord> = emptyList(),
  val outboxPendingCount: Int = 0,
  val pendingCustomRelayBlocks: List<DecodedBlock> = emptyList(),
  val resumableUploads: List<ResumableUploadRecord> = emptyList(),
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
  private var outboxDrainJob: Job? = null
  private var outboxRetryJob: Job? = null
  private var activeUploadJob: Job? = null
  private var activeUploadId: String? = null
  private val cancelledUploadIds = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
  private val customRelayPendingLock = Any()
  private val customRelayPendingByQueueId = LinkedHashMap<String, DecodedBlock>()
  private var syncWakeSignal: CompletableDeferred<Unit> = CompletableDeferred()
  private var consecutiveRelayFailures = 0
  private var lastOnlineState = false
  private val syncMutex = Mutex()
  private val transportInitMutex = Mutex()
  private val outboxDrainMutex = Mutex()
  private val networkMonitor = NetworkMonitor(application)
  private val outboxManager = OutboxManager.createAndroidDefault(application, autoLoad = false)
  private val outboxLoaded = CompletableDeferred<Unit>()
  private val uploadSpeedTracker = MediaUploadSpeedTracker()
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
  private val mediaFetchTracker = MediaFetchStateTracker()
  private var liveSubscriptionHandle: AutoCloseable? = null
  private var liveSubscriptionTransport: NostrMeshTransport? = null
  private var liveSubscriptionRoomFp: String? = null
  private var liveSubscriptionEpoch: Int = -1
  private var liveCollectorJob: Job? = null
  private var livePushChannel: kotlinx.coroutines.channels.Channel<NostrWrappedBlock>? = null
  @Volatile private var liveConnectedRelays: Int = 0
  private val liveSubGeneration = java.util.concurrent.atomic.AtomicInteger(0)
  private var mediaRecoveryJob: Job? = null
  @Volatile private var lastMediaRecoveryAtMs: Long = 0L

  companion object {
    private val PERSISTENT_KINDS = setOf("rekey", "wallet", "pay", "split", "settle", "vote", "rsvp", "ack", "dag_sync")
    private const val BACKGROUND_AUTO_LOCK_MS = 30_000L
    private const val TOR_BOOTSTRAP_TIMEOUT_MS = 25_000L
    private const val ACTIVE_POLL_INTERVAL_MS = 2_500L
    private const val LIVE_SAFETY_POLL_INTERVAL_MS = 10_000L
    private const val LIVE_COALESCE_WINDOW_MS = 50L
    private const val MEDIA_RECOVERY_COOLDOWN_MS = 10_000L
    private const val MAX_BACKOFF_POLL_MS = 30_000L
    private const val OFFLINE_POLL_IDLE_MS = 10_000L
  }

  private fun recomputeConnectivityBanner(state: MainUiState): String? =
    ConnectivityClassifier.describeStatus(
      snapshot = state.networkSnapshot,
      bleMeshEnabled = state.transportSettings.bleMeshEnabled,
      bleStatus = state.bleStatus,
      torMode = state.transportSettings.torMode,
      torState = state.torState,
      relaysUnreachable = state.relaysUnreachable,
      healthyRelays = state.nostrHealthyRelays,
      totalRelays = state.nostrTotalRelays,
      isNostrBackend = state.transportSettings.effectiveBackend == TransportBackend.NOSTR_MESH,
    )

  private fun updateUiWithBanner(transform: (MainUiState) -> MainUiState) {
    _uiState.update { cur ->
      val next = transform(cur)
      next.copy(connectivityBanner = recomputeConnectivityBanner(next))
    }
  }

  private fun wakeSyncLoop() {
    val sig = syncWakeSignal
    syncWakeSignal = CompletableDeferred()
    sig.complete(Unit)
  }

  private fun refreshOutboxUi(roomFp: String? = session?.bundle?.fingerprint) {
    val roomItems = if (roomFp != null) outboxManager.getEnvelopesForRoom(roomFp) else emptyList()
    val roomUploads = if (roomFp != null) outboxManager.getResumableUploadsForRoom(roomFp) else emptyList()
    val totalPending = outboxManager.getPendingCountAllRooms()
    val pendingCustom = synchronized(customRelayPendingLock) {
      if (roomFp == null) {
        emptyList()
      } else {
        val activeIds = roomItems
          .filter { it.state != DeliveryState.SENT && it.state != DeliveryState.DELIVERED }
          .mapTo(HashSet()) { it.queueId }
        val iter = customRelayPendingByQueueId.entries.iterator()
        while (iter.hasNext()) {
          if (iter.next().key !in activeIds) iter.remove()
        }
        customRelayPendingByQueueId.values.toList()
      }
    }
    _uiState.update {
      it.copy(
        outboxItems = roomItems,
        outboxPendingCount = totalPending,
        pendingCustomRelayBlocks = pendingCustom,
        resumableUploads = roomUploads,
      )
    }
  }

  init {
    networkMonitor.start()
    val initialSnap = networkMonitor.snapshot.value
    lastOnlineState = initialSnap.hasValidatedInternet
    updateUiWithBanner { it.copy(networkSnapshot = initialSnap) }

    // Keep cold startup free of blocking disk I/O on the main thread; do not gate
    // room entry behind temp-cache cleanup.
    viewModelScope.launch(Dispatchers.IO) {
      outboxManager.reloadAndRecover()
      outboxLoaded.complete(Unit)
      refreshOutboxUi(session?.bundle?.fingerprint)
    }
    viewModelScope.launch(Dispatchers.IO) {
      mediaTempCache.wipeAll()
    }

    viewModelScope.launch {
      networkMonitor.snapshot.collect { snap ->
        val wasOnline = lastOnlineState
        lastOnlineState = snap.hasValidatedInternet
        updateUiWithBanner { st ->
          st.copy(
            networkSnapshot = snap,
            relaysUnreachable = if (!snap.hasValidatedInternet) false else st.relaysUnreachable,
          )
        }
        val settings = _uiState.value.transportSettings
        if (snap.hasValidatedInternet && !wasOnline) {
          consecutiveRelayFailures = 0
          if (settings.torMode == TorMode.BUILTIN &&
            (torRuntime.state.value is TorState.Stopped || torRuntime.state.value is TorState.Error)
          ) {
            if (settings.torBridgeMode != TorBridgeMode.OFF) {
              torRuntime.configureBridges(settings.torBridgeConfig)
            }
            torRuntime.start()
          }
          val active = session
          if (active != null) {
            outboxManager.resetRetryableForOnline(active.bundle.fingerprint)
            refreshOutboxUi(active.bundle.fingerprint)
            wakeSyncLoop()
            scheduleOutboxDrain()
            autoResumePausedUploads()
          }
        } else if (!snap.hasValidatedInternet && wasOnline) {
          val upId = activeUploadId
          if (upId != null) {
            activeUploadJob?.cancel(CancellationException("Offline"))
          }
        }
      }
    }

    viewModelScope.launch {
      torRuntime.state.collect { st ->
        updateUiWithBanner { it.copy(torState = st) }
        if (st is TorState.Ready && session != null && networkMonitor.hasValidatedInternet()) {
          wakeSyncLoop()
          scheduleOutboxDrain()
          autoResumePausedUploads()
        }
      }
    }
    viewModelScope.launch {
      torRuntime.onionState.collect { st ->
        _uiState.update { it.copy(onionRendezvousState = st) }
      }
    }
    viewModelScope.launch {
      bleMeshTransport.status.collect { st ->
        updateUiWithBanner { it.copy(bleStatus = st) }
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
      if (initialSnap.hasValidatedInternet) {
        torRuntime.start()
      }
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

  private fun isNetworkReadyForSettings(settings: TransportSettings): Boolean {
    if (isLoopbackRelay(settings.relayUrl)) return true
    if (settings.torMode == TorMode.DIRECT && settings.relayUrl.isNotBlank() &&
      TransportClient.isPrivateLanUrl(settings.relayUrl)
    ) {
      val snap = networkMonitor.snapshot.value
      if (snap.hasNetwork && (
          snap.transport == io.openbit.net.NetworkTransportType.WIFI ||
            snap.transport == io.openbit.net.NetworkTransportType.ETHERNET
          )
      ) {
        return true
      }
    }
    if (settings.effectiveBackend == TransportBackend.NOSTR_MESH &&
      settings.nostrRelays.any { NostrMeshProtocol.isLoopbackUrl(it) }
    ) {
      return true
    }
    return networkMonitor.hasValidatedInternet()
  }

  private suspend fun resolveActiveProxy(
    settings: TransportSettings = _uiState.value.transportSettings,
    onWaiting: ((String) -> Unit)? = null,
  ): String {
    if (isLoopbackRelay(settings.relayUrl) && settings.torMode != TorMode.EXTERNAL_PROXY) {
      return ""
    }
    if (!isNetworkReadyForSettings(settings)) {
      throw OfflineException(
        _uiState.value.connectivityBanner ?: "Offline — no validated internet connection",
      )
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

  private suspend fun ensureActiveTransportReady(active: VaultSession): TransportClient? {
    active.transport?.let { return it }
    return transportInitMutex.withLock {
      val cur = session ?: return@withLock null
      if (cur.bundle.fingerprint != active.bundle.fingerprint) return@withLock cur.transport
      cur.transport?.let { return@withLock it }
      val settings = _uiState.value.transportSettings
      val proxy = try {
        resolveActiveProxy(settings)
      } catch (_: Exception) {
        return@withLock null
      }
      val built = buildTransportClient(settings, proxy)
      val latest = session ?: run {
        built.close()
        return@withLock null
      }
      if (latest.bundle.fingerprint != active.bundle.fingerprint) {
        built.close()
        return@withLock null
      }
      val updated = latest.copy(transport = built)
      session = updated
      updateUiWithBanner {
        it.copy(
          modeLabel = built.modeLabel,
          nostrTotalRelays = built.nostrMesh?.relays?.size ?: it.nostrTotalRelays,
        )
      }
      attachLiveSubscriptionIfReady(updated)
      built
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
    val snap = networkMonitor.refresh()
    lastOnlineState = snap.hasValidatedInternet
    updateUiWithBanner { it.copy(networkSnapshot = snap) }
    if (_uiState.value.transportSettings.torMode == TorMode.BUILTIN &&
      snap.hasValidatedInternet &&
      torRuntime.state.value is TorState.Stopped
    ) {
      torRuntime.start()
    }
    refreshBlePrerequisiteStatus()
    if (session != null && snap.hasValidatedInternet) {
      consecutiveRelayFailures = 0
      wakeSyncLoop()
      scheduleOutboxDrain()
      autoResumePausedUploads()
    }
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
      onlineCheck = { isNetworkReadyForSettings(settings) },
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
    activeUploadJob?.cancel()
    activeUploadJob = null
    activeUploadId = null
    cancelledUploadIds.clear()
    outboxRetryJob?.cancel()
    outboxRetryJob = null
    outboxDrainJob?.cancel()
    outboxDrainJob = null
    synchronized(customRelayPendingLock) { customRelayPendingByQueueId.clear() }
    bleMeshTransport.stop()
    onionRendezvousServer?.stop()
    onionRendezvousServer = null
    voiceAudioManager.wipeAll()
    mediaTempCache.wipeAll()
    callSessionManager.wipeAll()
    outboxManager.wipeAll()
    outboxLoaded.complete(Unit)
    rateLimiter.reset()
    userSetExplicitTtl = false
    clearPendingCameraFile()
    try {
      WalletVault.clear(getApplication())
    } catch (_: Exception) {
    }
    torRuntime.wipeCache()
    prefs.edit().clear().commit()
    _uiState.update { it.copy(transportSettings = TransportSettings(), onboardingDone = false, outboxItems = emptyList(), outboxPendingCount = 0, pendingCustomRelayBlocks = emptyList(), resumableUploads = emptyList(), uploadProgress = null) }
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
      if (networkMonitor.hasValidatedInternet()) {
        torRuntime.start()
      }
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
        detachLiveSubscription()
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
    // Fail-closed: immediately drop any existing DIRECT transport before waiting for Tor/proxy,
    // so an offline switch or failed bootstrap can never keep leaking over clearnet.
    if (settings.torMode != TorMode.DIRECT) {
      val prev = active.transport
      if (prev != null && prev.proxyUrl.isEmpty() && !isLoopbackRelay(prev.relayUrl)) {
        prev.close()
        session = active.copy(transport = null)
        updateUiWithBanner {
          it.copy(
            modeLabel = if (settings.torMode == TorMode.BUILTIN) "nostr+tor" else "nostr+proxy",
            nostrHealthyRelays = 0,
            relaysUnreachable = false,
          )
        }
      }
    }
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
        detachLiveSubscription()
        cur.transport?.close()
        val updatedSession = cur.copy(transport = newTransport)
        session = updatedSession
        consecutiveRelayFailures = 0
        updateUiWithBanner {
          it.copy(
            modeLabel = newTransport.modeLabel,
            nostrTotalRelays = newTransport.nostrMesh?.relays?.size ?: 0,
            relaysUnreachable = false,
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
        attachLiveSubscriptionIfReady(updatedSession)
        wakeSyncLoop()
        scheduleOutboxDrain()
        autoResumePausedUploads()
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
        dialStatus = if (isNostrBackend) {
          "Opening encrypted room…"
        } else if (settings.torMode == TorMode.BUILTIN && torRuntime.state.value !is TorState.Ready) {
          "Connecting privately via Tor…"
        } else {
          "Checking channel…"
        },
      )
    }

    viewModelScope.launch {
      var client: TransportClient? = null
      try {
        if (isNostrBackend) {
          val isHighEntropy = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE).matches(phrase.trim()) ||
            phrase.trim().split(Regex("\\s+")).size >= 12
          if (cleanPrefill.isEmpty() && !isHighEntropy) {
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
                  shareableSecret = shareableSecret,
                ),
              )
            }
            return@launch
          }
          // Offline-first & fail-closed: only build Tor/Nostr client immediately if ready now.
          // Otherwise enter room locally (cache + outbox + BLE mesh) with transport = null.
          val readyClient = when (settings.torMode) {
            TorMode.DIRECT -> buildTransportClient(settings, "")
            TorMode.EXTERNAL_PROXY -> if (isNetworkReadyForSettings(settings)) {
              buildTransportClient(settings, settings.proxyUrl)
            } else {
              null
            }
            TorMode.BUILTIN -> {
              val ts = torRuntime.state.value
              if (ts is TorState.Ready && isNetworkReadyForSettings(settings)) {
                buildTransportClient(settings, ts.proxyUrl)
              } else {
                null
              }
            }
          }
          enterNostrMeshRoom(
            client = readyClient,
            phrase = phrase,
            label = label,
            passcode = cleanPrefill,
            nick = nick,
            shareableSecret = shareableSecret,
            kdfSalt = kdfSalt,
          )
          return@launch
        }

        val activeProxy = resolveActiveProxy(settings) { statusMsg ->
          _uiState.update { it.copy(dialStatus = statusMsg) }
        }
        client = buildTransportClient(settings, activeProxy)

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
    client: TransportClient?,
    phrase: String,
    label: String,
    passcode: String,
    nick: String,
    shareableSecret: String?,
    kdfSalt: String = "",
  ) {
    outboxLoaded.await()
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

    activeUploadJob?.cancel()
    activeUploadJob = null
    activeUploadId = null
    outboxRetryJob?.cancel()
    outboxRetryJob = null
    synchronized(customRelayPendingLock) { customRelayPendingByQueueId.clear() }
    detachLiveSubscription()
    mediaRecoveryJob?.cancel()
    mediaRecoveryJob = null
    mediaFetchTracker.clear()
    lastMediaRecoveryAtMs = 0L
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
    session = VaultSession(room, bundle, identity, alias, client, TransportBackend.NOSTR_MESH)
    graceKey = null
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
    consecutiveRelayFailures = 0

    val loadedNwc = withContext(Dispatchers.IO) {
      try {
        WalletVault.load(getApplication())
      } catch (_: Exception) {
        null
      }
    }
    nwcConfig = loadedNwc
    val settings = _uiState.value.transportSettings
    val relayCount = client?.nostrMesh?.relays?.size ?: settings.nostrRelays.size
    val onlineNow = isNetworkReadyForSettings(settings)
    val initialModeLabel = client?.modeLabel ?: when (settings.torMode) {
      TorMode.BUILTIN -> "nostr+tor"
      TorMode.EXTERNAL_PROXY -> "nostr+proxy"
      TorMode.DIRECT -> "nostr-mesh"
    }

    updateUiWithBanner {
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
        modeLabel = initialModeLabel,
        nostrTotalRelays = relayCount,
        nostrHealthyRelays = 0,
        relaysUnreachable = false,
        totalHeight = 0L,
        folded = ChainEngine.foldBlocks(emptyList(), identity.pubFp, alias, verifiedPeers = verifiedPeers),
        decryptedMedia = emptyMap(),
        mediaStatus = emptyMap(),
        mediaUploadProgress = null,
        uploadProgress = null,
        pendingCustomRelayBlocks = emptyList(),
        nwc = if (loadedNwc != null) {
          NwcUiState(
            connected = true,
            lud16 = loadedNwc.lud16,
            walletPubkey = loadedNwc.walletPubkey,
          )
        } else {
          NwcUiState()
        },
        notice = when {
          !onlineNow -> NoticeBanner(
            ConnectivityClassifier.describeStatus(
              snapshot = networkMonitor.snapshot.value,
              bleMeshEnabled = settings.bleMeshEnabled,
              bleStatus = it.bleStatus,
              torMode = settings.torMode,
              torState = it.torState,
              isNostrBackend = true,
            ) ?: "Opened offline — messages will queue until internet returns",
            isError = true,
          )
          client != null && client.proxyUrl.isEmpty() -> NoticeBanner(
            "Connected via ${client.modeLabel} ($relayCount relays · DIRECT — IP visible)",
            isError = true,
          )
          client != null -> NoticeBanner(
            "Room ready via ${client.modeLabel} ($relayCount relays · AES-256-GCM · P-256)",
          )
          else -> NoticeBanner(
            "Room ready locally · connecting via Tor in background…",
          )
        },
      )
    }

    // Immediately load encrypted cached blocks & persistent outbox for offline-first rendering.
    val cachedBlocks = withContext(Dispatchers.IO) {
      outboxManager.loadCachedSealedBlocks(bundle.fingerprint)
    }
    val pendingForRoom = withContext(Dispatchers.IO) {
      outboxManager.getEnvelopesForRoom(bundle.fingerprint)
    }
    val knownFromNet = ArrayList<NostrWrappedBlock>(cachedBlocks.size + pendingForRoom.size)
    val unsentLocal = ArrayList<NostrWrappedBlock>()
    val seenHydrate = HashSet<String>()
    for (c in cachedBlocks) {
      if (seenHydrate.add(c.innerHash)) {
        knownFromNet.add(
          NostrWrappedBlock(
            innerHash = c.innerHash,
            ciphertext = c.ciphertext,
            iv = c.iv,
            createdAtSec = c.createdAtSec,
            eventId = c.innerHash,
            outerPubkey = "",
          ),
        )
      }
    }
    for (p in pendingForRoom) {
      if (seenHydrate.add(p.innerHash)) {
        val wrapped = NostrWrappedBlock(
          innerHash = p.innerHash,
          ciphertext = p.ciphertext,
          iv = p.iv,
          createdAtSec = p.createdAtMs / 1000L,
          eventId = p.innerHash,
          outerPubkey = "",
        )
        if (p.state == DeliveryState.SENT || p.state == DeliveryState.DELIVERED) {
          knownFromNet.add(wrapped)
        } else {
          unsentLocal.add(wrapped)
        }
      }
    }
    if (knownFromNet.isNotEmpty() && session?.bundle?.fingerprint == bundle.fingerprint) {
      syncMutex.withLock {
        processNostrWrappedBlocks(
          knownFromNet,
          fromBle = false,
          persistToCache = false,
          markKnownOnBle = true,
          allowBleBroadcast = false,
        )
      }
    }
    if (unsentLocal.isNotEmpty() && session?.bundle?.fingerprint == bundle.fingerprint) {
      syncMutex.withLock {
        processNostrWrappedBlocks(
          unsentLocal,
          fromBle = false,
          persistToCache = false,
          markKnownOnBle = false,
          allowBleBroadcast = false,
        )
      }
    }
    session?.let { cur ->
      withContext(Dispatchers.IO) {
        outboxManager.failStaleEpochItems(cur.bundle.fingerprint, cur.bundle.epoch)
      }
    }
    refreshOutboxUi(bundle.fingerprint)

    startLoops()
    session?.let { attachLiveSubscriptionIfReady(it) }
    maybeStartBleMeshForActiveSession()
    if (onlineNow) {
      scheduleOutboxDrain()
      autoResumePausedUploads()
      viewModelScope.launch {
        val active = session ?: return@launch
        val ready = ensureActiveTransportReady(active) ?: return@launch
        val price = ready.fetchBtcPriceUsd()
        if (price != null) {
          _uiState.update { it.copy(btcUsd = price) }
        }
      }
      if (loadedNwc != null) {
        refreshNwcBalance()
      }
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
      if (settings.effectiveBackend == TransportBackend.NOSTR_MESH) {
        val readyClient = when (settings.torMode) {
          TorMode.DIRECT -> buildTransportClient(settings, "")
          TorMode.EXTERNAL_PROXY -> if (isNetworkReadyForSettings(settings)) {
            buildTransportClient(settings, settings.proxyUrl)
          } else {
            null
          }
          TorMode.BUILTIN -> {
            val ts = torRuntime.state.value
            if (ts is TorState.Ready && isNetworkReadyForSettings(settings)) {
              buildTransportClient(settings, ts.proxyUrl)
            } else {
              null
            }
          }
        }
        try {
          enterNostrMeshRoom(
            client = readyClient,
            phrase = prompt.phrase,
            label = prompt.label,
            passcode = cleanPass,
            nick = prompt.nick,
            shareableSecret = prompt.shareableSecret,
            kdfSalt = prompt.kdfSalt.orEmpty(),
          )
        } catch (e: Exception) {
          readyClient?.close()
          _uiState.update {
            it.copy(gatePrompt = it.gatePrompt?.copy(submitting = false, error = e.message ?: "Connection failed"))
          }
        }
        return@launch
      }
      val client = try {
        val activeProxy = resolveActiveProxy(settings)
        buildTransportClient(settings, activeProxy)
      } catch (e: Exception) {
        _uiState.update {
          it.copy(gatePrompt = prompt.copy(submitting = false, error = e.message ?: "Invalid transport"))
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

      detachLiveSubscription()
      mediaRecoveryJob?.cancel()
      mediaRecoveryJob = null
      mediaFetchTracker.clear()
      lastMediaRecoveryAtMs = 0L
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
      activeUploadJob?.cancel()
      activeUploadJob = null
      activeUploadId = null
      outboxRetryJob?.cancel()
      outboxRetryJob = null
      synchronized(customRelayPendingLock) { customRelayPendingByQueueId.clear() }
      session = VaultSession(room, creds.bundle, identity, alias, client, client.effectiveBackend)
      outboxLoaded.await()
      val customPending = withContext(Dispatchers.IO) {
        outboxManager.getEnvelopesForRoom(creds.bundle.fingerprint)
          .filter { it.state != DeliveryState.SENT && it.state != DeliveryState.DELIVERED }
      }
      if (customPending.isNotEmpty()) {
        val activeCustom = session
        if (activeCustom != null) {
          for (rec in customPending) {
            decryptCustomRelayPreview(activeCustom, rec)?.let { preview ->
              synchronized(customRelayPendingLock) {
                customRelayPendingByQueueId[rec.queueId] = preview
              }
            }
          }
        }
      }
      refreshOutboxUi(creds.bundle.fingerprint)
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
      consecutiveRelayFailures = 0

      val loadedNwc = withContext(Dispatchers.IO) {
        try {
          WalletVault.load(getApplication())
        } catch (_: Exception) {
          null
        }
      }
      nwcConfig = loadedNwc

      updateUiWithBanner {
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
          relaysUnreachable = false,
          totalHeight = room.height,
          folded = ChainEngine.foldBlocks(emptyList(), identity.pubFp, alias, verifiedPeers = verifiedPeers),
          decryptedMedia = emptyMap(),
          mediaStatus = emptyMap(),
          mediaUploadProgress = null,
          uploadProgress = null,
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
      if (isNetworkReadyForSettings(_uiState.value.transportSettings)) {
        scheduleOutboxDrain()
        autoResumePausedUploads()
      }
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

  private fun detachLiveSubscription() {
    liveSubGeneration.incrementAndGet()
    val handle = liveSubscriptionHandle
    liveSubscriptionHandle = null
    liveSubscriptionTransport = null
    liveSubscriptionRoomFp = null
    liveSubscriptionEpoch = -1
    liveConnectedRelays = 0
    handle?.let {
      try {
        it.close()
      } catch (_: Exception) {
      }
    }
    liveCollectorJob?.cancel()
    liveCollectorJob = null
    livePushChannel?.close()
    livePushChannel = null
  }

  private fun attachLiveSubscriptionIfReady(active: VaultSession) {
    val mesh = active.transport?.nostrMesh ?: return
    val roomFp = active.bundle.fingerprint
    val epoch = active.bundle.epoch
    if (
      liveSubscriptionHandle != null &&
      liveSubscriptionTransport === mesh &&
      liveSubscriptionRoomFp == roomFp &&
      liveSubscriptionEpoch == epoch
    ) {
      return
    }
    detachLiveSubscription()
    val channel = kotlinx.coroutines.channels.Channel<NostrWrappedBlock>(
      kotlinx.coroutines.channels.Channel.UNLIMITED,
    )
    val initialSinceSec = maxOf(
      0L,
      (System.currentTimeMillis() / 1000L) - NostrMeshProtocol.LIVE_PUSH_JITTER_OVERLAP_SEC,
    )
    livePushChannel = channel
    liveSubscriptionTransport = mesh
    liveSubscriptionRoomFp = roomFp
    liveSubscriptionEpoch = epoch
    val gen = liveSubGeneration.incrementAndGet()

    liveCollectorJob = viewModelScope.launch {
      while (isActive) {
        val first = channel.receiveCatching().getOrNull() ?: break
        val batch = ArrayList<NostrWrappedBlock>(8)
        batch.add(first)
        // Brief coalescing window so bursts of media chunks fold once while messages stay sub-100ms.
        delay(LIVE_COALESCE_WINDOW_MS)
        while (batch.size < 128) {
          val next = channel.tryReceive().getOrNull() ?: break
          batch.add(next)
        }
        val cur = session ?: break
        if (cur.bundle.fingerprint != roomFp) break
        syncMutex.withLock {
          processNostrWrappedBlocks(batch, fromBle = false)
        }
      }
    }

    liveSubscriptionHandle = mesh.subscribeLive(
      tagKeyBytes = active.bundle.tagKeyBytes,
      sinceSec = initialSinceSec,
      onBlock = { block ->
        channel.trySend(block)
      },
      onStatus = { status ->
        if (liveSubGeneration.get() != gen || session?.bundle?.fingerprint != roomFp) return@subscribeLive
        liveConnectedRelays = status.connectedRelays
        if (status.connectedRelays > 0) {
          consecutiveRelayFailures = 0
        }
        updateUiWithBanner { cur ->
          val healthy = if (status.connectedRelays > cur.nostrHealthyRelays) {
            status.connectedRelays
          } else {
            cur.nostrHealthyRelays
          }
          cur.copy(
            nostrHealthyRelays = healthy,
            nostrTotalRelays = maxOf(cur.nostrTotalRelays, status.totalRelays),
            relaysUnreachable = if (status.connectedRelays > 0) false else cur.relaysUnreachable,
          )
        }
      },
    )
  }

  private fun startLoops() {
    pollJob?.cancel()
    ttlJob?.cancel()

    pollJob = viewModelScope.launch {
      while (isActive && session != null) {
        val settings = _uiState.value.transportSettings
        val ready = isNetworkReadyForSettings(settings)
        if (ready) {
          pullOnce()
        }
        val waitMs = when {
          !isNetworkReadyForSettings(_uiState.value.transportSettings) -> OFFLINE_POLL_IDLE_MS
          consecutiveRelayFailures > 0 -> minOf(
            MAX_BACKOFF_POLL_MS,
            ACTIVE_POLL_INTERVAL_MS shl minOf(consecutiveRelayFailures, 4),
          )
          liveConnectedRelays > 0 -> LIVE_SAFETY_POLL_INTERVAL_MS
          else -> ACTIVE_POLL_INTERVAL_MS
        }
        val wake = syncWakeSignal
        kotlinx.coroutines.withTimeoutOrNull(waitMs) { wake.await() }
      }
    }

    ttlJob = viewModelScope.launch {
      while (isActive && session != null) {
        delay(1000L)
        val now = System.currentTimeMillis()
        val expiredOutbox = withContext(Dispatchers.IO) {
          outboxManager.purgeExpired(now)
        }
        if (expiredOutbox > 0) {
          refreshOutboxUi(session?.bundle?.fingerprint)
        }
        val activeForMedia = session
        if (activeForMedia != null) {
          reconcileMediaFetchStates(_uiState.value.folded, activeForMedia, now)
        }
        syncMutex.withLock {
          val s = session ?: return@withLock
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
      val transport = active.transport
      if (transport != null && transport.isNostrMesh) {
        val mesh = transport.nostrMesh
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
      } else {
        bleMeshTransport.queuePendingBridge(item.ciphertext, item.iv, assembled.expiresAtMs)
      }
    }
  }

  private suspend fun processNostrWrappedBlocks(
    blocks: List<NostrWrappedBlock>,
    fromBle: Boolean = false,
    persistToCache: Boolean = true,
    markKnownOnBle: Boolean = true,
    allowBleBroadcast: Boolean = true,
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
      val mesh = curSession.transport?.nostrMesh
      val cacheBatch = if (persistToCache) ArrayList<CachedSealedBlock>() else null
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
              cacheBatch?.add(
                CachedSealedBlock(
                  roomFp = curSession.bundle.fingerprint,
                  innerHash = b.id,
                  ciphertext = rawRow.ciphertext,
                  iv = rawRow.iv,
                  createdAtSec = (ChainEngine.parseIsoMillis(b.createdAt) ?: nowMs) / 1000L,
                  expiresAtMs = b.expiresAtMs,
                ),
              )
              if (!fromBle) {
                if (markKnownOnBle) {
                  bleMeshTransport.markKnownFromInternet(rawRow.ciphertext, rawRow.iv)
                }
                if (allowBleBroadcast && _uiState.value.transportSettings.bleMeshEnabled) {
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
        val updatedAfterRatchet = curSession.copy(bundle = decoded.bundle)
        session = updatedAfterRatchet
        curSession.bundle.wipe()
        sentSinceRekey = 0
        attachLiveSubscriptionIfReady(updatedAfterRatchet)
        maybeStartBleMeshForActiveSession()
        val rotatedFp = decoded.bundle.fingerprint
        val rotatedEpoch = decoded.bundle.epoch
        viewModelScope.launch(Dispatchers.IO) {
          if (outboxManager.failStaleEpochItems(rotatedFp, rotatedEpoch) > 0) {
            refreshOutboxUi(rotatedFp)
          }
        }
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
      if (!cacheBatch.isNullOrEmpty()) {
        val roomFp = s.bundle.fingerprint
        viewModelScope.launch(Dispatchers.IO) {
          outboxManager.cacheSealedBlocks(roomFp, cacheBatch)
        }
      }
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
    val active = session ?: return
    val transport = ensureActiveTransportReady(active) ?: return
    val nowMs = System.currentTimeMillis()
    syncMutex.withLock {
      dagLedger.purgeExpired(nowMs)
    }
    try {
      if (transport.isNostrMesh) {
        val mesh = transport.nostrMesh ?: return
        attachLiveSubscriptionIfReady(active)
        // Drain any offline BLE blocks queued for Tor/Nostr relay bridge outside syncMutex.
        val pendingBridge = bleMeshTransport.getPendingBridgeItems()
        for (item in pendingBridge) {
          try {
            mesh.publishSealedBlock(item.ciphertext, item.iv, active.bundle.tagKeyBytes)
            bleMeshTransport.markBridged(item.innerHash)
          } catch (_: OfflineException) {
            return
          } catch (_: Exception) {
            break
          }
        }
        val fetchRes = mesh.fetchSealedBlocks(active.bundle.tagKeyBytes, nostrSinceSec)
        if (session !== active && session?.bundle?.fingerprint != active.bundle.fingerprint) return
        if (fetchRes.queriedRelays > 0) {
          if (fetchRes.healthyRelays > 0) {
            consecutiveRelayFailures = 0
            nostrSinceSec = maxOf(0L, (System.currentTimeMillis() / 1000L) - 900L)
          } else if (liveConnectedRelays == 0) {
            consecutiveRelayFailures += 1
          }
          updateUiWithBanner {
            it.copy(
              nostrHealthyRelays = maxOf(fetchRes.healthyRelays, liveConnectedRelays),
              nostrTotalRelays = fetchRes.queriedRelays,
              relaysUnreachable = fetchRes.healthyRelays == 0 &&
                liveConnectedRelays == 0 &&
                isNetworkReadyForSettings(it.transportSettings),
            )
          }
        }
        val missing = syncMutex.withLock {
          processNostrWrappedBlocks(fetchRes.blocks, fromBle = false)
          dagLedger.getOrderedState().missingParents
        }
        if (fetchRes.healthyRelays > 0 && missing.isNotEmpty() && session != null) {
          val nowReq = System.currentTimeMillis()
          val need = missing.filter { h -> nowReq - (requestedDagParents[h] ?: 0L) > 60_000L }.take(4)
          if (need.isNotEmpty()) {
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
        }
        return
      }

      for (batch in 0 until 10) {
        val currentFp = session?.bundle?.fingerprint ?: return
        val rows: List<RawBlock> = transport.fetchBlocks(currentFp, lastHeight)
        consecutiveRelayFailures = 0
        if (_uiState.value.relaysUnreachable) {
          updateUiWithBanner { it.copy(relaysUnreachable = false) }
        }
        if (rows.isEmpty()) break
        val ordered = rows.sortedBy { it.height }
        val hitDeferred = syncMutex.withLock {
          val fresh = ordered.filter { !seenIds.contains(it.id) }
          if (fresh.isEmpty()) return@withLock false
          val curActive = session ?: return@withLock false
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
          if (session == null) return@withLock false
          val decodedById = decoded.blocks.associateBy { it.id }
          var deferred = false
          for (r in fresh) {
            val b = decodedById[r.id]
            if (b != null && decoded.ratcheted && b.sealed && !b.shredded) {
              deferred = true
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
            val rotatedFp = decoded.bundle.fingerprint
            val rotatedEpoch = decoded.bundle.epoch
            viewModelScope.launch(Dispatchers.IO) {
              if (outboxManager.failStaleEpochItems(rotatedFp, rotatedEpoch) > 0) {
                refreshOutboxUi(rotatedFp)
              }
            }
          }
          val s = session ?: return@withLock false
          val arrivedSeqs = decoded.blocks.mapNotNullTo(HashSet()) { it.clientSeq }
          if (arrivedSeqs.isNotEmpty()) {
            val removedPending = synchronized(customRelayPendingLock) {
              val iter = customRelayPendingByQueueId.entries.iterator()
              var any = false
              while (iter.hasNext()) {
                val seq = iter.next().value.clientSeq
                if (seq != null && seq in arrivedSeqs) {
                  iter.remove()
                  any = true
                }
              }
              any
            }
            if (removedPending) {
              refreshOutboxUi(s.bundle.fingerprint)
            }
          }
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
          deferred
        }
        if (hitDeferred || rows.size < 500) break
      }
    } catch (_: OfflineException) {
      // Connectivity monitor drives UI status; avoid relay failure backoff while offline.
    } catch (_: Exception) {
      consecutiveRelayFailures += 1
      if (isNetworkReadyForSettings(_uiState.value.transportSettings)) {
        updateUiWithBanner {
          it.copy(
            relaysUnreachable = true,
            nostrHealthyRelays = 0,
          )
        }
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

  private data class SealedEnvelopeBundle(
    val ciphertext: String,
    val iv: String,
    val clientSeq: String,
    val blockId: String,
    val innerHash: String,
    val expiresAtMs: Long?,
    val relayTtlSeconds: Int?,
    val epoch: Int,
  )

  private suspend fun sealEnvelopeBundle(
    active: VaultSession,
    kind: String,
    text: String,
    meta: JsonObject? = null,
    ttl: Int? = null,
    fixedExpiresAtMs: Long? = null,
  ): SealedEnvelopeBundle {
    val defaultTtl = _uiState.value.defaultTtlSeconds
    val effectiveTtl = ttl ?: if (kind !in PERSISTENT_KINDS) defaultTtl else null
    val parentHashes = syncMutex.withLock { dagLedger.getParentHashes(4) }
    val epochSnapshot = active.bundle.epoch
    val aadSnapshot = CryptoEngine.epochAad(active.bundle)
    val aesKeySnapshot = active.bundle.aesKeyBytes.copyOf()
    return withContext(Dispatchers.Default) {
      try {
        val clientSeq = CryptoEngine.randomHex(12)
        val timing = MediaUploadPolicy.resolveEnvelopeTiming(
          nowMs = System.currentTimeMillis(),
          effectiveTtlSec = effectiveTtl,
          fixedExpiresAtMs = fixedExpiresAtMs,
        )
        val ts = timing.tsMs
        val expiresAtMs = timing.expiresAtMs
        val remainingTtlSec = timing.ttlSec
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
          epoch = epochSnapshot,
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
          epoch = epochSnapshot,
          meta = meta,
        )
        val envObj = json.parseToJsonElement(json.encodeToString(env)).jsonObject
        val blockId = CryptoEngine.computeBlockIdV4(envObj)
        val fullObj = JsonObject(envObj + ("blockId" to JsonPrimitive(blockId)))
        val envJson = json.encodeToString(JsonObject.serializer(), fullObj)
        val sealed = CryptoEngine.sealRaw(
          keyBytes = aesKeySnapshot,
          jsonString = envJson,
          aad = aadSnapshot,
        )
        SealedEnvelopeBundle(
          ciphertext = sealed.ciphertext,
          iv = sealed.iv,
          clientSeq = clientSeq,
          blockId = blockId,
          innerHash = NostrMeshProtocol.computeInnerPayloadHash(sealed.ciphertext, sealed.iv),
          expiresAtMs = expiresAtMs,
          relayTtlSeconds = remainingTtlSec,
          epoch = epochSnapshot,
        )
      } finally {
        java.util.Arrays.fill(aesKeySnapshot, 0.toByte())
      }
    }
  }

  private suspend fun publishSealedBundle(
    active: VaultSession,
    bundle: SealedEnvelopeBundle,
    maxTransientRetries: Int = 0,
    allowCompactFallback: Boolean = false,
    minAcksOverride: Int? = null,
  ): Pair<List<String>, String?> {
    val transport = ensureActiveTransportReady(active)
      ?: return Pair(
        emptyList(),
        if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
          _uiState.value.connectivityBanner ?: "Offline — waiting for internet"
        } else {
          "Connecting privately via Tor…"
        },
      )
    try {
      if (transport.isNostrMesh) {
        var attempt = 0
        while (true) {
          try {
            val res = transport.nostrMesh!!.publishSealedBlock(
              ciphertext = bundle.ciphertext,
              iv = bundle.iv,
              tagKeyBytes = active.bundle.tagKeyBytes,
              minAcksOverride = minAcksOverride,
            )
            return Pair(res.ackedRelays, null)
          } catch (pubErr: Exception) {
            if (pubErr is CancellationException) throw pubErr
            if (pubErr is OfflineException) {
              return Pair(emptyList(), pubErr.message ?: "Offline — waiting for internet")
            }
            val msg = pubErr.message ?: "error"
            if (
              attempt < maxTransientRetries &&
              session === active &&
              MediaUploadPolicy.shouldRetryTransient(msg, allowCompactFallback = allowCompactFallback)
            ) {
              attempt += 1
              delay(400L * attempt)
              if (session?.bundle?.fingerprint != active.bundle.fingerprint) {
                return Pair(emptyList(), "Session closed")
              }
              continue
            }
            throw pubErr
          }
        }
      } else {
        transport.commitBlock(
          codeHash = active.bundle.fingerprint,
          blindedAlias = CryptoEngine.ephemeralBlockAlias(),
          ciphertext = bundle.ciphertext,
          iv = bundle.iv,
          ttlSeconds = bundle.relayTtlSeconds,
        )
        return Pair(listOf(transport.modeLabel), null)
      }
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      return Pair(emptyList(), e.message ?: "error")
    }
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
    return try {
      val bleEnabled = _uiState.value.transportSettings.bleMeshEnabled
      val sealedBundle = sealEnvelopeBundle(
        active = active,
        kind = kind,
        text = text,
        meta = meta,
        ttl = ttl,
        fixedExpiresAtMs = fixedExpiresAtMs,
      )
      if (bleEnabled) {
        bleMeshTransport.broadcastSealedBlock(sealedBundle.ciphertext, sealedBundle.iv, sealedBundle.expiresAtMs)
      }
      val (_, err) = publishSealedBundle(
        active = active,
        bundle = sealedBundle,
        maxTransientRetries = maxTransientRetries,
        allowCompactFallback = allowCompactFallback,
      )
      if (err != null) {
        if (bleEnabled && kind != "media_chunk") {
          bleMeshTransport.queuePendingBridge(sealedBundle.ciphertext, sealedBundle.iv, sealedBundle.expiresAtMs)
        }
        if (setNoticeOnError && kind != "dag_sync" && session?.bundle?.fingerprint == active.bundle.fingerprint) {
          _uiState.update { it.copy(notice = NoticeBanner("Queued / delayed: $err", true)) }
        }
        return err
      }
      if (pullAfter) {
        pullOnce()
      }
      null
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      val reason = e.message ?: "error"
      if (setNoticeOnError && kind != "dag_sync" && session?.bundle?.fingerprint == active.bundle.fingerprint) {
        _uiState.update { it.copy(notice = NoticeBanner("Rejected: $reason", true)) }
      }
      reason
    }
  }

  private fun decryptCustomRelayPreview(active: VaultSession, rec: PendingEnvelopeRecord): DecodedBlock? {
    return try {
      val res = ChainEngine.decodeRawBlocksWithRatchet(
        rows = listOf(
          RawBlock(
            id = rec.innerHash,
            height = 0L,
            alias = active.alias,
            kind = rec.kind,
            ciphertext = rec.ciphertext,
            iv = rec.iv,
            prevHash = "",
            hash = rec.innerHash,
            createdAt = java.time.Instant.ofEpochMilli(rec.createdAtMs).toString(),
          ),
        ),
        bundle = active.bundle,
        myPubFp = active.identity.pubFp,
        myAlias = active.alias,
        graceKey = graceKey,
        nowMs = System.currentTimeMillis(),
        priorEpochKeys = priorEpochKeys,
        seenSenderSeq = HashSet(),
        allowLegacyV2 = _uiState.value.transportSettings.allowLegacyV2,
        myIdentity = active.identity,
      )
      res.blocks.firstOrNull()?.takeIf { !it.sealed }
    } catch (_: Exception) {
      null
    }
  }

  private fun scheduleOutboxDrain() {
    if (outboxDrainJob?.isActive == true) return
    outboxRetryJob?.cancel()
    outboxRetryJob = null
    outboxDrainJob = viewModelScope.launch {
      outboxLoaded.await()
      drainOutboxOnce()
    }
  }

  private suspend fun drainOutboxOnce() = outboxDrainMutex.withLock {
    val active = session ?: return@withLock
    val roomFp = active.bundle.fingerprint
    var sentAny = false
    var sentNonMetaCount = 0
    var earliestRetryMs: Long? = null

    while (session?.bundle?.fingerprint == roomFp) {
      val curSession = session ?: break
      val nowMs = System.currentTimeMillis()
      val (staleCount, eligible) = withContext(Dispatchers.IO) {
        outboxManager.purgeExpired(nowMs)
        val stale = outboxManager.failStaleEpochItems(roomFp, curSession.bundle.epoch)
        val ready = outboxManager.getEligibleEnvelopes(roomFp, curSession.bundle.epoch, nowMs)
        stale to ready
      }
      if (staleCount > 0) {
        refreshOutboxUi(roomFp)
      }
      if (eligible.isEmpty()) {
        val waitingRetry = outboxManager.getEnvelopesForRoom(roomFp)
          .filter { it.state == DeliveryState.RETRYING && it.nextRetryAtMs > nowMs }
          .minOfOrNull { it.nextRetryAtMs }
        earliestRetryMs = waitingRetry
        break
      }

      val settings = _uiState.value.transportSettings
      if (!isNetworkReadyForSettings(settings)) {
        val offlineReason = _uiState.value.connectivityBanner ?: "Offline — waiting for internet"
        withContext(Dispatchers.IO) {
          eligible.forEach { rec ->
            outboxManager.markPendingOffline(rec.queueId, offlineReason)
          }
        }
        refreshOutboxUi(roomFp)
        break
      }

      val transport = ensureActiveTransportReady(curSession)
      if (transport == null) {
        val torErr = torRuntime.state.value as? TorState.Error
        if (torErr != null) {
          withContext(Dispatchers.IO) {
            eligible.forEach { rec ->
              outboxManager.markFailedOrRetry(rec.queueId, "Tor error: ${torErr.message}")
            }
          }
          refreshOutboxUi(roomFp)
          break
        }
        delay(1_000L)
        continue
      }

      for (rec in eligible) {
        val loopSession = session ?: break
        if (loopSession.bundle.fingerprint != roomFp) break
        if (rec.epoch < loopSession.bundle.epoch) {
          withContext(Dispatchers.IO) {
            outboxManager.failStaleEpochItems(roomFp, loopSession.bundle.epoch)
          }
          refreshOutboxUi(roomFp)
          continue
        }
        if (rec.expiresAtMs != null && System.currentTimeMillis() >= rec.expiresAtMs) {
          withContext(Dispatchers.IO) {
            outboxManager.markFailedOrRetry(rec.queueId, "Burn timer elapsed before sending", forcePermanent = true)
          }
          refreshOutboxUi(roomFp)
          continue
        }
        withContext(Dispatchers.IO) {
          outboxManager.markSending(rec.queueId, isRetry = rec.attempts > 0)
        }
        refreshOutboxUi(roomFp)

        val bundle = SealedEnvelopeBundle(
          ciphertext = rec.ciphertext,
          iv = rec.iv,
          clientSeq = rec.clientSeq,
          blockId = rec.blockId.orEmpty(),
          innerHash = rec.innerHash,
          expiresAtMs = rec.expiresAtMs,
          relayTtlSeconds = rec.ttlSec,
          epoch = rec.epoch,
        )
        val (acked, err) = publishSealedBundle(loopSession, bundle)
        if (err == null) {
          withContext(Dispatchers.IO) {
            outboxManager.markSent(rec.queueId, acked)
            if (loopSession.backend == TransportBackend.NOSTR_MESH) {
              outboxManager.cacheSealedBlocks(
                roomFp,
                listOf(
                  CachedSealedBlock(
                    roomFp = roomFp,
                    innerHash = rec.innerHash,
                    ciphertext = rec.ciphertext,
                    iv = rec.iv,
                    createdAtSec = rec.createdAtMs / 1000L,
                    expiresAtMs = rec.expiresAtMs,
                  ),
                ),
              )
            }
          }
          if (loopSession.backend == TransportBackend.NOSTR_MESH) {
            bleMeshTransport.markKnownFromInternet(rec.ciphertext, rec.iv)
          }
          if (rec.kind != "rekey" && rec.kind != "dag_sync") {
            sentNonMetaCount += 1
          }
          sentAny = true
          refreshOutboxUi(roomFp)
        } else if (!isNetworkReadyForSettings(_uiState.value.transportSettings) ||
          err.contains("Offline", ignoreCase = true)
        ) {
          withContext(Dispatchers.IO) {
            outboxManager.markPendingOffline(rec.queueId, err)
          }
          refreshOutboxUi(roomFp)
          return@withLock
        } else {
          withContext(Dispatchers.IO) {
            outboxManager.markFailedOrRetry(rec.queueId, err)
          }
          refreshOutboxUi(roomFp)
        }
      }
    }

    // Defer auto-rekey until after the current batch finishes draining so earlier messages
    // never rotate the room epoch out from under queued messages behind them.
    if (sentNonMetaCount > 0 && session?.bundle?.fingerprint == roomFp) {
      sentSinceRekey += sentNonMetaCount
      val rekeyThreshold = _uiState.value.autoRekeyEvery
      if (rekeyThreshold > 0 && sentSinceRekey >= rekeyThreshold && !rekeyInFlight) {
        sentSinceRekey = 0
        triggerRekey("auto")
      }
    }
    if (sentAny) {
      wakeSyncLoop()
    }
    val retryAt = earliestRetryMs
    if (retryAt != null && isNetworkReadyForSettings(_uiState.value.transportSettings)) {
      val wait = (retryAt - System.currentTimeMillis()).coerceIn(1_000L, 30_000L)
      outboxRetryJob?.cancel()
      outboxRetryJob = viewModelScope.launch {
        delay(wait)
        if (session?.bundle?.fingerprint == roomFp && isNetworkReadyForSettings(_uiState.value.transportSettings)) {
          scheduleOutboxDrain()
        }
      }
    }
  }

  fun retryOutboxItem(queueId: String) {
    viewModelScope.launch {
      outboxLoaded.await()
      val rec = outboxManager.getEnvelope(queueId)
      val active = session
      if (rec != null && active != null && rec.epoch < active.bundle.epoch) {
        _uiState.update {
          it.copy(
            notice = NoticeBanner(
              "Cannot resend message from old epoch e${rec.epoch} (room is at e${active.bundle.epoch}) — please re-send",
              true,
            ),
          )
        }
        return@launch
      }
      withContext(Dispatchers.IO) {
        outboxManager.resetForManualRetry(queueId)
      }
      refreshOutboxUi(session?.bundle?.fingerprint)
      scheduleOutboxDrain()
    }
  }

  fun cancelOutboxItem(queueId: String) {
    viewModelScope.launch {
      outboxLoaded.await()
      val removed = withContext(Dispatchers.IO) {
        val existing = outboxManager.getEnvelope(queueId)
        outboxManager.removeEnvelope(queueId)
        existing
      }
      synchronized(customRelayPendingLock) {
        customRelayPendingByQueueId.remove(queueId)
      }
      if (removed != null && removed.state != DeliveryState.SENT && removed.state != DeliveryState.DELIVERED) {
        syncMutex.withLock {
          val s = session
          if (s != null && s.bundle.fingerprint == removed.roomFp) {
            val matched = decodedHistory.removeAll { blk ->
              blk.id == removed.innerHash ||
                (!removed.blockId.isNullOrEmpty() && blk.blockId == removed.blockId) ||
                blk.clientSeq == removed.clientSeq
            }
            if (matched) {
              seenIds.remove(removed.innerHash)
              val folded = ChainEngine.foldBlocks(
                decodedHistory,
                s.identity.pubFp,
                s.alias,
                localVerifications = localVerifications,
                showInvalid = _uiState.value.transportSettings.showInvalid,
                verifiedPeers = verifiedPeers,
              )
              _uiState.update { it.copy(folded = folded) }
            }
          }
        }
      }
      refreshOutboxUi(session?.bundle?.fingerprint)
    }
  }

  fun retryAllPending() {
    val snap = networkMonitor.refresh()
    lastOnlineState = snap.hasValidatedInternet
    consecutiveRelayFailures = 0
    val active = session
    if (active != null) {
      viewModelScope.launch {
        outboxLoaded.await()
        withContext(Dispatchers.IO) {
          outboxManager.resetRetryableForOnline(active.bundle.fingerprint)
        }
        refreshOutboxUi(active.bundle.fingerprint)
        if (isNetworkReadyForSettings(_uiState.value.transportSettings)) {
          if (_uiState.value.transportSettings.torMode == TorMode.BUILTIN &&
            (torRuntime.state.value is TorState.Stopped || torRuntime.state.value is TorState.Error)
          ) {
            torRuntime.start()
          }
          wakeSyncLoop()
          scheduleOutboxDrain()
          autoResumePausedUploads()
        }
      }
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

    // Promote queued panic blocks to DELIVERED only when a peer explicitly sends an ack block.
    if (folded.acks.isNotEmpty()) {
      val myFpLower = active.identity.pubFp.lowercase(Locale.US)
      val ackedTargets = ArrayList<String>()
      for ((height, ackMap) in folded.acks) {
        val otherAcked = ackMap.keys.any { it.lowercase(Locale.US) != myFpLower }
        if (!otherAcked) continue
        val targetBlock = folded.visibleBlocks.firstOrNull { it.height == height && it.mine } ?: continue
        ackedTargets.add(targetBlock.blockId ?: targetBlock.id)
      }
      if (ackedTargets.isNotEmpty()) {
        val roomFp = active.bundle.fingerprint
        viewModelScope.launch(Dispatchers.IO) {
          var updatedDelivered = false
          for (key in ackedTargets) {
            if (outboxManager.markDeliveredByPeerAck(roomFp, key)) {
              updatedDelivered = true
            }
          }
          if (updatedDelivered) {
            refreshOutboxUi(roomFp)
          }
        }
      }
    }

    val toEvict = ArrayList<String>()
    val toDecrypt = ArrayList<io.openbit.state.MediaAssemblyEntry>()
    val readyIds: Set<String>
    synchronized(mediaDecryptLock) {
      for ((mediaId, entry) in folded.mediaItems) {
        val m = entry.manifest ?: continue
        if (m.burned) {
          if (decryptedMediaCache.containsKey(mediaId)) {
            toEvict.add(mediaId)
          }
          continue
        }
        if (
          entry.isComplete &&
          !decryptedMediaCache.containsKey(mediaId) &&
          !mediaFetchTracker.shouldSkipDecrypt(mediaId, entry.receivedChunks)
        ) {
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
      readyIds = decryptedMediaCache.keys.toSet()
    }

    val nowMs = System.currentTimeMillis()
    reconcileMediaFetchStates(folded, active, nowMs, readyIdsOverride = readyIds)

    if (toDecrypt.isNotEmpty()) {
      val roomFp = active.bundle.fingerprint
      viewModelScope.launch(Dispatchers.Default) {
        var addedAny = false
        var failedAny = false
        for (entry in toDecrypt) {
          val m = entry.manifest ?: continue
          when (val result = MediaAssembler.reassembleMediaDetailed(entry, roomFp)) {
            is MediaReassemblyResult.Success -> {
              val plain = result.bytes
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
                  mediaFetchTracker.markDecryptSucceeded(m.mediaId, entry.receivedChunks, m.totalChunks)
                  addedAny = true
                } else {
                  java.util.Arrays.fill(plain, 0)
                }
              }
            }
            is MediaReassemblyResult.Failure -> {
              if (session?.bundle?.fingerprint == roomFp) {
                mediaFetchTracker.markDecryptFailed(
                  mediaId = m.mediaId,
                  reason = result.reason,
                  receivedChunks = entry.receivedChunks,
                  totalChunks = m.totalChunks,
                )
                failedAny = true
              }
            }
          }
        }
        if (addedAny || failedAny) {
          val mediaSnap = synchronized(mediaDecryptLock) { decryptedMediaCache.toMap() }
          val statusSnap = mediaFetchTracker.snapshot()
          _uiState.update { it.copy(decryptedMedia = mediaSnap, mediaStatus = statusSnap) }
        }
      }
    }
  }

  private fun reconcileMediaFetchStates(
    folded: FoldedChainState,
    active: VaultSession,
    nowMs: Long,
    readyIdsOverride: Set<String>? = null,
  ) {
    val readyIds = readyIdsOverride ?: synchronized(mediaDecryptLock) { decryptedMediaCache.keys.toSet() }
    val reconciled = mediaFetchTracker.reconcile(folded.mediaItems, readyIds, nowMs)
    if (reconciled.states != _uiState.value.mediaStatus) {
      _uiState.update { it.copy(mediaStatus = reconciled.states) }
    }
    if (reconciled.autoRecoverIds.isNotEmpty()) {
      triggerMediaRecoverySweep(active, force = false, targetMediaIds = reconciled.autoRecoverIds)
    }
  }

  private fun triggerMediaRecoverySweep(
    active: VaultSession,
    force: Boolean,
    targetMediaIds: Collection<String>? = null,
  ) {
    val itemsNow = _uiState.value.folded.mediaItems
    val baselineById = LinkedHashMap<String, Int>()
    val idsToTrack = targetMediaIds ?: itemsNow.keys
    for (id in idsToTrack) {
      val entry = itemsNow[id]
      if (entry != null && entry.manifest != null && !entry.manifest.burned && !entry.isComplete) {
        baselineById[id] = entry.receivedChunks
      } else if (targetMediaIds != null && entry == null) {
        baselineById[id] = 0
      }
    }
    if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
      if (baselineById.isNotEmpty()) {
        val changed = mediaFetchTracker.markRecoveryFinished(
          baselineReceivedById = baselineById,
          items = itemsNow,
          reasonOverride = "Offline — reconnect to retry",
        )
        if (changed) {
          _uiState.update { it.copy(mediaStatus = mediaFetchTracker.snapshot()) }
        }
      }
      return
    }
    val nowMs = System.currentTimeMillis()
    if (!force && nowMs - lastMediaRecoveryAtMs < MEDIA_RECOVERY_COOLDOWN_MS) return
    if (mediaRecoveryJob?.isActive == true) return
    lastMediaRecoveryAtMs = nowMs
    val roomFp = active.bundle.fingerprint
    mediaRecoveryJob = viewModelScope.launch {
      var sweepError: String? = null
      try {
        val mesh = ensureActiveTransportReady(active)?.nostrMesh
        if (mesh == null) {
          sweepError = if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
            "Offline — reconnect to retry"
          } else {
            "Relay unavailable — tap to retry"
          }
          return@launch
        }
        val fetchRes = mesh.fetchSealedBlocks(
          tagKeyBytes = active.bundle.tagKeyBytes,
          sinceSec = 0L,
          waitForAll = true,
        )
        if (session?.bundle?.fingerprint != roomFp) return@launch
        if (fetchRes.blocks.isNotEmpty()) {
          syncMutex.withLock {
            processNostrWrappedBlocks(fetchRes.blocks, fromBle = false)
          }
        } else if (fetchRes.queriedRelays > 0 && fetchRes.healthyRelays == 0) {
          sweepError = "Relays unreachable — tap to retry"
        }
      } catch (ce: CancellationException) {
        throw ce
      } catch (_: Exception) {
        sweepError = "Recovery failed — tap to retry"
      } finally {
        if (session?.bundle?.fingerprint == roomFp) {
          val latestItems = _uiState.value.folded.mediaItems
          val finishBaseline = LinkedHashMap(baselineById)
          for ((id, st) in mediaFetchTracker.snapshot()) {
            if (st.recoveryAttempted && !finishBaseline.containsKey(id)) {
              finishBaseline[id] = latestItems[id]?.receivedChunks ?: st.receivedChunks
            }
          }
          if (finishBaseline.isNotEmpty()) {
            val changed = mediaFetchTracker.markRecoveryFinished(
              baselineReceivedById = finishBaseline,
              items = latestItems,
              reasonOverride = sweepError,
            )
            if (changed) {
              _uiState.update { it.copy(mediaStatus = mediaFetchTracker.snapshot()) }
            }
          }
        }
      }
    }
  }

  fun retryMediaDownload(mediaId: String) {
    val cleanId = mediaId.trim().lowercase(Locale.US)
    if (cleanId.isEmpty()) return
    val active = session ?: return
    val entry = _uiState.value.folded.mediaItems[cleanId]
    val rec = entry?.receivedChunks ?: 0
    val tot = entry?.manifest?.totalChunks ?: 0
    if (entry != null && entry.isComplete) {
      mediaFetchTracker.resetForManualRetry(cleanId, receivedChunks = rec, totalChunks = tot)
      _uiState.update { it.copy(mediaStatus = mediaFetchTracker.snapshot()) }
      onFoldedUpdated(_uiState.value.folded, active)
    } else if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
      mediaFetchTracker.markMissingChunks(cleanId, rec, tot, "Offline — reconnect to retry")
      _uiState.update { it.copy(mediaStatus = mediaFetchTracker.snapshot()) }
    } else {
      mediaFetchTracker.resetForManualRetry(
        cleanId,
        receivedChunks = rec,
        totalChunks = tot,
        markRecoveryAttempted = true,
      )
      _uiState.update { it.copy(mediaStatus = mediaFetchTracker.snapshot()) }
      triggerMediaRecoverySweep(active, force = true, targetMediaIds = listOf(cleanId))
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
        if (e is CancellationException) throw e
        _uiState.update {
          it.copy(
            mediaUploadProgress = null,
            uploadProgress = null,
            notice = NoticeBanner("Camera photo failed: ${e.message ?: "error"}", true),
          )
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
        if (e is CancellationException) throw e
        if (!uploadedAttempted) rateLimiter.refundMediaUpload(acquiredAt)
        _uiState.update {
          it.copy(
            mediaUploadProgress = null,
            uploadProgress = null,
            notice = NoticeBanner("Photo failed: ${e.message ?: "error"}", true),
          )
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
    outboxLoaded.await()
    val mediaTtlSec = resolveMediaTtlSeconds()
    val synchronizedExpiresAtMs = System.currentTimeMillis() + mediaTtlSec.toLong() * 1000L
    var chunkSize = CryptoEngine.MEDIA_CHUNK_BYTES
    var initialFailure: Pair<Int, String>? = null

    while (true) {
      if (session?.bundle?.fingerprint != active.bundle.fingerprint) return
      val isCompactAttempt = chunkSize == MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES
      val canFallbackCompact =
        chunkSize > MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES &&
          rawBytes.size <= MediaUploadPolicy.MAX_COMPACT_MEDIA_BYTES

      _uiState.update {
        it.copy(
          uploadProgress = UploadProgressUiState(
            label = label,
            phase = UploadPhase.PREPARING,
            totalBytes = rawBytes.size,
          ),
        )
      }

      val prepared = withContext(Dispatchers.Default) {
        MediaAssembler.prepareEncryptedChunks(
          rawBytes = rawBytes,
          roomFp = active.bundle.fingerprint,
          maxBytes = maxBytes,
          chunkSize = chunkSize,
        )
      }
      val uploadId = "up_${prepared.mediaId}"
      try {
        val total = prepared.chunks.size
        val sealedChunks = ArrayList<SealedUploadChunk>(total)
        for (i in prepared.chunks.indices) {
          val box = prepared.chunks[i]
          val chunkPayloadBytes = minOf(chunkSize, maxOf(0, rawBytes.size - i * chunkSize))
          val sealedEnv = sealEnvelopeBundle(
            active = active,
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
            fixedExpiresAtMs = synchronizedExpiresAtMs,
          )
          sealedChunks.add(
            SealedUploadChunk(
              idx = i,
              ciphertext = sealedEnv.ciphertext,
              iv = sealedEnv.iv,
              innerHash = sealedEnv.innerHash,
              payloadBytes = chunkPayloadBytes,
              expiresAtMs = sealedEnv.expiresAtMs,
            ),
          )
        }
        val sealedManifestEnv = sealEnvelopeBundle(
          active = active,
          kind = manifestKind,
          text = manifestText(prepared.totalBytes),
          meta = buildManifestMeta(prepared, total),
          ttl = mediaTtlSec,
          fixedExpiresAtMs = synchronizedExpiresAtMs,
        )
        val record = ResumableUploadRecord(
          uploadId = uploadId,
          roomFp = active.bundle.fingerprint,
          epoch = active.bundle.epoch,
          mediaId = prepared.mediaId,
          label = label,
          manifestKind = manifestKind,
          totalBytes = prepared.totalBytes,
          chunkSize = chunkSize,
          totalChunks = total,
          expiresAtMs = synchronizedExpiresAtMs,
          createdAtMs = System.currentTimeMillis(),
          phase = UploadPhase.UPLOADING,
          uploadedChunkIndices = emptySet(),
          ackedBytes = 0,
          chunks = sealedChunks,
          manifest = SealedUploadChunk(
            idx = total,
            ciphertext = sealedManifestEnv.ciphertext,
            iv = sealedManifestEnv.iv,
            innerHash = sealedManifestEnv.innerHash,
            payloadBytes = 0,
            expiresAtMs = sealedManifestEnv.expiresAtMs,
          ),
        )
        withContext(Dispatchers.IO) {
          outboxManager.saveUpload(record)
        }
        refreshOutboxUi(active.bundle.fingerprint)

        val fallbackErr = executeResumableUpload(
          active = active,
          uploadId = uploadId,
          isCompactAttempt = isCompactAttempt,
          allowCompactFallback = canFallbackCompact,
          initialFailure = initialFailure,
          rawSizeForHint = rawBytes.size,
        )
        if (fallbackErr != null && canFallbackCompact && session?.bundle?.fingerprint == active.bundle.fingerprint) {
          initialFailure = total to fallbackErr
          withContext(Dispatchers.IO) {
            outboxManager.removeUpload(uploadId)
          }
          chunkSize = MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES
          continue
        }
        return
      } catch (e: Exception) {
        if (e !is CancellationException) {
          _uiState.update { it.copy(uploadProgress = null, mediaUploadProgress = null) }
        }
        throw e
      } finally {
        prepared.wipe()
      }
    }
  }

  /**
   * Uploads un-acknowledged chunks with bounded concurrency (2 over Tor, 3 direct),
   * checkpoints progress durably after each chunk, pauses safely offline, and sends
   * the manifest only after 100% of chunks are accepted.
   * Returns a non-null error string only when caller should retry with compact chunks.
   */
  private suspend fun executeResumableUpload(
    active: VaultSession,
    uploadId: String,
    isCompactAttempt: Boolean,
    allowCompactFallback: Boolean,
    initialFailure: Pair<Int, String>? = null,
    rawSizeForHint: Int = 0,
  ): String? {
    val record = outboxManager.getUpload(uploadId) ?: return null
    val curEpoch = session?.bundle?.epoch ?: active.bundle.epoch
    if (record.epoch < curEpoch) {
      val msg = "Room key rotated to e$curEpoch before upload finished (was e${record.epoch}) — please re-send"
      withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.FAILED, msg) }
      refreshOutboxUi(active.bundle.fingerprint)
      _uiState.update { it.copy(uploadProgress = null, mediaUploadProgress = null, notice = NoticeBanner(msg, true)) }
      return null
    }
    val nowMs = System.currentTimeMillis()
    if (record.expiresAtMs != null && nowMs >= record.expiresAtMs) {
      withContext(Dispatchers.IO) { outboxManager.removeUpload(uploadId) }
      refreshOutboxUi(active.bundle.fingerprint)
      _uiState.update {
        it.copy(
          uploadProgress = null,
          mediaUploadProgress = null,
          notice = NoticeBanner("${record.label} expired before upload resumed", true),
        )
      }
      return null
    }

    cancelledUploadIds.remove(uploadId)
    activeUploadId = uploadId
    activeUploadJob = kotlinx.coroutines.currentCoroutineContext()[Job]
    uploadSpeedTracker.reset()

    fun pushProgress(
      phase: UploadPhase,
      uploadedChunks: Int,
      ackedBytes: Int,
      speedBps: Long = 0L,
      errorMsg: String? = null,
      resumable: Boolean = true,
    ) {
      if (cancelledUploadIds.contains(uploadId)) return
      _uiState.update {
        it.copy(
          mediaUploadProgress = if (phase == UploadPhase.COMPLETED) null else uploadedChunks to record.totalChunks,
          uploadProgress = UploadProgressUiState(
            uploadId = uploadId,
            label = record.label,
            phase = phase,
            uploadedChunks = uploadedChunks,
            totalChunks = record.totalChunks,
            uploadedBytes = ackedBytes,
            totalBytes = record.totalBytes,
            bytesPerSec = speedBps,
            errorMessage = errorMsg,
            resumable = resumable,
          ),
        )
      }
    }

    val settings = _uiState.value.transportSettings
    val bleEnabled = settings.bleMeshEnabled
    if (!isNetworkReadyForSettings(settings) && !bleEnabled) {
      withContext(Dispatchers.IO) {
        outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, "Waiting for internet")
      }
      refreshOutboxUi(active.bundle.fingerprint)
      pushProgress(
        phase = UploadPhase.PAUSED_OFFLINE,
        uploadedChunks = record.uploadedChunkIndices.size,
        ackedBytes = record.ackedBytes,
        errorMsg = "Waiting for internet",
      )
      _uiState.update {
        it.copy(
          notice = NoticeBanner(
            "${record.label} saved locally (${record.uploadedChunkIndices.size}/${record.totalChunks} chunks) — will upload automatically when online",
          ),
        )
      }
      activeUploadId = null
      activeUploadJob = null
      return null
    }

    if (active.transport == null && !bleEnabled) {
      pushProgress(
        phase = UploadPhase.PREPARING,
        uploadedChunks = record.uploadedChunkIndices.size,
        ackedBytes = record.ackedBytes,
        errorMsg = _uiState.value.connectivityBanner ?: "Connecting privately via Tor…",
      )
    }
    val transport = ensureActiveTransportReady(active)
    if (transport == null && !bleEnabled) {
      val reason = _uiState.value.connectivityBanner ?: "Waiting for Tor/internet"
      withContext(Dispatchers.IO) {
        outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, reason)
      }
      refreshOutboxUi(active.bundle.fingerprint)
      pushProgress(
        phase = UploadPhase.PAUSED_OFFLINE,
        uploadedChunks = record.uploadedChunkIndices.size,
        ackedBytes = record.ackedBytes,
        errorMsg = reason,
      )
      activeUploadId = null
      activeUploadJob = null
      return null
    }

    try {
      withContext(Dispatchers.IO) {
        outboxManager.updateUploadPhase(uploadId, UploadPhase.UPLOADING, null)
      }
      val doneSet = java.util.Collections.synchronizedSet(HashSet(record.uploadedChunkIndices))
      val ackedBytesRef = java.util.concurrent.atomic.AtomicInteger(record.ackedBytes)
      pushProgress(UploadPhase.UPLOADING, doneSet.size, ackedBytesRef.get())

      suspend fun sendOneChunk(chunk: SealedUploadChunk, isProbeChunk: Boolean): String? {
        if (cancelledUploadIds.contains(uploadId)) throw CancellationException("Cancelled")
        if (bleEnabled) {
          bleMeshTransport.broadcastSealedBlock(chunk.ciphertext, chunk.iv, chunk.expiresAtMs)
        }
        val (_, err) = publishSealedBundle(
          active = active,
          bundle = SealedEnvelopeBundle(
            ciphertext = chunk.ciphertext,
            iv = chunk.iv,
            clientSeq = "${record.mediaId}_${chunk.idx}",
            blockId = "",
            innerHash = chunk.innerHash,
            expiresAtMs = chunk.expiresAtMs,
            relayTtlSeconds = null,
            epoch = record.epoch,
          ),
          maxTransientRetries = 1,
          allowCompactFallback = isProbeChunk && allowCompactFallback,
          minAcksOverride = NostrMeshProtocol.MEDIA_REPLICATION_MIN_ACKS,
        )
        if (err != null) {
          if (bleEnabled && isNetworkReadyForSettings(_uiState.value.transportSettings).not()) {
            bleMeshTransport.queuePendingBridge(chunk.ciphertext, chunk.iv, chunk.expiresAtMs)
          }
          return err
        }
        doneSet.add(chunk.idx)
        val totalAcked = ackedBytesRef.addAndGet(chunk.payloadBytes).coerceAtMost(record.totalBytes)
        val speed = uploadSpeedTracker.record(chunk.payloadBytes.toLong())
        withContext(Dispatchers.IO) {
          outboxManager.markUploadChunkDone(uploadId, chunk.idx, chunk.payloadBytes)
        }
        pushProgress(UploadPhase.UPLOADING, doneSet.size, totalAcked, speed)
        return null
      }

      // Probe chunk 0 sequentially first so compact fallback can trigger cleanly on relay size caps.
      val chunk0 = record.chunks.firstOrNull { it.idx == 0 }
      if (chunk0 != null && !doneSet.contains(0)) {
        val err0 = sendOneChunk(chunk0, isProbeChunk = true)
        if (err0 != null) {
          if (allowCompactFallback && MediaUploadPolicy.shouldFallbackToCompact(err0)) {
            activeUploadId = null
            activeUploadJob = null
            return err0
          }
          if (!isNetworkReadyForSettings(_uiState.value.transportSettings) || err0.contains("Offline", ignoreCase = true)) {
            withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, err0) }
            refreshOutboxUi(active.bundle.fingerprint)
            pushProgress(UploadPhase.PAUSED_OFFLINE, doneSet.size, ackedBytesRef.get(), errorMsg = "Waiting for internet")
            return null
          }
          val sizeHint = if (
            !isCompactAttempt &&
            rawSizeForHint > MediaUploadPolicy.MAX_COMPACT_MEDIA_BYTES &&
            MediaUploadPolicy.isSizeRejection(err0)
          ) {
            " (${maxOf(1, (rawSizeForHint + 1023) / 1024)} KB exceeds 128 KB compact limit)"
          } else {
            ""
          }
          val priorHint = initialFailure?.let { (stdTotal, stdErr) ->
            " (after standard chunk 1/$stdTotal failed: ${MediaUploadPolicy.summarizeError(stdErr)})"
          }.orEmpty()
          val msg = MediaUploadPolicy.formatChunkError(record.label, 1, record.totalChunks, err0) + sizeHint + priorHint
          withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.FAILED, msg, incrementAttempts = true) }
          refreshOutboxUi(active.bundle.fingerprint)
          pushProgress(UploadPhase.FAILED, doneSet.size, ackedBytesRef.get(), errorMsg = msg)
          _uiState.update { it.copy(notice = NoticeBanner(msg, true)) }
          return null
        }
      }

      // Upload remaining chunks with bounded concurrency; step down to 1 with pacing on rate limits.
      val isTor = transport?.proxyUrl?.isNotEmpty() == true
      var effectiveConcurrency = MediaUploadPolicy.chooseChunkConcurrency(isTorMode = isTor, isCompactMode = isCompactAttempt)
      var steppedDownOnce = false
      while (true) {
        val remaining = record.chunks.filter { !doneSet.contains(it.idx) }
        if (remaining.isEmpty()) break
        val sem = Semaphore(effectiveConcurrency)
        val firstError = java.util.concurrent.atomic.AtomicReference<Pair<Int, String>?>(null)

        coroutineScope {
          val jobs = ArrayList<Job>(remaining.size)
          for (chunk in remaining) {
            val j = launch {
              val selfJob = kotlinx.coroutines.currentCoroutineContext()[Job]
              if (firstError.get() != null) return@launch
              sem.withPermit {
                if (firstError.get() != null) return@withPermit
                if ((isCompactAttempt || steppedDownOnce) && !bleEnabled) {
                  delay(MediaUploadPolicy.COMPACT_CHUNK_PACING_MS)
                }
                val err = sendOneChunk(chunk, isProbeChunk = false)
                if (err != null) {
                  val recorded = firstError.compareAndSet(null, chunk.idx to err)
                  if (recorded && (!isNetworkReadyForSettings(_uiState.value.transportSettings) || err.contains("Offline", ignoreCase = true))) {
                    jobs.forEach { sibling -> if (sibling !== selfJob) sibling.cancel() }
                  }
                }
              }
            }
            jobs.add(j)
          }
          jobs.forEach { it.join() }
        }

        val failedPair = firstError.get() ?: break
        val (failedIdx, err) = failedPair
        if (!isNetworkReadyForSettings(_uiState.value.transportSettings) || err.contains("Offline", ignoreCase = true)) {
          withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, err) }
          refreshOutboxUi(active.bundle.fingerprint)
          pushProgress(UploadPhase.PAUSED_OFFLINE, doneSet.size, ackedBytesRef.get(), errorMsg = "Paused — waiting for internet")
          _uiState.update {
            it.copy(
              notice = NoticeBanner(
                "${record.label} paused (${doneSet.size}/${record.totalChunks} chunks saved) — resumes when online",
              ),
            )
          }
          return null
        }
        if (effectiveConcurrency > 1 && !steppedDownOnce && MediaUploadPolicy.isRateLimitError(err)) {
          effectiveConcurrency = 1
          steppedDownOnce = true
          pushProgress(UploadPhase.RETRYING, doneSet.size, ackedBytesRef.get(), errorMsg = "Relay busy — retrying sequentially")
          delay(MediaUploadPolicy.COMPACT_CHUNK_PACING_MS * 2)
          continue
        }
        val msg = MediaUploadPolicy.formatChunkError(record.label, failedIdx + 1, record.totalChunks, err)
        withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.FAILED, msg, incrementAttempts = true) }
        refreshOutboxUi(active.bundle.fingerprint)
        pushProgress(UploadPhase.FAILED, doneSet.size, ackedBytesRef.get(), errorMsg = msg)
        _uiState.update { it.copy(notice = NoticeBanner(msg, true)) }
        return null
      }

      // Send manifest only after every chunk is acknowledged; never report 100% beforehand.
      if (session?.bundle?.fingerprint != active.bundle.fingerprint) return null
      if (cancelledUploadIds.contains(uploadId)) return null
      pushProgress(UploadPhase.FINALIZING, record.totalChunks, record.totalBytes)
      withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.FINALIZING, null) }
      val m = record.manifest
      if (bleEnabled) {
        bleMeshTransport.broadcastSealedBlock(m.ciphertext, m.iv, m.expiresAtMs)
      }
      val (_, manifestErr) = publishSealedBundle(
        active = active,
        bundle = SealedEnvelopeBundle(
          ciphertext = m.ciphertext,
          iv = m.iv,
          clientSeq = "${record.mediaId}_manifest",
          blockId = "",
          innerHash = m.innerHash,
          expiresAtMs = m.expiresAtMs,
          relayTtlSeconds = null,
          epoch = record.epoch,
        ),
        maxTransientRetries = 1,
        allowCompactFallback = false,
        minAcksOverride = NostrMeshProtocol.MEDIA_REPLICATION_MIN_ACKS,
      )
      if (manifestErr == null) {
        withContext(Dispatchers.IO) { outboxManager.removeUpload(uploadId) }
        refreshOutboxUi(active.bundle.fingerprint)
        _uiState.update {
          it.copy(
            mediaUploadProgress = null,
            uploadProgress = null,
          )
        }
        // Immediately fold sender's own sealed chunks + manifest locally for instant display.
        if (active.transport?.isNostrMesh == true && session?.bundle?.fingerprint == active.bundle.fingerprint) {
          val nowSec = System.currentTimeMillis() / 1000L
          val selfWrapped = ArrayList<NostrWrappedBlock>(record.chunks.size + 1)
          for (c in record.chunks) {
            selfWrapped.add(
              NostrWrappedBlock(
                innerHash = c.innerHash,
                ciphertext = c.ciphertext,
                iv = c.iv,
                createdAtSec = nowSec,
                eventId = c.innerHash,
                outerPubkey = "",
              ),
            )
          }
          selfWrapped.add(
            NostrWrappedBlock(
              innerHash = m.innerHash,
              ciphertext = m.ciphertext,
              iv = m.iv,
              createdAtSec = nowSec,
              eventId = m.innerHash,
              outerPubkey = "",
            ),
          )
          syncMutex.withLock {
            processNostrWrappedBlocks(
              selfWrapped,
              fromBle = false,
              persistToCache = true,
              markKnownOnBle = true,
              allowBleBroadcast = false,
            )
          }
        }
        sentSinceRekey += 1
        val rekeyThreshold = _uiState.value.autoRekeyEvery
        if (rekeyThreshold > 0 && sentSinceRekey >= rekeyThreshold && !rekeyInFlight) {
          sentSinceRekey = 0
          triggerRekey("auto")
        }
        wakeSyncLoop()
      } else if (!isNetworkReadyForSettings(_uiState.value.transportSettings) ||
        manifestErr.contains("Offline", ignoreCase = true)
      ) {
        withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, manifestErr) }
        refreshOutboxUi(active.bundle.fingerprint)
        pushProgress(UploadPhase.PAUSED_OFFLINE, record.totalChunks, record.totalBytes, errorMsg = "All chunks saved — waiting for internet to finish")
      } else {
        val msg = "${record.label} manifest failed (${record.totalChunks}/${record.totalChunks} chunks saved): $manifestErr"
        withContext(Dispatchers.IO) { outboxManager.updateUploadPhase(uploadId, UploadPhase.FAILED, msg, incrementAttempts = true) }
        refreshOutboxUi(active.bundle.fingerprint)
        pushProgress(UploadPhase.FAILED, record.totalChunks, record.totalBytes, errorMsg = msg)
        _uiState.update { it.copy(notice = NoticeBanner(msg, true)) }
      }
      return null
    } catch (ce: CancellationException) {
      if (!cancelledUploadIds.contains(uploadId)) {
        val saved = outboxManager.getUpload(uploadId)
        if (saved != null) {
          val reason = if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
            "Paused — waiting for internet"
          } else {
            "Upload paused"
          }
          withContext(kotlinx.coroutines.NonCancellable + Dispatchers.IO) {
            outboxManager.updateUploadPhase(uploadId, UploadPhase.PAUSED_OFFLINE, reason)
          }
          refreshOutboxUi(active.bundle.fingerprint)
          pushProgress(UploadPhase.PAUSED_OFFLINE, saved.uploadedChunkIndices.size, saved.ackedBytes, errorMsg = reason)
        }
      }
      throw ce
    } finally {
      cancelledUploadIds.remove(uploadId)
      if (activeUploadId == uploadId) {
        activeUploadId = null
        activeUploadJob = null
      }
    }
  }

  fun resumeUpload(uploadId: String) {
    val active = session ?: return
    if (activeUploadJob?.isActive == true) return
    val rec = outboxManager.getUpload(uploadId) ?: return
    if (rec.roomFp != active.bundle.fingerprint) return
    if (rec.epoch != active.bundle.epoch) {
      val msg = "Room key rotated to e${active.bundle.epoch} before upload finished (was e${rec.epoch}) — please re-send"
      viewModelScope.launch(Dispatchers.IO) {
        outboxManager.updateUploadPhase(uploadId, UploadPhase.FAILED, msg)
        refreshOutboxUi(active.bundle.fingerprint)
      }
      _uiState.update { it.copy(notice = NoticeBanner(msg, true)) }
      return
    }
    viewModelScope.launch {
      _uiState.update { it.copy(sending = true) }
      try {
        executeResumableUpload(
          active = active,
          uploadId = uploadId,
          isCompactAttempt = rec.chunkSize == MediaUploadPolicy.COMPACT_MEDIA_CHUNK_BYTES,
          allowCompactFallback = false,
          rawSizeForHint = rec.totalBytes,
        )
      } catch (_: CancellationException) {
      } finally {
        _uiState.update { it.copy(sending = false) }
      }
    }
  }

  private fun autoResumePausedUploads() {
    val active = session ?: return
    if (activeUploadJob?.isActive == true) return
    if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) return
    val next = outboxManager.getResumableUploadsForRoom(active.bundle.fingerprint)
      .firstOrNull { it.epoch == active.bundle.epoch && it.phase == UploadPhase.PAUSED_OFFLINE }
      ?: return
    resumeUpload(next.uploadId)
  }

  fun cancelActiveUpload(uploadId: String? = activeUploadId) {
    val targetId = uploadId ?: _uiState.value.uploadProgress?.uploadId
    if (targetId != null) {
      cancelledUploadIds.add(targetId)
    }
    if (targetId != null && targetId == activeUploadId) {
      activeUploadJob?.cancel()
      activeUploadJob = null
      activeUploadId = null
    }
    if (targetId != null) {
      viewModelScope.launch(Dispatchers.IO) {
        outboxManager.removeUpload(targetId)
        refreshOutboxUi(session?.bundle?.fingerprint)
      }
    }
    _uiState.update {
      it.copy(
        sending = false,
        mediaUploadProgress = null,
        uploadProgress = null,
        notice = NoticeBanner("Upload cancelled"),
      )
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
        if (e is CancellationException) throw e
        _uiState.update {
          it.copy(
            mediaUploadProgress = null,
            uploadProgress = null,
            notice = NoticeBanner("Voice note failed: ${e.message ?: "error"}", true),
          )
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
    val active = session ?: return
    if (kind == "rekey" || kind == "dag_sync") {
      if (_uiState.value.sending) return
      _uiState.update { it.copy(sending = true) }
      viewModelScope.launch {
        try {
          val ok = commitEnvelopeSuspend(kind, text, meta, ttl)
          if (ok && kind == "rekey") sentSinceRekey = 0
        } finally {
          _uiState.update { it.copy(sending = false) }
        }
      }
      return
    }

    // Offline-first outgoing queue: seal locally immediately (<25ms), persist encrypted,
    // display immediately as PENDING, and drain in background without blocking the composer.
    viewModelScope.launch {
      try {
        outboxLoaded.await()
        val sealedBundle = sealEnvelopeBundle(active, kind, text, meta, ttl)
        val rec = PendingEnvelopeRecord(
          queueId = "q_${sealedBundle.clientSeq}",
          roomFp = active.bundle.fingerprint,
          epoch = sealedBundle.epoch,
          clientSeq = sealedBundle.clientSeq,
          innerHash = sealedBundle.innerHash,
          blockId = sealedBundle.blockId,
          kind = kind,
          ciphertext = sealedBundle.ciphertext,
          iv = sealedBundle.iv,
          ttlSec = sealedBundle.relayTtlSeconds,
          expiresAtMs = sealedBundle.expiresAtMs,
          createdAtMs = System.currentTimeMillis(),
          state = DeliveryState.PENDING,
          isRelayCommit = active.backend != TransportBackend.NOSTR_MESH,
        )
        withContext(Dispatchers.IO) {
          outboxManager.enqueueEnvelope(rec)
        }
        if (_uiState.value.transportSettings.bleMeshEnabled) {
          bleMeshTransport.broadcastSealedBlock(sealedBundle.ciphertext, sealedBundle.iv, sealedBundle.expiresAtMs)
        }
        // Immediately decrypt our own queued envelope into local view on Nostr mesh
        // (relay echoes dedup by innerHash, preventing false replay flags on custom relays).
        if (active.backend == TransportBackend.NOSTR_MESH) {
          syncMutex.withLock {
            processNostrWrappedBlocks(
              listOf(
                NostrWrappedBlock(
                  innerHash = sealedBundle.innerHash,
                  ciphertext = sealedBundle.ciphertext,
                  iv = sealedBundle.iv,
                  createdAtSec = rec.createdAtMs / 1000L,
                  eventId = sealedBundle.innerHash,
                  outerPubkey = "",
                ),
              ),
              fromBle = false,
              persistToCache = false,
              markKnownOnBle = false,
              allowBleBroadcast = false,
            )
          }
        } else {
          decryptCustomRelayPreview(active, rec)?.let { preview ->
            synchronized(customRelayPendingLock) {
              customRelayPendingByQueueId[rec.queueId] = preview
            }
          }
        }
        refreshOutboxUi(active.bundle.fingerprint)
        if (!isNetworkReadyForSettings(_uiState.value.transportSettings)) {
          val blePeerCount = (_uiState.value.bleStatus as? BleMeshStatus.Active)?.peerCount ?: 0
          val note = if (blePeerCount > 0) {
            "Saved locally & broadcast to $blePeerCount BLE peer(s) — relay send pending"
          } else {
            "Saved locally (Pending) — will send automatically when internet returns"
          }
          _uiState.update { it.copy(notice = NoticeBanner(note)) }
        }
        scheduleOutboxDrain()
      } catch (e: Exception) {
        _uiState.update { it.copy(notice = NoticeBanner("Could not queue message: ${e.message ?: "error"}", true)) }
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
        val transport = ensureActiveTransportReady(active)
        if (transport == null) {
          val banner = if (forgedSigCount > 0) {
            NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          } else {
            NoticeBanner("Offline check · ${decodedHistory.size} cached block(s) · $tipCount DAG tip(s)$missingSuffix")
          }
          _uiState.update { it.copy(notice = banner) }
          return@launch
        }
        if (transport.isNostrMesh) {
          val relayCount = transport.nostrMesh?.relays?.size ?: 0
          val banner = if (forgedSigCount > 0) {
            NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          } else {
            NoticeBanner("✓ Mesh intact · ${decodedHistory.size} block(s) · $tipCount DAG tip(s)$missingSuffix ($relayCount relays)")
          }
          _uiState.update { it.copy(notice = banner) }
          return@launch
        }
        val res = transport.verifyChain(active.bundle.fingerprint)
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
      val transport = ensureActiveTransportReady(active)
      if (transport == null) {
        _uiState.update {
          it.copy(
            notice = NoticeBanner(
              _uiState.value.connectivityBanner ?: "Offline — cannot verify transaction right now",
              true,
            ),
          )
        }
        return@launch
      }
      val previouslyConfirmed = localVerifications["${block.height}:$cleanTx"]?.verifiedOnChain == true
      val res = transport.verifyTxOnMempool(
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
      mediaFetchTracker.clear()
    }
    lastMediaRecoveryAtMs = 0L
  }

  fun panicLock() {
    pollJob?.cancel()
    ttlJob?.cancel()
    mediaRecoveryJob?.cancel()
    mediaRecoveryJob = null
    detachLiveSubscription()
    outboxRetryJob?.cancel()
    outboxRetryJob = null
    outboxDrainJob?.cancel()
    outboxDrainJob = null
    activeUploadJob?.cancel()
    activeUploadJob = null
    activeUploadId = null
    cancelledUploadIds.clear()
    synchronized(customRelayPendingLock) { customRelayPendingByQueueId.clear() }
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
    consecutiveRelayFailures = 0
    backgroundedAtMs = null
    val pendingTotal = outboxManager.getPendingCountAllRooms()
    _uiState.update { st ->
      val base = MainUiState(
        onboardingDone = st.onboardingDone,
        transportSettings = st.transportSettings,
        torState = torRuntime.state.value,
        networkSnapshot = networkMonitor.snapshot.value,
        bleStatus = bleMeshTransport.status.value,
        outboxPendingCount = pendingTotal,
      )
      base.copy(connectivityBanner = recomputeConnectivityBanner(base))
    }
  }

  override fun onCleared() {
    networkMonitor.stop()
    panicLock()
    torRuntime.stop()
    super.onCleared()
  }
}
