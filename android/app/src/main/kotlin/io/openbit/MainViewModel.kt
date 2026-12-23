package io.openbit

import android.app.Application
import android.content.Context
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
import io.openbit.net.EmbeddedTorManager
import io.openbit.net.NostrMeshProtocol
import io.openbit.net.NostrWrappedBlock
import io.openbit.net.RawBlock
import io.openbit.net.RoomInfo
import io.openbit.net.TorMode
import io.openbit.net.TorRuntime
import io.openbit.net.TorState
import io.openbit.net.TransportBackend
import io.openbit.net.TransportClient
import io.openbit.state.ChainEngine
import io.openbit.state.DecodedBlock
import io.openbit.state.FoldedChainState
import io.openbit.state.GraceKey
import io.openbit.state.PayloadV2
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
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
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
) {
  val torEnabled: Boolean get() = torMode != TorMode.DIRECT
  val effectiveBackend: TransportBackend
    get() = if (relayUrl.trim().isNotEmpty()) TransportBackend.RELAY else backend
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
  private var backgroundedAtMs: Long? = null
  private var pollJob: Job? = null
  private var ttlJob: Job? = null

  companion object {
    private val PERSISTENT_KINDS = setOf("rekey", "wallet", "pay", "split", "settle", "vote", "rsvp", "ack")
    private const val BACKGROUND_AUTO_LOCK_MS = 30_000L
    private const val TOR_BOOTSTRAP_TIMEOUT_MS = 45_000L
  }

  init {
    viewModelScope.launch {
      torRuntime.state.collect { st ->
        _uiState.update { it.copy(torState = st) }
      }
    }
    if (_uiState.value.transportSettings.torMode == TorMode.BUILTIN) {
      torRuntime.start()
    }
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

  fun onAppBackgrounded() {
    backgroundedAtMs = System.currentTimeMillis()
  }

  fun onAppForegrounded() {
    if (_uiState.value.transportSettings.torMode == TorMode.BUILTIN &&
      torRuntime.state.value is TorState.Stopped
    ) {
      torRuntime.start()
    }
    val bgAt = backgroundedAtMs ?: return
    backgroundedAtMs = null
    if (session != null && System.currentTimeMillis() - bgAt >= BACKGROUND_AUTO_LOCK_MS) {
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
    _uiState.update { it.copy(defaultTtlSeconds = clean) }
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

  fun nukeAll() {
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
        val newTransport = TransportClient(
          relayUrl = settings.relayUrl,
          proxyUrl = activeProxy,
          backend = settings.effectiveBackend,
          nostrRelays = settings.nostrRelays,
          allowDirect = settings.torMode == TorMode.DIRECT,
        )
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
    val secret = CryptoEngine.generateHighEntropyRoomSecret()
    val label = "rand-${secret.take(8)}"
    beginGateEntry(
      phrase = secret,
      label = label,
      prefilledPin = pin,
      nick = nick,
      shareableSecret = secret,
    )
  }

  fun joinRoomInput(rawInput: String, pin: String = "", nick: String = "") {
    val trimmed = rawInput.trim()
      .replace(Regex("^openbit://", RegexOption.IGNORE_CASE), "")
      .trim()
    if (trimmed.isEmpty()) {
      createNewPrivateRoom(nick = nick, pin = pin)
      return
    }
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
        client = TransportClient(
          relayUrl = settings.relayUrl,
          proxyUrl = activeProxy,
          backend = settings.effectiveBackend,
          nostrRelays = settings.nostrRelays,
          allowDirect = settings.torMode == TorMode.DIRECT,
        )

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
                  kdfSalt = null,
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
        val kdfSalt = probe?.kdfSalt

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
            kdfSalt = kdfSalt,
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
                kdfSalt = kdfSalt,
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
  ) {
    val bundle = withContext(Dispatchers.Default) {
      CryptoEngine.deriveRoomBundle(phrase, pin = passcode, version = "v4")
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
    graceKey?.wipe()
    priorEpochKeys.values.forEach { it.wipe() }
    priorEpochKeys.clear()
    seenSenderSeq.clear()
    localVerifications.clear()
    session = VaultSession(room, bundle, identity, alias, client)
    graceKey = null
    decodedHistory.clear()
    seenIds.clear()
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
        TransportClient(
          relayUrl = settings.relayUrl,
          proxyUrl = activeProxy,
          backend = settings.effectiveBackend,
          nostrRelays = settings.nostrRelays,
          allowDirect = settings.torMode == TorMode.DIRECT,
        )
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
            shareableSecret = null,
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
    fromDialog: Boolean,
  ) {
    try {
      val creds = withContext(Dispatchers.Default) {
        if (isNewChannel && gateSupported) {
          CryptoEngine.computeGateCredentials(phrase, passcode, version = "v4")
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
      graceKey?.wipe()
      priorEpochKeys.values.forEach { it.wipe() }
      priorEpochKeys.clear()
      seenSenderSeq.clear()
      localVerifications.clear()
      session = VaultSession(room, creds.bundle, identity, alias, client)
      graceKey = null
      decodedHistory.clear()
      seenIds.clear()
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
          fingerprint = creds.bundle.fingerprint,
          epoch = creds.bundle.epoch,
          alias = alias,
          pubFp = identity.pubFp,
          modeLabel = client.modeLabel,
          totalHeight = room.height,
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
            if (client.proxyUrl.isEmpty() && (client.relayUrl.isBlank() || !TransportClient.isLoopbackHost(java.net.URI(client.relayUrl).host.orEmpty()))) {
              "Connected via ${client.modeLabel} (DIRECT — IP visible without Tor)"
            } else {
              "Connected via ${client.modeLabel} · AES-256-GCM · P-256"
            },
          ),
        )
      }

      startLoops()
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
        val s = session ?: break
        val now = System.currentTimeMillis()
        val hasActiveDrop = decodedHistory.any { b ->
          val ttl = b.ttl ?: 0
          ttl > 0 && !b.burnedLocally
        }
        if (hasActiveDrop) {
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
        }
      }
    }
  }

  private suspend fun pullOnce() {
    val active = session ?: return
    try {
      if (active.transport.isNostrMesh) {
        val mesh = active.transport.nostrMesh ?: return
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
        val pending = fetchRes.blocks.filter { !seenIds.contains(it.innerHash) }
        if (pending.isEmpty()) return

        var remaining = pending
        for (pass in 0 until 4) {
          if (remaining.isEmpty()) break
          val curSession = session ?: return
          val openedRows = ArrayList<Pair<Long, RawBlock>>()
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
                  json.parseToJsonElement(plain).jsonObject
                } catch (_: Exception) {
                  null
                }
                val innerTs = parsed?.get("ts")?.jsonPrimitive?.longOrNull ?: (b.createdAtSec * 1000L)
                val rawRow = RawBlock(
                  id = b.innerHash,
                  height = 0L,
                  alias = parsed?.get("alias")?.jsonPrimitive?.contentOrNull ?: "anon",
                  kind = parsed?.get("kind")?.jsonPrimitive?.contentOrNull ?: "msg",
                  ciphertext = b.ciphertext,
                  iv = b.iv,
                  prevHash = "",
                  hash = b.innerHash,
                  nonce = 0L,
                  createdAt = java.time.Instant.ofEpochMilli(innerTs).toString(),
                  hashVersion = 1,
                  shredded = false,
                )
                openedRows.add(innerTs to rawRow)
              } else {
                stillLocked.add(b)
              }
            }
          }

          if (openedRows.isEmpty()) break
          val sortedRows = openedRows
            .sortedWith(compareBy<Pair<Long, RawBlock>> { it.first }.thenBy { it.second.id })
            .map { (_, r) ->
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
              priorEpochKeys = priorEpochKeys,
              seenSenderSeq = seenSenderSeq,
              allowLegacyV2 = _uiState.value.transportSettings.allowLegacyV2,
            )
          }
          if (session == null) return
          for (b in decoded.blocks) {
            if (!b.sigValid) forgedSigCount += 1
            seenIds.add(b.id)
            lastHeight = maxOf(lastHeight, b.height)
            decodedHistory.add(b)
          }
          graceKey = decoded.graceKey
          priorEpochKeys.clear()
          priorEpochKeys.putAll(decoded.priorEpochKeys)
          if (decoded.ratcheted) {
            session = curSession.copy(bundle = decoded.bundle)
            sentSinceRekey = 0
          }
          val s = session ?: return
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
          remaining = stillLocked
          if (!decoded.ratcheted) break
        }
        return
      }

      for (batch in 0 until 10) {
        val rows: List<RawBlock> = active.transport.fetchBlocks(active.bundle.fingerprint, lastHeight)
        if (rows.isEmpty()) break
        val ordered = rows.sortedBy { it.height }
        val fresh = ordered.filter { !seenIds.contains(it.id) }

        if (fresh.isNotEmpty()) {
          val decoded = withContext(Dispatchers.Default) {
            ChainEngine.decodeRawBlocksWithRatchet(
              rows = fresh,
              bundle = active.bundle,
              myPubFp = active.identity.pubFp,
              myAlias = active.alias,
              graceKey = graceKey,
              priorEpochKeys = priorEpochKeys,
              seenSenderSeq = seenSenderSeq,
              allowLegacyV2 = _uiState.value.transportSettings.allowLegacyV2,
            )
          }
          if (session == null) return
          val rawById = fresh.associateBy { it.id }
          var hitDeferred = false
          for (b in decoded.blocks) {
            val defer = decoded.ratcheted && b.sealed && !b.shredded
            if (defer) {
              hitDeferred = true
              break
            }
            val r = rawById[b.id]
            if (r != null) {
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
            }
            if (!b.sigValid) forgedSigCount += 1
            seenIds.add(b.id)
            lastHeight = maxOf(lastHeight, b.height)
            decodedHistory.add(b)
          }
          graceKey = decoded.graceKey
          priorEpochKeys.clear()
          priorEpochKeys.putAll(decoded.priorEpochKeys)
          if (decoded.ratcheted) {
            session = active.copy(bundle = decoded.bundle)
            sentSinceRekey = 0
          }
          val s = session ?: return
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
          if (hitDeferred) break
        }
        if (rows.size < 500) break
      }
    } catch (_: Exception) {
      // Silent retry on next poll tick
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
      is ParsedCommand.VerifyTx -> verifyTxOnChain(parsed.height, parsed.txid)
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
          _uiState.update { it.copy(defaultTtlSeconds = null, notice = NoticeBanner("Default message auto-burn disabled")) }
        } else {
          val parsedTtl = BtcEngine.parseTtlSeconds(arg) ?: arg.toIntOrNull()?.coerceIn(5, 86400)
          if (parsedTtl == null || parsedTtl < 5) {
            _uiState.update { it.copy(notice = NoticeBanner("usage: /ttl <5s..24h|off>", true)) }
          } else {
            _uiState.update { it.copy(defaultTtlSeconds = parsedTtl, notice = NoticeBanner("Default burn TTL → ${parsedTtl}s")) }
          }
        }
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
              _uiState.update { it.copy(notice = NoticeBanner("usage: /rekey [auto <1..1000|off>]", true)) }
            } else {
              _uiState.update { it.copy(autoRekeyEvery = n, notice = NoticeBanner("Auto-rekey → every $n messages")) }
            }
          }
        } else {
          triggerRekey()
        }
      }
      "/help" -> {
        _uiState.update {
          it.copy(notice = NoticeBanner("Commands: /pay /split /wallet /verifytx /ttl /drop /rekey /tor /verify /lock /nuke"))
        }
      }
    }
  }

  fun sendEnvelope(kind: String, text: String, meta: JsonObject? = null, ttl: Int? = null) {
    val active = session ?: return
    if (_uiState.value.sending) return
    _uiState.update { it.copy(sending = true) }

    val defaultTtl = _uiState.value.defaultTtlSeconds
    val effectiveTtl = ttl ?: if (kind !in PERSISTENT_KINDS) defaultTtl else null

    viewModelScope.launch {
      try {
        val sealed = withContext(Dispatchers.Default) {
          val clientSeq = CryptoEngine.randomHex(12)
          val canonical = CryptoEngine.canonicalEnvelopeV3(
            version = 3,
            kind = kind,
            alias = active.alias,
            pubFp = active.identity.pubFp,
            clientSeq = clientSeq,
            t = text,
            meta = meta,
            ttl = effectiveTtl,
            epoch = active.bundle.epoch,
            roomFp = active.bundle.fingerprint,
          )
          val sig = CryptoEngine.signEnvelope(active.identity.privateKey, canonical)
          val pow = CryptoEngine.mineClientCommitment(clientSeq, 2)
          val env = PayloadV2(
            v = 3,
            kind = kind,
            t = text,
            alias = active.alias,
            pub = active.identity.pub,
            pubFp = active.identity.pubFp,
            sig = sig,
            clientSeq = clientSeq,
            clientNonce = pow.nonce,
            clientPow = pow.hash,
            ttl = effectiveTtl,
            epoch = if (active.bundle.epoch > 0) active.bundle.epoch else null,
            ts = System.currentTimeMillis(),
            meta = meta,
          )
          val envJson = json.encodeToString(env)
          CryptoEngine.sealRaw(
            keyBytes = active.bundle.aesKeyBytes,
            jsonString = envJson,
            aad = CryptoEngine.epochAad(active.bundle),
          )
        }

        if (active.transport.isNostrMesh) {
          active.transport.nostrMesh!!.publishSealedBlock(
            ciphertext = sealed.ciphertext,
            iv = sealed.iv,
            tagKeyBytes = active.bundle.tagKeyBytes,
          )
        } else {
          active.transport.commitBlock(
            codeHash = active.bundle.fingerprint,
            blindedAlias = CryptoEngine.ephemeralBlockAlias(),
            ciphertext = sealed.ciphertext,
            iv = sealed.iv,
            ttlSeconds = effectiveTtl,
          )
        }
        pullOnce()
        _uiState.update { it.copy(sending = false) }
        if (kind == "rekey") {
          sentSinceRekey = 0
        } else {
          sentSinceRekey += 1
          val rekeyThreshold = _uiState.value.autoRekeyEvery
          if (rekeyThreshold > 0 && sentSinceRekey >= rekeyThreshold && !rekeyInFlight) {
            sentSinceRekey = 0
            triggerRekey("auto")
          }
        }
      } catch (e: Exception) {
        _uiState.update { it.copy(notice = NoticeBanner("Rejected: ${e.message ?: "error"}", true)) }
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

  fun triggerRekey(reason: String = "manual") {
    if (session == null || rekeyInFlight) return
    rekeyInFlight = true
    viewModelScope.launch {
      try {
        pullOnce()
        val active = session ?: return@launch
        val nextEpoch = active.bundle.epoch + 1
        val seed = CryptoEngine.randomHex(16)
        sendEnvelope(
          kind = "rekey",
          text = "epoch key rotation (legacy PSK) → e$nextEpoch",
          meta = buildJsonObject {
            put("nextEpoch", JsonPrimitive(nextEpoch))
            put("seed", JsonPrimitive(seed))
            put("reason", JsonPrimitive(reason))
          },
        )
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
        if (active.transport.isNostrMesh) {
          val relayCount = active.transport.nostrMesh?.relays?.size ?: 0
          val banner = if (forgedSigCount > 0) {
            NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          } else {
            NoticeBanner("✓ Mesh intact · ${decodedHistory.size} block(s) AES-GCM + ECDSA verified ($relayCount relays)")
          }
          _uiState.update { it.copy(notice = banner) }
          return@launch
        }
        val res = active.transport.verifyChain(active.bundle.fingerprint)
        val banner = when {
          localBrokenAt != null -> NoticeBanner("⚠ Local prev_hash mismatch at block #$localBrokenAt", true)
          forgedSigCount > 0 -> NoticeBanner("⚠ $forgedSigCount block(s) failed ECDSA verification", true)
          res.valid -> NoticeBanner("✓ Chain intact · ${res.blocks} block(s) server + local ECDSA verified")
          else -> NoticeBanner("⚠ Broken chain at block #${res.brokenAt}", true)
        }
        _uiState.update { it.copy(notice = banner) }
      } catch (e: Exception) {
        _uiState.update { it.copy(notice = NoticeBanner("Verify failed: ${e.message}", true)) }
      }
    }
  }

  fun verifyTxOnChain(requestedHeight: Int?, txid: String) {
    val active = session ?: return
    val folded = _uiState.value.folded
    val candidates = folded.visibleBlocks.filter { it.kind == "pay" || it.kind == "split" }
    val block = if (requestedHeight != null) {
      candidates.lastOrNull { it.height == requestedHeight.toLong() }
    } else {
      candidates.lastOrNull()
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

    _uiState.update { it.copy(notice = NoticeBanner("Verifying txid on mempool.space (provider-reported)…")) }
    viewModelScope.launch {
      val previouslyConfirmed = localVerifications["${block.height}:$cleanTx"]?.verifiedOnChain == true
      val res = active.transport.verifyTxOnMempool(
        cleanTx,
        resolved.address,
        minSats,
        DEFAULT_MIN_CONFIRMATIONS,
        previouslyConfirmed = previouslyConfirmed,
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

  fun panicLock() {
    pollJob?.cancel()
    ttlJob?.cancel()
    session?.transport?.close()
    session?.bundle?.wipe()
    graceKey?.wipe()
    graceKey = null
    priorEpochKeys.values.forEach { it.wipe() }
    priorEpochKeys.clear()
    seenSenderSeq.clear()
    verifiedPeers.clear()
    localVerifications.clear()
    session = null
    nwcConfig = null
    decodedHistory.clear()
    seenIds.clear()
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
