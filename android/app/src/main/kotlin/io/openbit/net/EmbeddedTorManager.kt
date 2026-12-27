package io.openbit.net

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.os.IBinder
import androidx.localbroadcastmanager.content.LocalBroadcastManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import net.freehaven.tor.control.RawEventListener
import net.freehaven.tor.control.TorControlCommands
import org.torproject.jni.TorService
import java.io.File
import java.util.Locale

enum class TorMode(val prefValue: String) {
  BUILTIN("builtin"),
  EXTERNAL_PROXY("external"),
  DIRECT("direct");

  companion object {
    fun fromPref(raw: String?): TorMode = entries.firstOrNull { it.prefValue == raw } ?: BUILTIN
  }
}

enum class TorBridgeMode(val prefValue: String) {
  OFF("off"),
  OBFS4("obfs4"),
  SNOWFLAKE("snowflake"),
  CUSTOM("custom");

  companion object {
    fun fromPref(raw: String?): TorBridgeMode = entries.firstOrNull { it.prefValue == raw } ?: OFF
  }
}

data class TorBridgeConfig(
  val mode: TorBridgeMode = TorBridgeMode.OFF,
  val bridgeLines: List<String> = emptyList(),
  val transportPluginPath: String = "",
)

sealed interface OnionRendezvousState {
  data object Idle : OnionRendezvousState
  data object Starting : OnionRendezvousState
  data class Active(val onionUrl: String, val serviceId: String, val localPort: Int) : OnionRendezvousState
  data class Error(val message: String) : OnionRendezvousState
}

object TorBridgeProtocol {
  val DEFAULT_SNOWFLAKE_BRIDGES = listOf(
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
  )

  private val CTL_RE = Regex("[\\r\\n\\u0000-\\u001f\\u007f]")
  private val ONION_ID_RE = Regex("^[a-z2-7]{56}$")

  fun validateBridgeLine(rawLine: String): String {
    var line = rawLine.trim()
    if (line.isEmpty()) return ""
    require(!CTL_RE.containsMatchIn(line)) { "Unsafe control characters in Tor bridge line" }
    if (line.lowercase(Locale.US).startsWith("bridge ")) {
      line = line.replaceFirst(Regex("^bridge\\s+", RegexOption.IGNORE_CASE), "").trim()
    }
    require(line.length in 7..2048 && !line.startsWith("-")) { "Invalid Tor bridge line format" }
    val tokens = line.split(Regex("\\s+")).filter { it.isNotEmpty() }
    require(tokens.size >= 2) { "Tor bridge line must include endpoint and transport/fingerprint" }
    return line
  }

  fun validatePtPath(rawPath: String): String {
    val clean = rawPath.trim()
    if (clean.isEmpty()) return ""
    require(!CTL_RE.containsMatchIn(clean)) { "Unsafe characters in pluggable transport path" }
    return clean
  }

  fun buildTorrcContent(
    config: TorBridgeConfig,
    ptBinaryExists: (String) -> Boolean = { File(it).let { f -> f.exists() && f.canExecute() } },
    requirePtBinary: Boolean = true,
  ): String {
    if (config.mode == TorBridgeMode.OFF) return ""
    val cleaned = config.bridgeLines.map { validateBridgeLine(it) }.filter { it.isNotEmpty() }
    val effectiveLines = if (config.mode == TorBridgeMode.SNOWFLAKE && cleaned.isEmpty()) {
      DEFAULT_SNOWFLAKE_BRIDGES
    } else {
      cleaned
    }
    require(effectiveLines.isNotEmpty()) {
      "Tor bridge mode ${config.mode.prefValue} requires at least one Bridge line"
    }

    val transportsNeeded = LinkedHashSet<String>()
    for (line in effectiveLines) {
      val head = line.split(Regex("\\s+")).firstOrNull()?.lowercase(Locale.US).orEmpty()
      if (head in setOf("obfs4", "snowflake", "webtunnel", "meek_lite")) {
        transportsNeeded.add(head)
      }
    }

    val sb = StringBuilder()
    sb.append("UseBridges 1\n")
    if (transportsNeeded.isNotEmpty()) {
      val ptPath = validatePtPath(config.transportPluginPath)
      if (requirePtBinary) {
        require(ptPath.isNotEmpty() && ptBinaryExists(ptPath)) {
          "Pluggable transport (${transportsNeeded.joinToString(",")}) binary not configured/executable on Android. Set PT binary path or use External Proxy (Orbot with Snowflake/obfs4)."
        }
      }
      if (ptPath.isNotEmpty()) {
        sb.append("ClientTransportPlugin ${transportsNeeded.joinToString(",")} exec $ptPath\n")
      }
    }
    for (line in effectiveLines) {
      sb.append("Bridge $line\n")
    }
    return sb.toString()
  }

  fun isValidOnionServiceId(id: String): Boolean = ONION_ID_RE.matches(id.trim().lowercase(Locale.US))
}

sealed interface TorState {
  data object Stopped : TorState
  data class Starting(val percent: Int = 0, val summary: String = "") : TorState
  data class Ready(val socksHost: String, val socksPort: Int) : TorState {
    val proxyUrl: String get() = "socks5h://$socksHost:$socksPort"
  }
  data class Error(val message: String) : TorState
}

interface TorRuntime {
  val state: StateFlow<TorState>
  val onionState: StateFlow<OnionRendezvousState>
    get() = MutableStateFlow(OnionRendezvousState.Idle)
  fun start()
  fun stop()
  fun wipeCache()
  suspend fun awaitReady(timeoutMs: Long = 45_000L): TorState
  fun configureBridges(config: TorBridgeConfig) {}
  suspend fun startOnionRendezvous(localPort: Int, virtualPort: Int = 8787): OnionRendezvousState =
    OnionRendezvousState.Error("Onion rendezvous unsupported")
  suspend fun stopOnionRendezvous() {}
  suspend fun startCallOnionService(localPort: Int, virtualPort: Int = 8788): OnionRendezvousState =
    OnionRendezvousState.Error("Call onion service unsupported")
  suspend fun stopCallOnionService() {}
}

class EmbeddedTorManager(context: Context) : TorRuntime {
  private val appContext = context.applicationContext
  private val _state = MutableStateFlow<TorState>(TorState.Stopped)
  override val state: StateFlow<TorState> = _state.asStateFlow()

  private val _onionState = MutableStateFlow<OnionRendezvousState>(OnionRendezvousState.Idle)
  override val onionState: StateFlow<OnionRendezvousState> = _onionState.asStateFlow()

  private var bridgeConfig = TorBridgeConfig()
  private var boundService: TorService? = null
  private var bound = false
  private var receiverRegistered = false
  private var eventListenerAttached = false
  private var activeOnionServiceId: String? = null
  private var activeCallOnionServiceId: String? = null

  private val progressRegex = Regex("BOOTSTRAP\\s+PROGRESS=(\\d+)")
  private val summaryRegex = Regex("SUMMARY=\"([^\"]*)\"")

  private val controlEventListener = RawEventListener { keyword, data ->
    if (keyword == TorControlCommands.EVENT_STATUS_CLIENT && !data.isNullOrEmpty()) {
      if (data.contains("CIRCUIT_ESTABLISHED")) {
        publishReadyFromService()
        return@RawEventListener
      }
      val pct = progressRegex.find(data)?.groupValues?.getOrNull(1)?.toIntOrNull()
      val summary = summaryRegex.find(data)?.groupValues?.getOrNull(1).orEmpty()
      if (pct != null && _state.value !is TorState.Ready) {
        _state.value = TorState.Starting(pct.coerceIn(0, 100), summary)
      }
    }
  }

  private val statusReceiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
      if (intent == null) return
      val pkg = intent.getStringExtra(TorService.EXTRA_SERVICE_PACKAGE_NAME)
      if (!pkg.isNullOrEmpty() && pkg != appContext.packageName) return

      when (intent.action) {
        TorService.ACTION_STATUS -> {
          when (intent.getStringExtra(TorService.EXTRA_STATUS)) {
            TorService.STATUS_STARTING -> {
              attachControlListenerIfReady()
              if (_state.value !is TorState.Ready) {
                val cur = (_state.value as? TorState.Starting)?.percent ?: 0
                _state.value = TorState.Starting(cur)
              }
            }
            TorService.STATUS_ON -> {
              attachControlListenerIfReady()
              publishReadyFromService()
            }
            TorService.STATUS_STOPPING, TorService.STATUS_OFF -> {
              if (!bound) {
                _state.value = TorState.Stopped
              }
            }
          }
        }
        TorService.ACTION_ERROR -> {
          val msg = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty().ifBlank { "Tor failed to start" }
          _state.value = TorState.Error(msg)
        }
      }
    }
  }

  private val serviceConnection = object : ServiceConnection {
    override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
      val binder = service as? TorService.LocalBinder ?: return
      boundService = binder.service
      attachControlListenerIfReady()
      publishReadyFromService()
    }

    override fun onServiceDisconnected(name: ComponentName?) {
      boundService = null
      eventListenerAttached = false
      if (bound) {
        _state.value = TorState.Stopped
      }
    }
  }

  private fun attachControlListenerIfReady() {
    if (eventListenerAttached) return
    val ctrl = boundService?.torControlConnection ?: return
    try {
      ctrl.addRawEventListener(controlEventListener)
      eventListenerAttached = true
    } catch (_: Exception) {
    }
  }

  private fun publishReadyFromService() {
    val svc = boundService ?: return
    var port = svc.socksPort
    if (port <= 0) {
      val info = svc.getInfo("net/listeners/socks")?.trim()?.trim('"')
      val parsedPort = info?.substringAfterLast(":")?.toIntOrNull() ?: -1
      if (parsedPort in 1..65535) port = parsedPort
    }
    if (port in 1..65535) {
      _state.value = TorState.Ready("127.0.0.1", port)
    }
  }

  @Synchronized
  override fun configureBridges(config: TorBridgeConfig) {
    val changed = config != bridgeConfig
    bridgeConfig = config
    val isActive = bound || _state.value is TorState.Ready || _state.value is TorState.Starting
    if (!isActive && config.mode != TorBridgeMode.OFF) {
      return
    }
    val torrcContent = try {
      TorBridgeProtocol.buildTorrcContent(config)
    } catch (e: Exception) {
      _state.value = TorState.Error(e.message ?: "Invalid Tor bridge configuration")
      return
    }
    try {
      val torrc = TorService.getTorrc(appContext)
      torrc.parentFile?.mkdirs()
      torrc.writeText(torrcContent)
    } catch (e: Exception) {
      _state.value = TorState.Error("Unable to write torrc: ${e.message}")
      return
    }
    if (changed && isActive) {
      stop()
      start()
    }
  }

  @Synchronized
  override fun start() {
    if (bound && (_state.value is TorState.Ready || _state.value is TorState.Starting)) {
      return
    }
    if (bound) {
      stop()
    }
    try {
      val torrcContent = TorBridgeProtocol.buildTorrcContent(bridgeConfig)
      val torrc = TorService.getTorrc(appContext)
      torrc.parentFile?.mkdirs()
      torrc.writeText(torrcContent)
    } catch (e: Exception) {
      _state.value = TorState.Error(e.message ?: "Invalid Tor bridge configuration")
      return
    }
    if (!receiverRegistered) {
      val filter = IntentFilter().apply {
        addAction(TorService.ACTION_STATUS)
        addAction(TorService.ACTION_ERROR)
      }
      LocalBroadcastManager.getInstance(appContext).registerReceiver(statusReceiver, filter)
      receiverRegistered = true
    }
    _state.value = TorState.Starting(0, "Initializing")
    val intent = Intent(appContext, TorService::class.java)
    try {
      bound = appContext.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
      if (!bound) {
        _state.value = TorState.Error("Unable to bind built-in TorService")
      }
    } catch (e: Exception) {
      bound = false
      _state.value = TorState.Error(e.message ?: "Unable to start built-in Tor")
    }
  }

  override suspend fun startOnionRendezvous(localPort: Int, virtualPort: Int): OnionRendezvousState {
    require(localPort in 1..65535 && virtualPort in 1..65535) { "Invalid port for onion rendezvous" }
    _onionState.value = OnionRendezvousState.Starting
    val ready = awaitReady(45_000L)
    if (ready !is TorState.Ready) {
      val err = (ready as? TorState.Error)?.message ?: "Tor is not ready for onion service"
      val res = OnionRendezvousState.Error(err)
      _onionState.value = res
      return res
    }
    val ctrl = boundService?.torControlConnection
    if (ctrl == null) {
      val res = OnionRendezvousState.Error("Tor control connection unavailable")
      _onionState.value = res
      return res
    }
    return withContext(Dispatchers.IO) {
      try {
        activeOnionServiceId?.let { prev ->
          try {
            ctrl.delOnion(prev)
          } catch (_: Exception) {
          }
        }
        val reply = ctrl.addOnion(
          "NEW:ED25519-V3",
          mapOf(virtualPort to "127.0.0.1:$localPort"),
          listOf("DiscardPK"),
        )
        val serviceId = (
          reply["onionAddress"]
            ?: reply["serviceID"]
            ?: reply["ServiceID"]
            ?: reply.values.firstOrNull()
          )
          ?.trim()
          ?.removeSuffix(".onion")
          ?.lowercase(Locale.US)
          .orEmpty()
        if (!TorBridgeProtocol.isValidOnionServiceId(serviceId)) {
          val errState = OnionRendezvousState.Error("Tor did not return a valid v3 ServiceID")
          _onionState.value = errState
          return@withContext errState
        }
        activeOnionServiceId = serviceId
        val active = OnionRendezvousState.Active(
          onionUrl = "http://$serviceId.onion:$virtualPort",
          serviceId = serviceId,
          localPort = localPort,
        )
        _onionState.value = active
        active
      } catch (e: Exception) {
        val errState = OnionRendezvousState.Error(e.message ?: "ADD_ONION failed")
        _onionState.value = errState
        errState
      }
    }
  }

  override suspend fun stopOnionRendezvous() {
    val svcId = activeOnionServiceId ?: run {
      _onionState.value = OnionRendezvousState.Idle
      return
    }
    activeOnionServiceId = null
    val ctrl = boundService?.torControlConnection
    withContext(Dispatchers.IO) {
      try {
        ctrl?.delOnion(svcId)
      } catch (_: Exception) {
      }
    }
    _onionState.value = OnionRendezvousState.Idle
  }

  override suspend fun startCallOnionService(localPort: Int, virtualPort: Int): OnionRendezvousState {
    require(localPort in 1..65535 && virtualPort in 1..65535) { "Invalid port for call onion service" }
    val ready = awaitReady(45_000L)
    if (ready !is TorState.Ready) {
      val err = (ready as? TorState.Error)?.message ?: "Tor is not ready for call onion service"
      return OnionRendezvousState.Error(err)
    }
    val ctrl = boundService?.torControlConnection
      ?: return OnionRendezvousState.Error("Tor control connection unavailable")
    return withContext(Dispatchers.IO) {
      try {
        activeCallOnionServiceId?.let { prev ->
          try {
            ctrl.delOnion(prev)
          } catch (_: Exception) {
          }
        }
        val reply = ctrl.addOnion(
          "NEW:ED25519-V3",
          mapOf(virtualPort to "127.0.0.1:$localPort"),
          listOf("DiscardPK"),
        )
        val serviceId = (
          reply["onionAddress"]
            ?: reply["serviceID"]
            ?: reply["ServiceID"]
            ?: reply.values.firstOrNull()
          )
          ?.trim()
          ?.removeSuffix(".onion")
          ?.lowercase(Locale.US)
          .orEmpty()
        if (!TorBridgeProtocol.isValidOnionServiceId(serviceId)) {
          return@withContext OnionRendezvousState.Error("Tor did not return a valid v3 ServiceID")
        }
        activeCallOnionServiceId = serviceId
        OnionRendezvousState.Active(
          onionUrl = "http://$serviceId.onion:$virtualPort",
          serviceId = serviceId,
          localPort = localPort,
        )
      } catch (e: Exception) {
        OnionRendezvousState.Error(e.message ?: "ADD_ONION failed")
      }
    }
  }

  override suspend fun stopCallOnionService() {
    val svcId = activeCallOnionServiceId ?: return
    activeCallOnionServiceId = null
    val ctrl = boundService?.torControlConnection
    withContext(Dispatchers.IO) {
      try {
        ctrl?.delOnion(svcId)
      } catch (_: Exception) {
      }
    }
  }

  @Synchronized
  override fun stop() {
    activeOnionServiceId = null
    activeCallOnionServiceId = null
    _onionState.value = OnionRendezvousState.Idle
    val ctrl = boundService?.torControlConnection
    if (ctrl != null && eventListenerAttached) {
      try {
        ctrl.removeRawEventListener(controlEventListener)
      } catch (_: Exception) {
      }
    }
    eventListenerAttached = false
    if (bound) {
      try {
        appContext.unbindService(serviceConnection)
      } catch (_: Exception) {
      }
      bound = false
    }
    boundService = null
    if (receiverRegistered) {
      try {
        LocalBroadcastManager.getInstance(appContext).unregisterReceiver(statusReceiver)
      } catch (_: Exception) {
      }
      receiverRegistered = false
    }
    _state.value = TorState.Stopped
  }

  @Synchronized
  override fun wipeCache() {
    stop()
    try {
      File(appContext.cacheDir, TorService.TAG).deleteRecursively()
    } catch (_: Exception) {
    }
    try {
      appContext.getDir("torservice", Context.MODE_PRIVATE).deleteRecursively()
    } catch (_: Exception) {
    }
    try {
      File(appContext.filesDir, "torservice").deleteRecursively()
    } catch (_: Exception) {
    }
  }

  override suspend fun awaitReady(timeoutMs: Long): TorState {
    val current = _state.value
    if (current is TorState.Ready) return current
    if (current is TorState.Stopped || current is TorState.Error) {
      start()
    }
    return withTimeoutOrNull(timeoutMs) {
      _state.first { it is TorState.Ready || it is TorState.Error || it is TorState.Stopped }
    } ?: TorState.Error("Tor bootstrap timed out after ${timeoutMs / 1000}s")
  }
}
