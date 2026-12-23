package io.openbit.net

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.os.IBinder
import androidx.localbroadcastmanager.content.LocalBroadcastManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import net.freehaven.tor.control.RawEventListener
import net.freehaven.tor.control.TorControlCommands
import org.torproject.jni.TorService
import java.io.File

enum class TorMode(val prefValue: String) {
  BUILTIN("builtin"),
  EXTERNAL_PROXY("external"),
  DIRECT("direct");

  companion object {
    fun fromPref(raw: String?): TorMode = entries.firstOrNull { it.prefValue == raw } ?: BUILTIN
  }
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
  fun start()
  fun stop()
  fun wipeCache()
  suspend fun awaitReady(timeoutMs: Long = 45_000L): TorState
}

class EmbeddedTorManager(context: Context) : TorRuntime {
  private val appContext = context.applicationContext
  private val _state = MutableStateFlow<TorState>(TorState.Stopped)
  override val state: StateFlow<TorState> = _state.asStateFlow()

  private var boundService: TorService? = null
  private var bound = false
  private var receiverRegistered = false
  private var eventListenerAttached = false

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
  override fun start() {
    if (bound && (_state.value is TorState.Ready || _state.value is TorState.Starting)) {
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

  @Synchronized
  override fun stop() {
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
