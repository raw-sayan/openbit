package io.openbit.net

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicBoolean

enum class NetworkTransportType(val label: String) {
  NONE("none"),
  WIFI("Wi-Fi"),
  CELLULAR("mobile data"),
  ETHERNET("Ethernet"),
  BLUETOOTH("Bluetooth"),
  VPN("VPN"),
  OTHER("network"),
}

enum class ConnectivityStatus {
  ONLINE,
  NO_INTERNET_ACCESS,
  OFFLINE,
}

data class NetworkSnapshot(
  val status: ConnectivityStatus = ConnectivityStatus.OFFLINE,
  val hasNetwork: Boolean = false,
  val hasInternetCapability: Boolean = false,
  val isValidated: Boolean = false,
  val transport: NetworkTransportType = NetworkTransportType.NONE,
  val bluetoothEnabled: Boolean = false,
  val isMetered: Boolean = false,
  val updatedAtMs: Long = 0L,
) {
  val hasValidatedInternet: Boolean
    get() = status == ConnectivityStatus.ONLINE && isValidated

  val isOfflineOrUnvalidated: Boolean
    get() = !hasValidatedInternet
}

/**
 * Pure-JVM classifier so connectivity edge cases (captive portals, Bluetooth-only,
 * Wi-Fi/mobile disconnect, internet restoration) are deterministically testable.
 */
object ConnectivityClassifier {
  fun classify(
    hasActiveNetwork: Boolean,
    hasInternetCapability: Boolean,
    isValidated: Boolean,
    transport: NetworkTransportType,
    bluetoothEnabled: Boolean,
    isMetered: Boolean = false,
    nowMs: Long = System.currentTimeMillis(),
  ): NetworkSnapshot {
    val status = when {
      !hasActiveNetwork -> ConnectivityStatus.OFFLINE
      transport == NetworkTransportType.BLUETOOTH && !isValidated -> ConnectivityStatus.OFFLINE
      hasInternetCapability && isValidated -> ConnectivityStatus.ONLINE
      else -> ConnectivityStatus.NO_INTERNET_ACCESS
    }
    return NetworkSnapshot(
      status = status,
      hasNetwork = hasActiveNetwork,
      hasInternetCapability = hasInternetCapability,
      isValidated = isValidated,
      transport = if (hasActiveNetwork) transport else NetworkTransportType.NONE,
      bluetoothEnabled = bluetoothEnabled,
      isMetered = isMetered,
      updatedAtMs = nowMs,
    )
  }

  /**
   * Produces an honest, user-facing connection summary without claiming Bluetooth
   * can carry internet or relay messages unless OpenBit's BLE Mesh is actually active.
   */
  fun describeStatus(
    snapshot: NetworkSnapshot,
    bleMeshEnabled: Boolean,
    bleStatus: BleMeshStatus,
    torMode: TorMode,
    torState: TorState,
    relaysUnreachable: Boolean = false,
    healthyRelays: Int = 0,
    totalRelays: Int = 0,
    isNostrBackend: Boolean = true,
  ): String? {
    val blePeerCount = (bleStatus as? BleMeshStatus.Active)?.peerCount ?: 0
    val bleSuffix = when {
      bleStatus is BleMeshStatus.Active && blePeerCount > 0 ->
        "BLE Mesh active ($blePeerCount nearby peer${if (blePeerCount == 1) "" else "s"})"
      bleStatus is BleMeshStatus.Active ->
        "BLE Mesh active (0 nearby peers)"
      bleMeshEnabled && bleStatus is BleMeshStatus.PermissionRequired ->
        "BLE Mesh needs permission"
      bleMeshEnabled && bleStatus is BleMeshStatus.Unavailable ->
        bleStatus.reason
      snapshot.bluetoothEnabled && !bleMeshEnabled ->
        "Bluetooth ON, but OpenBit BLE Mesh is off"
      else -> null
    }

    return when (snapshot.status) {
      ConnectivityStatus.OFFLINE -> {
        val head = if (snapshot.transport == NetworkTransportType.BLUETOOTH) {
          "Offline (Bluetooth has no internet)"
        } else {
          "Offline — no internet connection"
        }
        if (bleSuffix != null) "$head · $bleSuffix" else head
      }
      ConnectivityStatus.NO_INTERNET_ACCESS -> {
        val head = "No internet access via ${snapshot.transport.label} (captive portal or dropped uplink)"
        if (bleSuffix != null) "$head · $bleSuffix" else head
      }
      ConnectivityStatus.ONLINE -> when {
        torMode == TorMode.BUILTIN && torState is TorState.Starting -> {
          val pct = if (torState.percent > 0) " (${torState.percent}%)" else ""
          "Connecting privately via Tor$pct…"
        }
        torMode == TorMode.BUILTIN && torState is TorState.Error ->
          "Tor unavailable: ${torState.message}"
        relaysUnreachable && isNostrBackend ->
          "Internet ON, but Nostr relays unreachable — retrying"
        relaysUnreachable ->
          "Internet ON, but relay unreachable — retrying"
        isNostrBackend && totalRelays > 0 && healthyRelays == 0 ->
          "Connecting to Nostr relays (0/$totalRelays reachable)…"
        else -> null
      }
    }
  }
}

class NetworkMonitor(context: Context) {
  private val appContext = context.applicationContext
  private val connectivityManager =
    appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
  private val bluetoothManager =
    appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager

  private val started = AtomicBoolean(false)
  private val _snapshot = MutableStateFlow(readCurrentSnapshot())
  val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()

  private val networkCallback = object : ConnectivityManager.NetworkCallback() {
    override fun onAvailable(network: Network) {
      refresh()
    }

    override fun onLost(network: Network) {
      refresh()
    }

    override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
      publishFromCapabilities(networkCapabilities)
    }

    override fun onUnavailable() {
      publish(
        ConnectivityClassifier.classify(
          hasActiveNetwork = false,
          hasInternetCapability = false,
          isValidated = false,
          transport = NetworkTransportType.NONE,
          bluetoothEnabled = readBluetoothEnabled(),
        ),
      )
    }
  }

  private val btStateReceiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
      if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
      val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
      if (state == BluetoothAdapter.STATE_ON || state == BluetoothAdapter.STATE_OFF) {
        refresh()
      }
    }
  }

  fun start() {
    if (!started.compareAndSet(false, true)) return
    refresh()
    try {
      connectivityManager?.registerDefaultNetworkCallback(networkCallback)
    } catch (_: Exception) {
    }
    try {
      ContextCompat.registerReceiver(
        appContext,
        btStateReceiver,
        IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
        ContextCompat.RECEIVER_EXPORTED,
      )
    } catch (_: Exception) {
    }
  }

  fun stop() {
    if (!started.compareAndSet(true, false)) return
    try {
      connectivityManager?.unregisterNetworkCallback(networkCallback)
    } catch (_: Exception) {
    }
    try {
      appContext.unregisterReceiver(btStateReceiver)
    } catch (_: Exception) {
    }
  }

  fun refresh(): NetworkSnapshot {
    val snap = readCurrentSnapshot()
    publish(snap)
    return snap
  }

  fun hasValidatedInternet(): Boolean = _snapshot.value.hasValidatedInternet

  private fun publish(next: NetworkSnapshot) {
    val prev = _snapshot.value
    if (
      prev.status != next.status ||
      prev.hasNetwork != next.hasNetwork ||
      prev.hasInternetCapability != next.hasInternetCapability ||
      prev.isValidated != next.isValidated ||
      prev.transport != next.transport ||
      prev.bluetoothEnabled != next.bluetoothEnabled ||
      prev.isMetered != next.isMetered
    ) {
      _snapshot.value = next
    }
  }

  private fun publishFromCapabilities(caps: NetworkCapabilities) {
    publish(
      ConnectivityClassifier.classify(
        hasActiveNetwork = true,
        hasInternetCapability = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
        isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        transport = detectTransport(caps),
        bluetoothEnabled = readBluetoothEnabled(),
        isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
      ),
    )
  }

  private fun readCurrentSnapshot(): NetworkSnapshot {
    val btOn = readBluetoothEnabled()
    val cm = connectivityManager ?: return ConnectivityClassifier.classify(
      hasActiveNetwork = false,
      hasInternetCapability = false,
      isValidated = false,
      transport = NetworkTransportType.NONE,
      bluetoothEnabled = btOn,
    )
    return try {
      val activeNet = cm.activeNetwork
      val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
      if (activeNet == null || caps == null) {
        ConnectivityClassifier.classify(
          hasActiveNetwork = false,
          hasInternetCapability = false,
          isValidated = false,
          transport = NetworkTransportType.NONE,
          bluetoothEnabled = btOn,
        )
      } else {
        ConnectivityClassifier.classify(
          hasActiveNetwork = true,
          hasInternetCapability = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
          isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
          transport = detectTransport(caps),
          bluetoothEnabled = btOn,
          isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
        )
      }
    } catch (_: Exception) {
      ConnectivityClassifier.classify(
        hasActiveNetwork = false,
        hasInternetCapability = false,
        isValidated = false,
        transport = NetworkTransportType.NONE,
        bluetoothEnabled = btOn,
      )
    }
  }

  private fun detectTransport(caps: NetworkCapabilities): NetworkTransportType = when {
    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkTransportType.WIFI
    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransportType.CELLULAR
    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkTransportType.ETHERNET
    caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> NetworkTransportType.BLUETOOTH
    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> NetworkTransportType.VPN
    else -> NetworkTransportType.OTHER
  }

  private fun readBluetoothEnabled(): Boolean = try {
    bluetoothManager?.adapter?.isEnabled == true
  } catch (_: Exception) {
    false
  }
}

class OfflineException(message: String) : IllegalStateException(message)
