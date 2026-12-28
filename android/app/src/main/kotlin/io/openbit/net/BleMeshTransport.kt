package io.openbit.net

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import io.openbit.crypto.CryptoEngine
import io.openbit.state.ClientRateLimiter
import io.openbit.state.PeerRateLimiter
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Arrays
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

object BleMeshProtocol {
  const val CHUNK_VERSION = 1
  const val HEADER_BYTES = 32
  const val MAC_BYTES = 32
  const val MAX_FRAME_BYTES = 512
  const val MAX_PAYLOAD_BYTES = MAX_FRAME_BYTES - HEADER_BYTES - MAC_BYTES // 448
  const val DEFAULT_MAX_HOPS = 5
  const val MAX_CHUNKS = 1024
  const val FLAG_HAS_EXPIRY = 0x01

  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private fun formatUuidFrom16Bytes(bytes: ByteArray): UUID {
    val b = bytes.copyOfRange(0, 16)
    b[6] = ((b[6].toInt() and 0x0F) or 0x40).toByte()
    b[8] = ((b[8].toInt() and 0x3F) or 0x80).toByte()
    val buf = ByteBuffer.wrap(b)
    return UUID(buf.long, buf.long)
  }

  fun deriveBleServiceUuid(tagKeyBytes: ByteArray, dayBucket: Long): UUID {
    val msg = "openbit:ble:service:v1:$dayBucket".toByteArray(Charsets.UTF_8)
    val digest = CryptoEngine.hmacSha256(tagKeyBytes, msg)
    return formatUuidFrom16Bytes(digest)
  }

  fun deriveBleCharacteristicUuid(tagKeyBytes: ByteArray): UUID {
    val msg = "openbit:ble:char:v1".toByteArray(Charsets.UTF_8)
    val digest = CryptoEngine.hmacSha256(tagKeyBytes, msg)
    return formatUuidFrom16Bytes(digest)
  }

  fun getSubscriptionServiceUuids(
    tagKeyBytes: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
  ): List<UUID> {
    val today = NostrMeshProtocol.getUtcDayBucket(nowMs)
    val buckets = ArrayList<Long>(3)
    buckets.add(today - 1L)
    buckets.add(today)
    if (Math.floorMod(nowMs, 86_400_000L) >= 85_500_000L) {
      buckets.add(today + 1L)
    }
    return buckets.map { deriveBleServiceUuid(tagKeyBytes, it) }
  }

  fun computePacketId(ciphertext: String, iv: String): ByteArray =
    CryptoEngine.sha256Bytes("$ciphertext|$iv").copyOfRange(0, 16)

  private fun computeChunkMac(
    tagKeyBytes: ByteArray,
    headerZeroHop: ByteArray,
    payload: ByteArray,
  ): ByteArray {
    val prefix = "openbit:ble:chunk:v1|".toByteArray(Charsets.UTF_8)
    val input = ByteArray(prefix.size + headerZeroHop.size + payload.size)
    System.arraycopy(prefix, 0, input, 0, prefix.size)
    System.arraycopy(headerZeroHop, 0, input, prefix.size, headerZeroHop.size)
    System.arraycopy(payload, 0, input, prefix.size + headerZeroHop.size, payload.size)
    return CryptoEngine.hmacSha256(tagKeyBytes, input)
  }

  fun chunkBlePacket(
    ciphertext: String,
    iv: String,
    tagKeyBytes: ByteArray,
    expiresAtMs: Long? = null,
    maxHops: Int = DEFAULT_MAX_HOPS,
    maxFrameBytes: Int = MAX_FRAME_BYTES,
  ): List<ByteArray> {
    require(ciphertext.isNotEmpty() && iv.isNotEmpty()) {
      "Sealed ciphertext and iv are required for BLE chunking"
    }
    require(maxHops in 1..DEFAULT_MAX_HOPS) { "maxHops must be 1..$DEFAULT_MAX_HOPS" }
    val frameCap = maxFrameBytes.coerceIn(96, MAX_FRAME_BYTES)
    val maxPayload = frameCap - HEADER_BYTES - MAC_BYTES
    val envelopeBytes = json.encodeToString(
      JsonObject.serializer(),
      buildJsonObject {
        put("v", JsonPrimitive(1))
        put("ct", JsonPrimitive(ciphertext))
        put("iv", JsonPrimitive(iv))
      },
    ).toByteArray(Charsets.UTF_8)

    val totalChunks = (envelopeBytes.size + maxPayload - 1) / maxPayload
    require(totalChunks in 1..MAX_CHUNKS) { "BLE payload chunk count out of bounds ($totalChunks)" }

    val packetId = computePacketId(ciphertext, iv)
    val expVal = if (expiresAtMs != null && expiresAtMs > 0L) expiresAtMs else 0L
    val flags = if (expVal > 0L) FLAG_HAS_EXPIRY else 0

    val out = ArrayList<ByteArray>(totalChunks)
    for (i in 0 until totalChunks) {
      val from = i * maxPayload
      val to = minOf(envelopeBytes.size, from + maxPayload)
      val slice = envelopeBytes.copyOfRange(from, to)
      val header = ByteBuffer.allocate(HEADER_BYTES).apply {
        put(CHUNK_VERSION.toByte())
        put(flags.toByte())
        put(0.toByte())
        put(maxHops.toByte())
        put(packetId)
        putShort(i.toShort())
        putShort(totalChunks.toShort())
        putLong(expVal)
      }.array()
      val mac = computeChunkMac(tagKeyBytes, header, slice)
      val frame = ByteArray(HEADER_BYTES + slice.size + MAC_BYTES)
      System.arraycopy(header, 0, frame, 0, HEADER_BYTES)
      System.arraycopy(slice, 0, frame, HEADER_BYTES, slice.size)
      System.arraycopy(mac, 0, frame, HEADER_BYTES + slice.size, MAC_BYTES)
      out.add(frame)
    }
    return out
  }

  sealed interface ChunkDecodeResult {
    data class Valid(
      val version: Int,
      val flags: Int,
      val hopCount: Int,
      val maxHops: Int,
      val packetIdHex: String,
      val chunkIndex: Int,
      val totalChunks: Int,
      val expiresAtMs: Long?,
      val payload: ByteArray,
    ) : ChunkDecodeResult

    data class Invalid(
      val reason: String,
      val expired: Boolean = false,
      val packetIdHex: String? = null,
      val expiresAtMs: Long? = null,
    ) : ChunkDecodeResult
  }

  fun decodeBleChunk(
    frame: ByteArray,
    tagKeyBytes: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
  ): ChunkDecodeResult {
    if (frame.size <= HEADER_BYTES + MAC_BYTES || frame.size > MAX_FRAME_BYTES) {
      return ChunkDecodeResult.Invalid("invalid_frame_size")
    }
    val version = frame[0].toInt() and 0xFF
    if (version != CHUNK_VERSION) {
      return ChunkDecodeResult.Invalid("unsupported_version")
    }
    val flags = frame[1].toInt() and 0xFF
    val hopCount = frame[2].toInt() and 0xFF
    val maxHops = frame[3].toInt() and 0xFF
    if (maxHops !in 1..DEFAULT_MAX_HOPS || hopCount > maxHops) {
      return ChunkDecodeResult.Invalid("invalid_hop_bounds")
    }

    val packetId = frame.copyOfRange(4, 20)
    val packetIdHex = CryptoEngine.toHex(packetId)
    val chunkIndex = ((frame[20].toInt() and 0xFF) shl 8) or (frame[21].toInt() and 0xFF)
    val totalChunks = ((frame[22].toInt() and 0xFF) shl 8) or (frame[23].toInt() and 0xFF)
    if (totalChunks !in 1..MAX_CHUNKS || chunkIndex >= totalChunks) {
      return ChunkDecodeResult.Invalid("invalid_chunk_index")
    }
    val expVal = ByteBuffer.wrap(frame, 24, 8).long
    if (expVal < 0L) {
      return ChunkDecodeResult.Invalid("invalid_expiry")
    }
    val expiresAtMs = if (expVal > 0L) expVal else null
    val hasExpiryFlag = (flags and FLAG_HAS_EXPIRY) != 0
    if (hasExpiryFlag != (expiresAtMs != null)) {
      return ChunkDecodeResult.Invalid("flag_expiry_mismatch")
    }

    val payload = frame.copyOfRange(HEADER_BYTES, frame.size - MAC_BYTES)
    val actualMac = frame.copyOfRange(frame.size - MAC_BYTES, frame.size)
    val headerZeroHop = frame.copyOfRange(0, HEADER_BYTES)
    headerZeroHop[2] = 0
    val expectedMac = computeChunkMac(tagKeyBytes, headerZeroHop, payload)
    if (!MessageDigest.isEqual(actualMac, expectedMac)) {
      return ChunkDecodeResult.Invalid("invalid_mac")
    }

    if (expiresAtMs != null && nowMs >= expiresAtMs) {
      return ChunkDecodeResult.Invalid(
        reason = "expired",
        expired = true,
        packetIdHex = packetIdHex,
        expiresAtMs = expiresAtMs,
      )
    }

    return ChunkDecodeResult.Valid(
      version = version,
      flags = flags,
      hopCount = hopCount,
      maxHops = maxHops,
      packetIdHex = packetIdHex,
      chunkIndex = chunkIndex,
      totalChunks = totalChunks,
      expiresAtMs = expiresAtMs,
      payload = payload,
    )
  }

  fun prepareBleRelayFrame(
    frame: ByteArray,
    nowMs: Long = System.currentTimeMillis(),
  ): ByteArray? {
    if (frame.size <= HEADER_BYTES + MAC_BYTES || frame.size > MAX_FRAME_BYTES) return null
    val hopCount = frame[2].toInt() and 0xFF
    val maxHops = frame[3].toInt() and 0xFF
    if (maxHops !in 1..DEFAULT_MAX_HOPS || hopCount >= maxHops) return null
    val expVal = ByteBuffer.wrap(frame, 24, 8).long
    if (expVal > 0L && nowMs >= expVal) return null
    val next = frame.copyOf()
    next[2] = (hopCount + 1).toByte()
    return next
  }
}

private class CompactBloomFilter(private val bits: Int = 4096) {
  private val bytes = ByteArray(bits ushr 3)

  private fun indexes(key: String): IntArray {
    val h = CryptoEngine.sha256Bytes(key)
    val bb = ByteBuffer.wrap(h)
    val i1 = Math.floorMod(bb.getInt(0), bits)
    val i2 = Math.floorMod(bb.getInt(4), bits)
    val i3 = Math.floorMod(bb.getInt(8), bits)
    return intArrayOf(i1, i2, i3)
  }

  fun mightContain(key: String): Boolean {
    for (bit in indexes(key)) {
      if ((bytes[bit ushr 3].toInt() and (1 shl (bit and 7))) == 0) return false
    }
    return true
  }

  fun add(key: String) {
    for (bit in indexes(key)) {
      bytes[bit ushr 3] = (bytes[bit ushr 3].toInt() or (1 shl (bit and 7))).toByte()
    }
  }

  fun clear() {
    Arrays.fill(bytes, 0.toByte())
  }
}

data class BleAssembledBlock(
  val packetIdHex: String,
  val innerHash: String,
  val ciphertext: String,
  val iv: String,
  val expiresAtMs: Long?,
  val hopCount: Int,
)

data class BleIngestResult(
  val accepted: Boolean,
  val reason: String,
  val fromPeer: String = "",
  val relayFrame: ByteArray? = null,
  val assembled: BleAssembledBlock? = null,
)

data class PendingBridgeItem(
  val innerHash: String,
  val ciphertext: String,
  val iv: String,
  val expiresAtMs: Long?,
)

class BleGossipEngine(
  tagKeyBytes: ByteArray,
  private val maxSeen: Int = 2048,
  private val maxAssemblies: Int = 64,
  private val maxChunksPerSecPerPeer: Int = ClientRateLimiter.MAX_BLE_CHUNKS_PER_SEC_PER_PEER,
) {
  private val keyBytes = tagKeyBytes.copyOf()
  private val peerRateLimiter = PeerRateLimiter(
    maxPerWindow = maxChunksPerSecPerPeer,
    windowMs = 1_000L,
    maxTrackedPeers = 128,
  )
  private val bloom = CompactBloomFilter(4096)
  private val seenChunks = LinkedHashSet<String>()
  private val seenPackets = LinkedHashSet<String>()
  private val burnedPackets = LinkedHashMap<String, Long>()
  private val pendingBridge = LinkedHashMap<String, PendingBridgeItem>()
  private val json = Json { ignoreUnknownKeys = true }

  private class AssemblyState(
    val totalChunks: Int,
    val expiresAtMs: Long?,
    val parts: HashMap<Int, ByteArray> = HashMap(),
  )

  private val assemblies = LinkedHashMap<String, AssemblyState>()

  @Synchronized
  private fun recordSeenChunk(chunkKey: String) {
    if (seenChunks.size >= maxSeen) {
      val iter = seenChunks.iterator()
      if (iter.hasNext()) {
        iter.next()
        iter.remove()
      }
    }
    seenChunks.add(chunkKey)
    bloom.add(chunkKey)
  }

  @Synchronized
  private fun recordSeenPacket(packetIdHex: String) {
    if (seenPackets.size >= maxSeen) {
      val iter = seenPackets.iterator()
      if (iter.hasNext()) {
        iter.next()
        iter.remove()
      }
    }
    seenPackets.add(packetIdHex)
  }

  @Synchronized
  fun markPacketSeen(ciphertext: String, iv: String) {
    val idHex = CryptoEngine.toHex(BleMeshProtocol.computePacketId(ciphertext, iv))
    recordSeenPacket(idHex)
  }

  @Synchronized
  fun prepareOutboundChunks(
    ciphertext: String,
    iv: String,
    expiresAtMs: Long? = null,
    maxFrameBytes: Int = BleMeshProtocol.MAX_FRAME_BYTES,
  ): List<ByteArray> {
    val packetIdHex = CryptoEngine.toHex(BleMeshProtocol.computePacketId(ciphertext, iv))
    recordSeenPacket(packetIdHex)
    val chunks = BleMeshProtocol.chunkBlePacket(
      ciphertext = ciphertext,
      iv = iv,
      tagKeyBytes = keyBytes,
      expiresAtMs = expiresAtMs,
      maxHops = BleMeshProtocol.DEFAULT_MAX_HOPS,
      maxFrameBytes = maxFrameBytes,
    )
    for (idx in chunks.indices) {
      recordSeenChunk("$packetIdHex:$idx")
    }
    return chunks
  }

  @Synchronized
  fun ingestChunk(
    frame: ByteArray,
    fromPeer: String = "",
    nowMs: Long = System.currentTimeMillis(),
  ): BleIngestResult {
    if (fromPeer.isNotEmpty() && !peerRateLimiter.tryAcquire(fromPeer, nowMs)) {
      return BleIngestResult(accepted = false, reason = "rate_limited", fromPeer = fromPeer)
    }
    when (val decoded = BleMeshProtocol.decodeBleChunk(frame, keyBytes, nowMs)) {
      is BleMeshProtocol.ChunkDecodeResult.Invalid -> {
        if (decoded.expired && decoded.packetIdHex != null) {
          burnedPackets[decoded.packetIdHex] = decoded.expiresAtMs ?: nowMs
          assemblies.remove(decoded.packetIdHex)
        }
        return BleIngestResult(accepted = false, reason = decoded.reason)
      }
      is BleMeshProtocol.ChunkDecodeResult.Valid -> {
        if (burnedPackets.containsKey(decoded.packetIdHex)) {
          return BleIngestResult(accepted = false, reason = "burned")
        }
        val chunkKey = "${decoded.packetIdHex}:${decoded.chunkIndex}"
        if (bloom.mightContain(chunkKey) && seenChunks.contains(chunkKey)) {
          return BleIngestResult(accepted = false, reason = "duplicate_chunk")
        }
        recordSeenChunk(chunkKey)

        val relayFrame = BleMeshProtocol.prepareBleRelayFrame(frame, nowMs)
        if (seenPackets.contains(decoded.packetIdHex)) {
          return BleIngestResult(
            accepted = true,
            reason = "already_assembled",
            fromPeer = fromPeer,
            relayFrame = relayFrame,
          )
        }

        var asm = assemblies[decoded.packetIdHex]
        if (asm == null) {
          if (assemblies.size >= maxAssemblies) {
            val iter = assemblies.entries.iterator()
            if (iter.hasNext()) {
              iter.next()
              iter.remove()
            }
          }
          asm = AssemblyState(decoded.totalChunks, decoded.expiresAtMs)
          assemblies[decoded.packetIdHex] = asm
        } else if (asm.totalChunks != decoded.totalChunks) {
          assemblies.remove(decoded.packetIdHex)
          return BleIngestResult(accepted = false, reason = "chunk_count_mismatch")
        }

        asm.parts[decoded.chunkIndex] = decoded.payload
        if (asm.parts.size < asm.totalChunks) {
          return BleIngestResult(
            accepted = true,
            reason = "buffered",
            fromPeer = fromPeer,
            relayFrame = relayFrame,
          )
        }

        val out = ByteArrayOutputStream()
        for (i in 0 until asm.totalChunks) {
          val part = asm.parts[i] ?: return BleIngestResult(accepted = false, reason = "missing_chunk")
          out.write(part)
        }
        assemblies.remove(decoded.packetIdHex)

        val parsed = try {
          json.parseToJsonElement(String(out.toByteArray(), Charsets.UTF_8)).jsonObject
        } catch (_: Exception) {
          return BleIngestResult(accepted = false, reason = "malformed_envelope")
        }
        if (parsed["v"]?.jsonPrimitive?.intOrNull != 1) {
          return BleIngestResult(accepted = false, reason = "invalid_envelope_fields")
        }
        val ct = parsed["ct"]?.jsonPrimitive?.contentOrNull
        val iv = parsed["iv"]?.jsonPrimitive?.contentOrNull
        if (ct.isNullOrEmpty() || iv.isNullOrEmpty()) {
          return BleIngestResult(accepted = false, reason = "invalid_envelope_fields")
        }
        val expectedId = CryptoEngine.toHex(BleMeshProtocol.computePacketId(ct, iv))
        if (expectedId != decoded.packetIdHex) {
          return BleIngestResult(accepted = false, reason = "packet_id_mismatch")
        }

        recordSeenPacket(decoded.packetIdHex)
        val innerHash = NostrMeshProtocol.computeInnerPayloadHash(ct, iv)
        return BleIngestResult(
          accepted = true,
          reason = "assembled",
          fromPeer = fromPeer,
          relayFrame = relayFrame,
          assembled = BleAssembledBlock(
            packetIdHex = decoded.packetIdHex,
            innerHash = innerHash,
            ciphertext = ct,
            iv = iv,
            expiresAtMs = decoded.expiresAtMs,
            hopCount = decoded.hopCount,
          ),
        )
      }
    }
  }

  @Synchronized
  fun queuePendingBridge(
    ciphertext: String,
    iv: String,
    expiresAtMs: Long? = null,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    if (expiresAtMs != null && nowMs >= expiresAtMs) return
    val innerHash = NostrMeshProtocol.computeInnerPayloadHash(ciphertext, iv)
    pendingBridge[innerHash] = PendingBridgeItem(innerHash, ciphertext, iv, expiresAtMs)
  }

  @Synchronized
  fun getPendingBridgeItems(nowMs: Long = System.currentTimeMillis()): List<PendingBridgeItem> {
    val iter = pendingBridge.entries.iterator()
    val out = ArrayList<PendingBridgeItem>()
    while (iter.hasNext()) {
      val item = iter.next().value
      if (item.expiresAtMs != null && nowMs >= item.expiresAtMs) {
        iter.remove()
      } else {
        out.add(item)
      }
    }
    return out
  }

  @Synchronized
  fun markBridged(innerHash: String) {
    pendingBridge.remove(innerHash)
  }

  @Synchronized
  fun wipe() {
    Arrays.fill(keyBytes, 0.toByte())
    bloom.clear()
    seenChunks.clear()
    seenPackets.clear()
    burnedPackets.clear()
    assemblies.clear()
    pendingBridge.clear()
    peerRateLimiter.clear()
  }
}

sealed interface BleMeshStatus {
  data object Disabled : BleMeshStatus
  data object PermissionRequired : BleMeshStatus
  data class Unavailable(val reason: String) : BleMeshStatus
  data class Active(val peerCount: Int, val relayedCount: Int) : BleMeshStatus
}

data class BleMeshPrerequisites(
  val hasHardwareAdapter: Boolean,
  val hasRuntimePermissions: Boolean,
  val bluetoothEnabled: Boolean,
  val sdkInt: Int,
  val locationServiceEnabled: Boolean,
)

sealed interface BleActivationDecision {
  data class HardwareUnavailable(val reason: String) : BleActivationDecision
  data object RequestPermissions : BleActivationDecision
  data object RequestEnableBluetooth : BleActivationDecision
  data class LocationServiceRequired(val reason: String) : BleActivationDecision
  data object Ready : BleActivationDecision
}

class BleMeshTransport(
  context: Context,
  private val onBlockAssembled: (BleAssembledBlock) -> Unit,
) {
  companion object {
    fun evaluateActivation(prereqs: BleMeshPrerequisites): BleActivationDecision {
      if (!prereqs.hasHardwareAdapter) {
        return BleActivationDecision.HardwareUnavailable("Bluetooth hardware is not available on this device")
      }
      if (!prereqs.hasRuntimePermissions) {
        return BleActivationDecision.RequestPermissions
      }
      if (!prereqs.bluetoothEnabled) {
        return BleActivationDecision.RequestEnableBluetooth
      }
      if (prereqs.sdkInt < Build.VERSION_CODES.S && !prereqs.locationServiceEnabled) {
        return BleActivationDecision.LocationServiceRequired(
          "Turn on phone Location Services (required by Android 8–11 for Bluetooth discovery)",
        )
      }
      return BleActivationDecision.Ready
    }

    fun requiredPermissionLabel(sdkInt: Int = Build.VERSION.SDK_INT): String =
      if (sdkInt >= Build.VERSION_CODES.S) {
        "Nearby devices"
      } else {
        "Location"
      }

    fun readPrerequisites(context: Context): BleMeshPrerequisites {
      val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
      val adapter = mgr?.adapter
      val locationEnabled = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
        try {
          val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
          lm != null && LocationManagerCompat.isLocationEnabled(lm)
        } catch (_: Exception) {
          false
        }
      } else {
        true
      }
      return BleMeshPrerequisites(
        hasHardwareAdapter = adapter != null,
        hasRuntimePermissions = hasPermissions(context),
        bluetoothEnabled = adapter?.isEnabled == true,
        sdkInt = Build.VERSION.SDK_INT,
        locationServiceEnabled = locationEnabled,
      )
    }

    fun isBluetoothEnabled(context: Context): Boolean {
      val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
      return mgr?.adapter?.isEnabled == true
    }

    fun requiredPermissions(): Array<String> =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
          Manifest.permission.BLUETOOTH_SCAN,
          Manifest.permission.BLUETOOTH_ADVERTISE,
          Manifest.permission.BLUETOOTH_CONNECT,
        )
      } else {
        arrayOf(
          Manifest.permission.ACCESS_FINE_LOCATION,
        )
      }

    fun hasPermissions(context: Context): Boolean =
      requiredPermissions().all { perm ->
        ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
      }
  }

  private val appContext = context.applicationContext
  private val _status = MutableStateFlow<BleMeshStatus>(BleMeshStatus.Disabled)
  val status: StateFlow<BleMeshStatus> = _status.asStateFlow()

  private val running = AtomicBoolean(false)
  private var activeTagKeyBytes: ByteArray? = null
  private var gossipEngine: BleGossipEngine? = null
  private var activeServiceUuids: List<UUID> = emptyList()
  private var primaryServiceUuid: UUID? = null
  private var charUuid: UUID? = null
  private var rxCharacteristic: BluetoothGattCharacteristic? = null

  private var btAdapter: BluetoothAdapter? = null
  private var advertiser: BluetoothLeAdvertiser? = null
  private var scanner: BluetoothLeScanner? = null
  private var gattServer: BluetoothGattServer? = null

  private val connectedClients = ConcurrentHashMap<String, BluetoothGatt>()
  private val peerWriteCharacteristics = ConcurrentHashMap<String, BluetoothGattCharacteristic>()
  private val peerMtus = ConcurrentHashMap<String, Int>()
  private val serverSubscribedDevices = ConcurrentHashMap<String, BluetoothDevice>()
  private val clientWriteQueues = ConcurrentHashMap<String, ArrayDeque<Any>>() // ByteArray or BluetoothGattDescriptor
  private val clientWriteBusy = ConcurrentHashMap<String, AtomicBoolean>()
  private val serverNotifyQueue = ArrayDeque<Pair<BluetoothDevice, ByteArray>>()
  private val serverNotifyBusy = AtomicBoolean(false)
  private var relayedCount = 0

  fun getGossipEngine(): BleGossipEngine? = gossipEngine

  @SuppressLint("MissingPermission")
  fun start(tagKeyBytes: ByteArray): Boolean {
    if (!hasPermissions(appContext)) {
      _status.value = BleMeshStatus.PermissionRequired
      return false
    }
    val mgr = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    val adapter = mgr?.adapter
    if (adapter == null || !adapter.isEnabled) {
      _status.value = BleMeshStatus.Unavailable("Bluetooth is turned off or unsupported")
      return false
    }
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S && !readPrerequisites(appContext).locationServiceEnabled) {
      _status.value = BleMeshStatus.Unavailable("Turn on Location Services (required by Android 8–11)")
      return false
    }
    registerBluetoothStateReceiver()
    val existingTag = activeTagKeyBytes
    if (running.get() && existingTag != null && MessageDigest.isEqual(existingTag, tagKeyBytes)) {
      return true
    }
    stop()

    val engine = BleGossipEngine(tagKeyBytes)
    val serviceUuids = BleMeshProtocol.getSubscriptionServiceUuids(tagKeyBytes)
    val primaryUuid = BleMeshProtocol.deriveBleServiceUuid(
      tagKeyBytes,
      NostrMeshProtocol.getUtcDayBucket(),
    )
    val characteristicUuid = BleMeshProtocol.deriveBleCharacteristicUuid(tagKeyBytes)

    activeTagKeyBytes = tagKeyBytes.copyOf()
    gossipEngine = engine
    activeServiceUuids = serviceUuids
    primaryServiceUuid = primaryUuid
    charUuid = characteristicUuid
    btAdapter = adapter
    relayedCount = 0

    try {
      val server = mgr.openGattServer(appContext, gattServerCallback)
      if (server != null) {
        val service = BluetoothGattService(primaryUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        val ch = BluetoothGattCharacteristic(
          characteristicUuid,
          BluetoothGattCharacteristic.PROPERTY_WRITE or
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
          BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val ccc = BluetoothGattDescriptor(
          UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"),
          BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
        )
        ch.addDescriptor(ccc)
        service.addCharacteristic(ch)
        server.addService(service)
        rxCharacteristic = ch
        gattServer = server
      }

      advertiser = adapter.bluetoothLeAdvertiser
      advertiser?.startAdvertising(
        AdvertiseSettings.Builder()
          .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
          .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
          .setConnectable(true)
          .build(),
        AdvertiseData.Builder()
          .setIncludeDeviceName(false)
          .addServiceUuid(ParcelUuid(primaryUuid))
          .build(),
        advertiseCallback,
      )

      scanner = adapter.bluetoothLeScanner
      val filters = serviceUuids.map { uuid ->
        ScanFilter.Builder().setServiceUuid(ParcelUuid(uuid)).build()
      }
      scanner?.startScan(
        filters,
        ScanSettings.Builder()
          .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
          .build(),
        scanCallback,
      )

      running.set(true)
      updateActiveStatus()
      return true
    } catch (e: SecurityException) {
      stop()
      _status.value = BleMeshStatus.PermissionRequired
      return false
    } catch (e: Exception) {
      stop()
      _status.value = BleMeshStatus.Unavailable(e.message ?: "BLE mesh failed to start")
      return false
    }
  }

  @SuppressLint("MissingPermission")
  fun broadcastSealedBlock(
    ciphertext: String,
    iv: String,
    expiresAtMs: Long? = null,
  ) {
    val engine = gossipEngine ?: return
    if (!running.get() || !hasPermissions(appContext)) return
    val minMtu = (peerMtus.values.minOrNull() ?: 512).coerceIn(100, BleMeshProtocol.MAX_FRAME_BYTES)
    val chunks = engine.prepareOutboundChunks(ciphertext, iv, expiresAtMs, maxFrameBytes = minMtu)
    for (chunk in chunks) {
      sendChunkToPeers(chunk, excludeAddress = "")
    }
  }

  fun markKnownFromInternet(ciphertext: String, iv: String) {
    gossipEngine?.markPacketSeen(ciphertext, iv)
  }

  fun queuePendingBridge(ciphertext: String, iv: String, expiresAtMs: Long? = null) {
    gossipEngine?.queuePendingBridge(ciphertext, iv, expiresAtMs)
  }

  fun getPendingBridgeItems(): List<PendingBridgeItem> =
    gossipEngine?.getPendingBridgeItems().orEmpty()

  fun markBridged(innerHash: String) {
    gossipEngine?.markBridged(innerHash)
  }

  @SuppressLint("MissingPermission")
  private fun sendChunkToPeers(chunk: ByteArray, excludeAddress: String) {
    if (!running.get() || !hasPermissions(appContext)) return
    for (addr in connectedClients.keys) {
      if (addr == excludeAddress) continue
      if (!peerWriteCharacteristics.containsKey(addr)) continue
      enqueueClientOp(addr, chunk)
    }
    if (gattServer != null && rxCharacteristic != null) {
      val snapshot = serverSubscribedDevices.entries.filter { it.key != excludeAddress }
      if (snapshot.isNotEmpty()) {
        synchronized(serverNotifyQueue) {
          for ((_, dev) in snapshot) {
            if (serverNotifyQueue.size < 512) {
              serverNotifyQueue.addLast(dev to chunk)
            }
          }
        }
        pumpServerNotifyQueue()
      }
    }
  }

  private fun enqueueClientOp(addr: String, op: Any) {
    val queue = clientWriteQueues.getOrPut(addr) { ArrayDeque() }
    synchronized(queue) {
      if (queue.size < 256) {
        queue.addLast(op)
      }
    }
    pumpClientQueue(addr)
  }

  @SuppressLint("MissingPermission")
  private fun pumpClientQueue(addr: String) {
    if (!running.get() || !hasPermissions(appContext)) return
    val gatt = connectedClients[addr] ?: return
    val busy = clientWriteBusy.getOrPut(addr) { AtomicBoolean(false) }
    if (!busy.compareAndSet(false, true)) return

    val queue = clientWriteQueues[addr]
    val nextOp = if (queue != null) {
      synchronized(queue) { if (queue.isEmpty()) null else queue.removeFirst() }
    } else {
      null
    }
    if (nextOp == null) {
      busy.set(false)
      return
    }

    var dispatched = false
    try {
      when (nextOp) {
        is BluetoothGattDescriptor -> {
          dispatched = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(nextOp, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
          } else {
            @Suppress("DEPRECATION")
            nextOp.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            @Suppress("DEPRECATION")
            gatt.writeDescriptor(nextOp)
          }
        }
        is ByteArray -> {
          val ch = peerWriteCharacteristics[addr]
          if (ch != null) {
            dispatched = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
              gatt.writeCharacteristic(ch, nextOp, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) == BluetoothStatusCodes.SUCCESS
            } else {
              @Suppress("DEPRECATION")
              ch.value = nextOp
              @Suppress("DEPRECATION")
              ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
              @Suppress("DEPRECATION")
              gatt.writeCharacteristic(ch)
            }
          }
        }
      }
    } catch (_: Exception) {
      dispatched = false
    }
    if (!dispatched) {
      busy.set(false)
    }
  }

  @SuppressLint("MissingPermission")
  private fun pumpServerNotifyQueue() {
    if (!running.get() || !hasPermissions(appContext)) return
    val server = gattServer ?: return
    val ch = rxCharacteristic ?: return
    if (!serverNotifyBusy.compareAndSet(false, true)) return

    val item = synchronized(serverNotifyQueue) {
      if (serverNotifyQueue.isEmpty()) null else serverNotifyQueue.removeFirst()
    }
    if (item == null) {
      serverNotifyBusy.set(false)
      return
    }
    val (dev, chunk) = item
    val sent = try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        server.notifyCharacteristicChanged(dev, ch, false, chunk) == BluetoothStatusCodes.SUCCESS
      } else {
        @Suppress("DEPRECATION")
        ch.value = chunk
        @Suppress("DEPRECATION")
        server.notifyCharacteristicChanged(dev, ch, false)
      }
    } catch (_: Exception) {
      false
    }
    if (!sent) {
      serverNotifyBusy.set(false)
      pumpServerNotifyQueue()
    }
  }

  private fun handleIncomingFrame(frame: ByteArray, fromAddress: String) {
    val engine = gossipEngine ?: return
    val res = engine.ingestChunk(frame, fromPeer = fromAddress)
    val relayFrame = res.relayFrame
    if (res.accepted && relayFrame != null) {
      relayedCount += 1
      sendChunkToPeers(relayFrame, excludeAddress = fromAddress)
      updateActiveStatus()
    }
    val assembled = res.assembled
    if (assembled != null) {
      onBlockAssembled(assembled)
    }
  }

  private fun updateActiveStatus() {
    if (!running.get()) return
    val peers = (connectedClients.keys + serverSubscribedDevices.keys).toSet().size
    _status.value = BleMeshStatus.Active(peerCount = peers, relayedCount = relayedCount)
  }

  private val advertiseCallback = object : AdvertiseCallback() {
    override fun onStartFailure(errorCode: Int) {
      // Scanning / client connections can still work if advertising hits controller limits
    }
  }

  private val scanCallback = object : ScanCallback() {
    @SuppressLint("MissingPermission")
    override fun onScanResult(callbackType: Int, result: ScanResult) {
      if (!running.get()) return
      val dev = result.device ?: return
      val addr = dev.address ?: return
      if (connectedClients.containsKey(addr) || !hasPermissions(appContext)) return
      if (connectedClients.size >= 8) return
      try {
        val gatt = dev.connectGatt(appContext, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE)
        if (gatt != null) {
          connectedClients[addr] = gatt
        }
      } catch (_: Exception) {
      }
    }
  }

  private val gattClientCallback = object : BluetoothGattCallback() {
    @SuppressLint("MissingPermission")
    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
      val addr = gatt.device?.address ?: return
      if (!hasPermissions(appContext)) return
      if (newState == BluetoothProfile.STATE_CONNECTED) {
        connectedClients[addr] = gatt
        val requested = try {
          gatt.requestMtu(BleMeshProtocol.MAX_FRAME_BYTES)
        } catch (_: Exception) {
          false
        }
        if (!requested) {
          try {
            gatt.discoverServices()
          } catch (_: Exception) {
          }
        }
        updateActiveStatus()
      } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
        connectedClients.remove(addr)
        peerWriteCharacteristics.remove(addr)
        peerMtus.remove(addr)
        clientWriteQueues.remove(addr)
        clientWriteBusy.remove(addr)
        try {
          gatt.close()
        } catch (_: Exception) {
        }
        updateActiveStatus()
      }
    }

    @SuppressLint("MissingPermission")
    override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
      val addr = gatt.device?.address
      if (addr != null && status == BluetoothGatt.GATT_SUCCESS) {
        peerMtus[addr] = (mtu - 3).coerceIn(100, BleMeshProtocol.MAX_FRAME_BYTES)
      }
      if (hasPermissions(appContext)) {
        try {
          gatt.discoverServices()
        } catch (_: Exception) {
        }
      }
    }

    @SuppressLint("MissingPermission")
    override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
      if (status != BluetoothGatt.GATT_SUCCESS || !hasPermissions(appContext)) return
      val addr = gatt.device?.address ?: return
      val expectedChar = charUuid ?: return
      for (svc in gatt.services) {
        if (svc.uuid !in activeServiceUuids) continue
        val ch = svc.getCharacteristic(expectedChar) ?: continue
        peerWriteCharacteristics[addr] = ch
        try {
          gatt.setCharacteristicNotification(ch, true)
          val ccc = ch.getDescriptor(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"))
          if (ccc != null) {
            enqueueClientOp(addr, ccc)
          }
        } catch (_: Exception) {
        }
      }
    }

    override fun onDescriptorWrite(
      gatt: BluetoothGatt,
      descriptor: BluetoothGattDescriptor,
      status: Int,
    ) {
      val addr = gatt.device?.address ?: return
      clientWriteBusy[addr]?.set(false)
      pumpClientQueue(addr)
    }

    override fun onCharacteristicWrite(
      gatt: BluetoothGatt,
      characteristic: BluetoothGattCharacteristic,
      status: Int,
    ) {
      val addr = gatt.device?.address ?: return
      clientWriteBusy[addr]?.set(false)
      pumpClientQueue(addr)
    }

    override fun onCharacteristicChanged(
      gatt: BluetoothGatt,
      characteristic: BluetoothGattCharacteristic,
      value: ByteArray,
    ) {
      handleIncomingFrame(value, gatt.device?.address.orEmpty())
    }

    @Suppress("DEPRECATION")
    @Deprecated("Deprecated in API 33")
    override fun onCharacteristicChanged(
      gatt: BluetoothGatt,
      characteristic: BluetoothGattCharacteristic,
    ) {
      val bytes = characteristic.value ?: return
      handleIncomingFrame(bytes, gatt.device?.address.orEmpty())
    }
  }

  private val gattServerCallback = object : BluetoothGattServerCallback() {
    override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
      val addr = device.address ?: return
      if (newState == BluetoothProfile.STATE_CONNECTED) {
        serverSubscribedDevices[addr] = device
        updateActiveStatus()
      } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
        serverSubscribedDevices.remove(addr)
        updateActiveStatus()
      }
    }

    @SuppressLint("MissingPermission")
    override fun onCharacteristicWriteRequest(
      device: BluetoothDevice,
      requestId: Int,
      characteristic: BluetoothGattCharacteristic,
      preparedWrite: Boolean,
      responseNeeded: Boolean,
      offset: Int,
      value: ByteArray,
    ) {
      if (responseNeeded && hasPermissions(appContext)) {
        try {
          gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
        } catch (_: Exception) {
        }
      }
      if (characteristic.uuid == charUuid && offset == 0) {
        handleIncomingFrame(value, device.address.orEmpty())
      }
    }

    @SuppressLint("MissingPermission")
    override fun onDescriptorWriteRequest(
      device: BluetoothDevice,
      requestId: Int,
      descriptor: BluetoothGattDescriptor,
      preparedWrite: Boolean,
      responseNeeded: Boolean,
      offset: Int,
      value: ByteArray,
    ) {
      val addr = device.address
      if (addr != null && descriptor.uuid == UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")) {
        if (Arrays.equals(value, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)) {
          serverSubscribedDevices.remove(addr)
        } else {
          serverSubscribedDevices[addr] = device
        }
        updateActiveStatus()
      }
      if (responseNeeded && hasPermissions(appContext)) {
        try {
          gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
        } catch (_: Exception) {
        }
      }
    }

    override fun onNotificationSent(device: BluetoothDevice, status: Int) {
      serverNotifyBusy.set(false)
      pumpServerNotifyQueue()
    }
  }

  @Volatile private var btReceiverRegistered = false
  private val bluetoothStateReceiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
      if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
      val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
      if (state == BluetoothAdapter.STATE_OFF || state == BluetoothAdapter.STATE_TURNING_OFF) {
        stop()
        _status.value = BleMeshStatus.Unavailable("Bluetooth is turned off")
      }
    }
  }

  private fun registerBluetoothStateReceiver() {
    if (btReceiverRegistered) return
    try {
      ContextCompat.registerReceiver(
        appContext,
        bluetoothStateReceiver,
        IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
        ContextCompat.RECEIVER_EXPORTED,
      )
      btReceiverRegistered = true
    } catch (_: Exception) {
    }
  }

  private fun unregisterBluetoothStateReceiver() {
    if (!btReceiverRegistered) return
    btReceiverRegistered = false
    try {
      appContext.unregisterReceiver(bluetoothStateReceiver)
    } catch (_: Exception) {
    }
  }

  @SuppressLint("MissingPermission")
  fun stop() {
    unregisterBluetoothStateReceiver()
    running.set(false)
    if (hasPermissions(appContext)) {
      try {
        advertiser?.stopAdvertising(advertiseCallback)
      } catch (_: Exception) {
      }
      try {
        scanner?.stopScan(scanCallback)
      } catch (_: Exception) {
      }
      for (gatt in connectedClients.values) {
        try {
          gatt.close()
        } catch (_: Exception) {
        }
      }
      try {
        gattServer?.close()
      } catch (_: Exception) {
      }
    }
    connectedClients.clear()
    peerWriteCharacteristics.clear()
    peerMtus.clear()
    serverSubscribedDevices.clear()
    clientWriteQueues.clear()
    clientWriteBusy.clear()
    synchronized(serverNotifyQueue) {
      serverNotifyQueue.clear()
    }
    serverNotifyBusy.set(false)
    advertiser = null
    scanner = null
    gattServer = null
    rxCharacteristic = null
    activeTagKeyBytes?.let { Arrays.fill(it, 0.toByte()) }
    activeTagKeyBytes = null
    gossipEngine?.wipe()
    gossipEngine = null
    _status.value = BleMeshStatus.Disabled
  }
}
