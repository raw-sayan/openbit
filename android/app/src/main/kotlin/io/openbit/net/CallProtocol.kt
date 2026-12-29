package io.openbit.net

import io.openbit.crypto.CryptoEngine
import io.openbit.crypto.EciesWrap
import io.openbit.state.CallSignalEvent
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.nio.ByteBuffer
import java.util.Arrays
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs
import kotlin.math.sqrt

object CallRules {
  const val MAX_GROUP_CALL_PARTICIPANTS = 6 // host + up to 5 remote peers
  const val MAX_GROUP_INVITEES = MAX_GROUP_CALL_PARTICIPANTS - 1
  const val CALL_OFFER_TTL_SEC = 60
  const val CALL_OFFER_MAX_AGE_MS = 60_000L
  const val CALL_OFFER_MAX_FUTURE_SKEW_MS = 60_000L
  const val CALL_LAN_CONNECT_TIMEOUT_MS = 20_000L
  const val CALL_TOR_CONNECT_TIMEOUT_MS = 65_000L
  const val CALL_CONNECT_TIMEOUT_MS = CALL_LAN_CONNECT_TIMEOUT_MS
  const val CALL_TOR_RETRY_DELAY_MS = 2_500L
  const val CALL_TOR_MAX_RETRY_ATTEMPTS = 24
  const val CALL_DECLINE_MUTE_MS = 30_000L
  const val CALL_SOCKET_HELLO_TIMEOUT_MS = 30_000L
  const val CALL_ONION_VIRTUAL_PORT = 8788
  const val MAX_HANDLED_SIGNAL_IDS = 512
  const val MAX_COMPLETED_CALL_IDS = 128
  const val MAX_TRACKED_DECLINED_PEERS = 128
  const val SPEAKING_HANGOVER_MS = 600L

  private val RETRYABLE_TOR_CONNECT_RE = Regex(
    "SOCKS5 CONNECT failed \\(code (1|3|4|5|6)\\)|timed out|timeout|reset|closed unexpectedly|connection refused|unreachable|broken pipe|eof",
    RegexOption.IGNORE_CASE,
  )

  fun connectTimeoutMsFor(mode: CallTransportMode): Long =
    if (mode == CallTransportMode.TOR_ONION) CALL_TOR_CONNECT_TIMEOUT_MS else CALL_LAN_CONNECT_TIMEOUT_MS

  fun isRetryableTorConnectError(message: String?): Boolean =
    !message.isNullOrBlank() && RETRYABLE_TOR_CONNECT_RE.containsMatchIn(message)

  fun describeTorConnectFailure(lastError: String?, attempts: Int): String {
    val detail = lastError?.trim().orEmpty()
    val attemptLabel = if (attempts == 1) "1 attempt" else "$attempts attempts"
    return when {
      detail.contains("code 3", ignoreCase = true) ->
        "Tor network unreachable after $attemptLabel"
      detail.contains("code 4", ignoreCase = true) || detail.contains("unreachable", ignoreCase = true) ->
        "Tor .onion unreachable (HSDir timeout after $attemptLabel)"
      detail.contains("code 1", ignoreCase = true) ->
        "Tor SOCKS5 failure after $attemptLabel"
      detail.contains("code 5", ignoreCase = true) || detail.contains("connection refused", ignoreCase = true) ->
        "Tor peer refused connection after $attemptLabel"
      detail.contains("timed out", ignoreCase = true) || detail.contains("timeout", ignoreCase = true) ->
        "Tor connection timed out after $attemptLabel"
      detail.isNotEmpty() ->
        "Tor connection failed ($detail)"
      else ->
        "Tor .onion unreachable (HSDir timeout)"
    }
  }

  suspend fun <T> connectTorWithRetry(
    deadlineMs: Long,
    maxAttempts: Int = CALL_TOR_MAX_RETRY_ATTEMPTS,
    retryDelayMs: Long = CALL_TOR_RETRY_DELAY_MS,
    clockFn: () -> Long = System::currentTimeMillis,
    delayFn: suspend (Long) -> Unit = { kotlinx.coroutines.delay(it) },
    onAttempt: (attempt: Int, remainingMs: Long) -> Unit = { _, _ -> },
    dialFn: suspend (attempt: Int, remainingMs: Long) -> T,
  ): Result<Pair<T, Int>> {
    var attempt = 0
    var lastError: String? = null
    while (attempt < maxAttempts) {
      val remainingMs = deadlineMs - clockFn()
      if (remainingMs <= 0L) break
      attempt += 1
      onAttempt(attempt, remainingMs)
      try {
        val value = dialFn(attempt, remainingMs)
        return Result.success(value to attempt)
      } catch (ce: kotlinx.coroutines.CancellationException) {
        throw ce
      } catch (e: Exception) {
        lastError = e.message
        if (!isRetryableTorConnectError(lastError)) {
          return Result.failure(IllegalStateException(describeTorConnectFailure(lastError, attempt), e))
        }
        val waitMs = minOf(retryDelayMs, maxOf(0L, deadlineMs - clockFn()))
        if (waitMs <= 0L || attempt >= maxAttempts) break
        delayFn(waitMs)
      }
    }
    return Result.failure(IllegalStateException(describeTorConnectFailure(lastError, maxOf(1, attempt))))
  }
}

enum class CallKind(val wireValue: String) {
  DIRECT("direct"),
  GROUP("group");

  companion object {
    fun fromWire(raw: String?): CallKind =
      if (raw.equals("group", ignoreCase = true)) GROUP else DIRECT
  }
}

@Serializable
enum class CallParticipantState {
  RINGING,
  CONNECTING,
  CONNECTED,
  DECLINED,
  LEFT,
}

@Serializable
data class CallParticipantUi(
  val pubFp: String,
  val alias: String,
  val safetyNumber: String = "",
  val verified: Boolean = false,
  val state: CallParticipantState = CallParticipantState.RINGING,
  val isHost: Boolean = false,
  val transmitting: Boolean = false,
)

enum class CallTransportMode(val wireValue: String, val label: String) {
  TOR_ONION("tor_onion", "TOR .ONION"),
  LAN_DIRECT("lan_direct", "LAN DIRECT");

  companion object {
    fun fromWire(raw: String?): CallTransportMode =
      if (raw.equals("lan_direct", ignoreCase = true)) LAN_DIRECT else TOR_ONION
  }
}

sealed interface CallUiState {
  data object Idle : CallUiState

  data class OutgoingRinging(
    val callId: String,
    val peerAlias: String,
    val peerPubFp: String?,
    val safetyNumber: String?,
    val peerVerified: Boolean,
    val mode: CallTransportMode,
    val startedAtMs: Long,
    val callKind: CallKind = CallKind.DIRECT,
    val participants: List<CallParticipantUi> = emptyList(),
  ) : CallUiState

  data class IncomingRinging(
    val offer: CallSignalEvent,
    val mode: CallTransportMode,
    val peerVerified: Boolean,
    val callKind: CallKind = CallKind.fromWire(offer.callKind),
    val invitedCount: Int = if (offer.targetPubFps.isNotEmpty()) offer.targetPubFps.size else 1,
    val resolvedOnionHost: String? = null,
    val resolvedLanHost: String? = null,
    val resolvedPort: Int = 0,
  ) : CallUiState

  data class Connecting(
    val callId: String,
    val peerAlias: String,
    val peerPubFp: String,
    val safetyNumber: String,
    val peerVerified: Boolean,
    val mode: CallTransportMode,
    val callKind: CallKind = CallKind.DIRECT,
    val participants: List<CallParticipantUi> = emptyList(),
    val statusDetail: String = "",
  ) : CallUiState

  data class Active(
    val callId: String,
    val peerAlias: String,
    val peerPubFp: String,
    val safetyNumber: String,
    val peerVerified: Boolean,
    val mode: CallTransportMode,
    val connectedAtMs: Long,
    val callKind: CallKind = CallKind.DIRECT,
    val isHost: Boolean = false,
    val participants: List<CallParticipantUi> = emptyList(),
    val muted: Boolean = false,
    val speakerOn: Boolean = false,
    val pttMode: Boolean = false,
    val pttPressed: Boolean = false,
    val peerTransmitting: Boolean = false,
    val txFrames: Long = 0L,
    val rxFrames: Long = 0L,
  ) : CallUiState
}

object CallFrameType {
  const val AUDIO: Byte = 0x01
  const val PTT_START: Byte = 0x02
  const val PTT_END: Byte = 0x03
  const val KEEPALIVE: Byte = 0x04
  const val HANGUP: Byte = 0x05
  const val HELLO: Byte = 0x06
  const val PARTICIPANTS: Byte = 0x07
}

data class DecryptedCallFrame(
  val frameType: Byte,
  val seq: Long,
  val payload: ByteArray,
)

class ReplayWindow(private val windowSize: Int = 64) {
  private var highestSeq: Long = 0L
  private var bitmap: Long = 0L

  init {
    require(windowSize in 1..64) { "Replay windowSize must be 1..64" }
  }

  @Synchronized
  fun canAccept(seq: Long): Boolean {
    if (seq <= 0L) return false
    if (highestSeq == 0L) return true
    if (seq > highestSeq) return true
    val diff = highestSeq - seq
    if (diff >= windowSize.toLong()) return false
    return ((bitmap ushr diff.toInt()) and 1L) == 0L
  }

  @Synchronized
  fun commit(seq: Long) {
    if (seq <= 0L) return
    if (highestSeq == 0L) {
      highestSeq = seq
      bitmap = 1L
      return
    }
    if (seq > highestSeq) {
      val shift = seq - highestSeq
      bitmap = if (shift >= 64L) 1L else ((bitmap shl shift.toInt()) or 1L)
      highestSeq = seq
    } else {
      val diff = (highestSeq - seq).toInt()
      if (diff in 0 until windowSize) {
        bitmap = bitmap or (1L shl diff)
      }
    }
  }
}

class CallCryptoSession(
  private val callIdBytes: ByteArray,
  private val sendKeyBytes: ByteArray,
  private val recvKeyBytes: ByteArray,
) {
  companion object {
    private val CALL_SALT = "openbit:call:v1".toByteArray(Charsets.UTF_8)
    private val IV_PREFIX = byteArrayOf('O'.code.toByte(), 'B'.code.toByte(), 'C'.code.toByte(), '1'.code.toByte())
    const val MAX_WIRE_PACKET_BYTES = 16_384

    fun establish(
      myEphemeralPriv: ByteArray,
      peerEphemeralPubB64: String,
      roomFp: String,
      callIdHex: String,
      callerPubFp: String,
      calleePubFp: String,
      isCaller: Boolean,
    ): CallCryptoSession {
      val peerPub = CryptoEngine.unb64(peerEphemeralPubB64)
      require(peerPub.size == 32) { "Invalid peer X25519 call public key" }
      val callIdBytes = CryptoEngine.fromHex(callIdHex.lowercase(Locale.US))
      require(callIdBytes.size == 16) { "callId must be 16 bytes (32 hex)" }
      val shared = CryptoEngine.x25519SharedSecret(myEphemeralPriv, peerPub)
      try {
        val infoPrefix =
          "openbit:call|${roomFp.lowercase(Locale.US)}|${callIdHex.lowercase(Locale.US)}|${callerPubFp.lowercase(Locale.US)}|${calleePubFp.lowercase(Locale.US)}"
        val c2s = CryptoEngine.hkdfSha256(CALL_SALT, shared, "$infoPrefix|c2s".toByteArray(Charsets.UTF_8))
        val s2c = CryptoEngine.hkdfSha256(CALL_SALT, shared, "$infoPrefix|s2c".toByteArray(Charsets.UTF_8))
        return if (isCaller) {
          CallCryptoSession(callIdBytes, sendKeyBytes = c2s, recvKeyBytes = s2c)
        } else {
          CallCryptoSession(callIdBytes, sendKeyBytes = s2c, recvKeyBytes = c2s)
        }
      } finally {
        Arrays.fill(shared, 0)
      }
    }
  }

  private var sendSeq: Long = 0L
  private val replayWindow = ReplayWindow(64)
  @Volatile private var wiped = false

  private fun buildIv(seq: Long): ByteArray =
    ByteBuffer.allocate(12).apply {
      put(IV_PREFIX)
      putLong(seq)
    }.array()

  private fun buildAad(frameType: Byte, seq: Long): ByteArray =
    ByteBuffer.allocate(25).apply {
      put(frameType)
      putLong(seq)
      put(callIdBytes)
    }.array()

  @Synchronized
  fun encryptFrame(frameType: Byte, payload: ByteArray): ByteArray {
    check(!wiped) { "CallCryptoSession wiped" }
    sendSeq += 1L
    val seq = sendSeq
    val iv = buildIv(seq)
    val aad = buildAad(frameType, seq)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sendKeyBytes, "AES"), GCMParameterSpec(128, iv))
    cipher.updateAAD(aad)
    val ct = cipher.doFinal(payload)
    return ByteBuffer.allocate(9 + ct.size).apply {
      put(frameType)
      putLong(seq)
      put(ct)
    }.array()
  }

  fun decryptFrame(wirePacket: ByteArray): DecryptedCallFrame? {
    if (wiped) return null
    if (wirePacket.size < 9 + 16 || wirePacket.size > MAX_WIRE_PACKET_BYTES) return null
    val buf = ByteBuffer.wrap(wirePacket)
    val frameType = buf.get()
    val seq = buf.long
    if (!replayWindow.canAccept(seq)) return null

    val ct = ByteArray(wirePacket.size - 9)
    buf.get(ct)
    val iv = buildIv(seq)
    val aad = buildAad(frameType, seq)
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(recvKeyBytes, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(aad)
      val plain = cipher.doFinal(ct)
      replayWindow.commit(seq)
      DecryptedCallFrame(frameType = frameType, seq = seq, payload = plain)
    } catch (_: Exception) {
      null
    }
  }

  @Synchronized
  fun wipe() {
    wiped = true
    Arrays.fill(sendKeyBytes, 0)
    Arrays.fill(recvKeyBytes, 0)
    Arrays.fill(callIdBytes, 0)
  }
}

/**
 * Self-contained 4-bit IMA-ADPCM voice codec (4x bandwidth reduction vs 16-bit PCM).
 * Each frame carries its own initial predictor + stepIndex so packet loss never desynchronizes.
 */
object ImaAdpcmCodec {
  private val INDEX_TABLE = intArrayOf(
    -1, -1, -1, -1, 2, 4, 6, 8,
    -1, -1, -1, -1, 2, 4, 6, 8,
  )

  private val STEP_TABLE = intArrayOf(
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
    19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
    50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
    337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
    876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
    5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
    15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
  )

  fun encode(pcm: ShortArray, sampleCount: Int = pcm.size): ByteArray {
    if (sampleCount <= 0) return ByteArray(0)
    var predictor = pcm[0].toInt()
    var stepIndex = 0
    val dataSamples = sampleCount - 1
    val nibbleBytes = (dataSamples + 1) / 2
    val out = ByteArray(4 + nibbleBytes)
    out[0] = (predictor and 0xFF).toByte()
    out[1] = ((predictor ushr 8) and 0xFF).toByte()
    out[2] = stepIndex.toByte()
    out[3] = ((sampleCount ushr 4) and 0xFF).toByte()
    // Store exact sampleCount in lower nibble of byte 3 if needed via total length;
    // since sampleCount is always even (e.g., 640), 4 + (sampleCount - 1 + 1)/2 encodes cleanly.
    // Let's encode sampleCount directly in out[3] as flag (0 or 1 odd-sample tail):
    out[3] = (dataSamples and 1).toByte()

    var outIdx = 4
    var lowNibble = true
    var curByte = 0

    for (i in 1 until sampleCount) {
      val sample = pcm[i].toInt()
      var diff = sample - predictor
      var nibble = 0
      if (diff < 0) {
        nibble = 8
        diff = -diff
      }
      var step = STEP_TABLE[stepIndex]
      var vpDiff = step shr 3
      if (diff >= step) {
        nibble = nibble or 4
        diff -= step
        vpDiff += step
      }
      step = step shr 1
      if (diff >= step) {
        nibble = nibble or 2
        diff -= step
        vpDiff += step
      }
      step = step shr 1
      if (diff >= step) {
        nibble = nibble or 1
        vpDiff += step
      }
      if ((nibble and 8) != 0) {
        predictor -= vpDiff
      } else {
        predictor += vpDiff
      }
      predictor = predictor.coerceIn(-32768, 32767)
      stepIndex = (stepIndex + INDEX_TABLE[nibble]).coerceIn(0, STEP_TABLE.lastIndex)

      if (lowNibble) {
        curByte = nibble and 0x0F
        lowNibble = false
      } else {
        curByte = curByte or ((nibble and 0x0F) shl 4)
        out[outIdx++] = curByte.toByte()
        lowNibble = true
      }
    }
    if (!lowNibble) {
      out[outIdx] = curByte.toByte()
    }
    return out
  }

  fun decode(adpcm: ByteArray): ShortArray {
    if (adpcm.size < 4) return ShortArray(0)
    var predictor = ((adpcm[1].toInt() shl 8) or (adpcm[0].toInt() and 0xFF)).toShort().toInt()
    var stepIndex = (adpcm[2].toInt() and 0xFF).coerceIn(0, STEP_TABLE.lastIndex)
    val oddTail = (adpcm[3].toInt() and 1) == 1
    val nibbleBytes = adpcm.size - 4
    val dataSamples = if (nibbleBytes == 0) 0 else if (oddTail) nibbleBytes * 2 - 1 else nibbleBytes * 2
    val out = ShortArray(1 + dataSamples)
    out[0] = predictor.toShort()

    var outIdx = 1
    for (bIdx in 4 until adpcm.size) {
      val b = adpcm[bIdx].toInt() and 0xFF
      val nibbles = if (bIdx == adpcm.lastIndex && oddTail) intArrayOf(b and 0x0F) else intArrayOf(b and 0x0F, (b ushr 4) and 0x0F)
      for (nibble in nibbles) {
        var step = STEP_TABLE[stepIndex]
        var vpDiff = step shr 3
        if ((nibble and 4) != 0) vpDiff += step
        step = step shr 1
        if ((nibble and 2) != 0) vpDiff += step
        step = step shr 1
        if ((nibble and 1) != 0) vpDiff += step
        if ((nibble and 8) != 0) {
          predictor -= vpDiff
        } else {
          predictor += vpDiff
        }
        predictor = predictor.coerceIn(-32768, 32767)
        stepIndex = (stepIndex + INDEX_TABLE[nibble]).coerceIn(0, STEP_TABLE.lastIndex)
        out[outIdx++] = predictor.toShort()
      }
    }
    return out
  }
}

object CallNetworkUtils {
  private val IPV4_RE = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

  fun isPrivateLanIpv4(host: String, allowLoopback: Boolean = false): Boolean {
    val m = IPV4_RE.matchEntire(host.trim()) ?: return false
    val octets = m.groupValues.drop(1).map { it.toIntOrNull() ?: return false }
    if (octets.any { it !in 0..255 }) return false
    val a = octets[0]
    val b = octets[1]
    if (a == 10) return true
    if (a == 172 && b in 16..31) return true
    if (a == 192 && b == 168) return true
    if (a == 169 && b == 254) return true
    if (allowLoopback && a == 127) return true
    return false
  }

  fun detectLocalLanIpv4(): String? {
    return try {
      val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null
      val candidates = ArrayList<Pair<Int, String>>()
      for (iface in ifaces) {
        if (!iface.isUp || iface.isLoopback) continue
        val name = iface.name.orEmpty().lowercase(Locale.US)
        val priority = when {
          name.startsWith("wlan") || name.startsWith("ap") || name.startsWith("swlan") -> 0
          name.startsWith("eth") || name.startsWith("en") -> 1
          name.startsWith("tun") || name.startsWith("tap") || name.startsWith("ppp") ||
            name.startsWith("rmnet") || name.startsWith("ccmni") || name.startsWith("clat") -> 3
          else -> 2
        }
        val addrs = iface.inetAddresses
        while (addrs.hasMoreElements()) {
          val addr = addrs.nextElement()
          if (addr is Inet4Address && !addr.isLoopbackAddress) {
            val host = addr.hostAddress.orEmpty()
            if (isPrivateLanIpv4(host)) {
              candidates.add(priority to host)
            }
          }
        }
      }
      candidates.minByOrNull { it.first }?.second
    } catch (_: Exception) {
      null
    }
  }

  fun writeFramedPacket(out: OutputStream, packet: ByteArray) {
    require(packet.size in 1..CallCryptoSession.MAX_WIRE_PACKET_BYTES) { "Call frame out of bounds" }
    val lenBuf = ByteBuffer.allocate(4).putInt(packet.size).array()
    out.write(lenBuf)
    out.write(packet)
    out.flush()
  }

  fun readFramedPacket(inp: InputStream): ByteArray? {
    val dis = DataInputStream(inp)
    val len = try {
      dis.readInt()
    } catch (_: EOFException) {
      return null
    }
    if (len <= 0 || len > CallCryptoSession.MAX_WIRE_PACKET_BYTES) {
      throw IllegalStateException("Invalid call packet length: $len")
    }
    val buf = ByteArray(len)
    dis.readFully(buf)
    return buf
  }
}

data class CallEndpointBox(
  val onionHost: String? = null,
  val lanHost: String? = null,
  val port: Int = 0,
)

/**
 * Pairwise E2EE wrapper for call endpoints (especially LAN IPv4 + port) so uninvited
 * members of a room cannot decrypt who is being called or read the caller's Wi-Fi IP.
 */
object CallEndpointCrypto {
  private val SALT = "openbit:call-ep:v1".toByteArray(Charsets.UTF_8)
  private val json = Json { ignoreUnknownKeys = true }

  private fun aad(roomFp: String, callIdHex: String, senderFp: String, recipientFp: String): ByteArray =
    "openbit:call-ep|${roomFp.lowercase(Locale.US)}|${callIdHex.lowercase(Locale.US)}|${senderFp.lowercase(Locale.US)}|${recipientFp.lowercase(Locale.US)}"
      .toByteArray(Charsets.UTF_8)

  fun sealEndpoint(
    endpoint: CallEndpointBox,
    recipientEncPubB64: String,
    senderPubFp: String,
    recipientPubFp: String,
    callIdHex: String,
    roomFp: String,
  ): EciesWrap {
    val recPub = CryptoEngine.unb64(recipientEncPubB64)
    require(recPub.size == 32) { "Invalid recipient X25519 encPub" }
    val eph = CryptoEngine.generateX25519Keypair()
    val shared = CryptoEngine.x25519SharedSecret(eph.privBytes, recPub)
    val info = aad(roomFp, callIdHex, senderPubFp, recipientPubFp)
    val aesKey = CryptoEngine.hkdfSha256(SALT, shared, info)
    return try {
      val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
      val plain = json.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
          if (!endpoint.onionHost.isNullOrBlank()) put("onionHost", JsonPrimitive(endpoint.onionHost.trim().lowercase(Locale.US)))
          if (!endpoint.lanHost.isNullOrBlank()) put("lanHost", JsonPrimitive(endpoint.lanHost.trim()))
          put("port", JsonPrimitive(endpoint.port))
        },
      ).toByteArray(Charsets.UTF_8)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(info)
      val ct = cipher.doFinal(plain)
      EciesWrap(
        epk = eph.pubB64,
        iv = CryptoEngine.b64(iv),
        ct = CryptoEngine.b64(ct),
      )
    } finally {
      Arrays.fill(aesKey, 0)
      Arrays.fill(shared, 0)
      eph.wipe()
    }
  }

  fun openEndpoint(
    wrap: EciesWrap,
    myEncPrivBytes: ByteArray,
    senderPubFp: String,
    recipientPubFp: String,
    callIdHex: String,
    roomFp: String,
  ): CallEndpointBox? {
    if (myEncPrivBytes.size != 32) return null
    val epkBytes = try {
      CryptoEngine.unb64(wrap.epk)
    } catch (_: Exception) {
      return null
    }
    if (epkBytes.size != 32) return null
    val iv = try {
      CryptoEngine.unb64(wrap.iv)
    } catch (_: Exception) {
      return null
    }
    val ct = try {
      CryptoEngine.unb64(wrap.ct)
    } catch (_: Exception) {
      return null
    }
    if (iv.size != 12 || ct.size <= 16 || ct.size > 1024) return null
    val shared = try {
      CryptoEngine.x25519SharedSecret(myEncPrivBytes, epkBytes)
    } catch (_: Exception) {
      return null
    }
    val info = aad(roomFp, callIdHex, senderPubFp, recipientPubFp)
    val aesKey = CryptoEngine.hkdfSha256(SALT, shared, info)
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
      cipher.updateAAD(info)
      val plain = cipher.doFinal(ct)
      val obj = json.parseToJsonElement(String(plain, Charsets.UTF_8)).jsonObject
      val port = obj["port"]?.jsonPrimitive?.intOrNull ?: 0
      if (port !in 1..65535) return null
      CallEndpointBox(
        onionHost = obj["onionHost"]?.jsonPrimitive?.contentOrNull?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() },
        lanHost = obj["lanHost"]?.jsonPrimitive?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() },
        port = port,
      )
    } catch (_: Exception) {
      null
    } finally {
      Arrays.fill(aesKey, 0)
      Arrays.fill(shared, 0)
    }
  }
}

/**
 * Pure-Kotlin calling policy validator shared by CallSessionManager and JVM unit tests.
 */
object CallSignalValidator {
  private val HEX64_RE = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)

  fun isValidOfferTimestamp(createdAtMs: Long, nowMs: Long): Boolean {
    if (createdAtMs <= 0L) return false
    if (createdAtMs > nowMs && createdAtMs - nowMs > CallRules.CALL_OFFER_MAX_FUTURE_SKEW_MS) return false
    if (nowMs >= createdAtMs && nowMs - createdAtMs > CallRules.CALL_OFFER_MAX_AGE_MS) return false
    return true
  }

  fun isValidControlTimestamp(createdAtMs: Long, nowMs: Long): Boolean {
    if (createdAtMs <= 0L) return false
    if (createdAtMs > nowMs && createdAtMs - nowMs > CallRules.CALL_OFFER_MAX_FUTURE_SKEW_MS) return false
    return true
  }

  fun isOfferTargetedTo(offer: CallSignalEvent, selfFp: String): Boolean {
    val normSelf = selfFp.trim().lowercase(Locale.US)
    if (!HEX64_RE.matches(normSelf)) return false
    val normSender = offer.senderPubFp.trim().lowercase(Locale.US)
    if (normSender == normSelf) return false
    val singleTarget = offer.targetPubFp?.trim()?.lowercase(Locale.US).orEmpty()
    val groupTargets = offer.targetPubFps
      .map { it.trim().lowercase(Locale.US) }
      .filter { HEX64_RE.matches(it) }
      .distinct()
    // Never accept untargeted broadcast offers.
    if (singleTarget.isEmpty() && groupTargets.isEmpty()) return false
    if (groupTargets.isNotEmpty()) {
      if (groupTargets.size > CallRules.MAX_GROUP_INVITEES) return false
      if (groupTargets.contains(normSender)) return false
      return groupTargets.contains(normSelf)
    }
    return singleTarget == normSelf
  }

  /**
   * Ensures targeted control signals (especially group "taken" cancellations for unanswered
   * invitees) never tear down other live participants in the same call.
   */
  fun isControlTargetedTo(sig: CallSignalEvent, selfFp: String): Boolean {
    val normSelf = selfFp.trim().lowercase(Locale.US)
    if (!HEX64_RE.matches(normSelf)) return false
    val groupTargets = sig.targetPubFps
      .map { it.trim().lowercase(Locale.US) }
      .filter { HEX64_RE.matches(it) }
      .distinct()
    val singleTarget = sig.targetPubFp?.trim()?.lowercase(Locale.US)?.takeIf { HEX64_RE.matches(it) }
    if (groupTargets.isNotEmpty()) {
      return groupTargets.contains(normSelf)
    }
    if (singleTarget != null) {
      return singleTarget == normSelf
    }
    // Group "taken" must always be explicitly targeted; legacy 1-to-1 controls may omit targetPubFp
    // and rely on strict senderPubFp == expectedPeerFp binding.
    return sig.action != "taken"
  }

  fun canAcceptControlSignal(
    action: String,
    senderFp: String,
    expectedPeerFp: String,
    isGroupHost: Boolean,
    invitedPeerFps: Set<String> = emptySet(),
    connectedPeerFps: Set<String> = emptySet(),
  ): Boolean {
    val sender = senderFp.trim().lowercase(Locale.US)
    if (!HEX64_RE.matches(sender)) return false
    return if (isGroupHost) {
      when (action) {
        "accept" -> invitedPeerFps.contains(sender) && !connectedPeerFps.contains(sender)
        "reject" -> invitedPeerFps.contains(sender) && !connectedPeerFps.contains(sender)
        "hangup", "leave" -> invitedPeerFps.contains(sender) || connectedPeerFps.contains(sender)
        else -> false
      }
    } else {
      val expected = expectedPeerFp.trim().lowercase(Locale.US)
      if (!HEX64_RE.matches(expected) || sender != expected) return false
      action in setOf("accept", "reject", "hangup", "leave", "taken")
    }
  }

  fun shouldGroupHostEndAfterPeerChange(
    connectedCount: Int,
    connectingCount: Int,
    ringingCount: Int,
  ): Boolean = connectedCount <= 0 && connectingCount <= 0 && ringingCount <= 0
}

/**
 * Bounded per-peer mute tracker so declining a spammer suppresses repeat offers for 30s.
 */
class PeerDeclineMuter(
  private val muteDurationMs: Long = CallRules.CALL_DECLINE_MUTE_MS,
  private val maxTrackedPeers: Int = CallRules.MAX_TRACKED_DECLINED_PEERS,
) {
  private val mutedUntil = LinkedHashMap<String, Long>()

  @Synchronized
  fun recordDecline(peerFp: String, nowMs: Long = System.currentTimeMillis()) {
    val key = peerFp.trim().lowercase(Locale.US)
    if (key.isEmpty()) return
    pruneExpired(nowMs)
    mutedUntil.remove(key)
    while (mutedUntil.size >= maxTrackedPeers) {
      val iter = mutedUntil.entries.iterator()
      if (iter.hasNext()) {
        iter.next()
        iter.remove()
      } else {
        break
      }
    }
    mutedUntil[key] = nowMs + muteDurationMs
  }

  @Synchronized
  fun isMuted(peerFp: String, nowMs: Long = System.currentTimeMillis()): Boolean {
    val key = peerFp.trim().lowercase(Locale.US)
    if (key.isEmpty()) return false
    val until = mutedUntil[key] ?: return false
    if (nowMs >= until) {
      mutedUntil.remove(key)
      return false
    }
    return true
  }

  @Synchronized
  fun clear() {
    mutedUntil.clear()
  }

  private fun pruneExpired(nowMs: Long) {
    val iter = mutedUntil.entries.iterator()
    while (iter.hasNext()) {
      if (nowMs >= iter.next().value) {
        iter.remove()
      }
    }
  }
}

/**
 * Multi-party 16-bit linear PCM mixer with soft-knee limiting so 3-6 simultaneous speakers
 * sound crisp with zero integer overflow or harsh wrap-around distortion.
 */
object AudioMixer {
  const val SPEAKING_RMS_THRESHOLD = 450.0
  private const val KNEE = 24_000.0
  private const val MAX_AMP = 32_767.0
  private const val HEADROOM = MAX_AMP - KNEE

  fun mixFrames(
    frames: List<ShortArray>,
    sampleCount: Int = CallAudioEngine.FRAME_SAMPLES,
  ): ShortArray {
    if (sampleCount <= 0) return ShortArray(0)
    val out = ShortArray(sampleCount)
    if (frames.isEmpty()) return out
    if (frames.size == 1) {
      val single = frames[0]
      System.arraycopy(single, 0, out, 0, minOf(sampleCount, single.size))
      return out
    }
    for (i in 0 until sampleCount) {
      var sum = 0
      for (f in frames) {
        if (i < f.size) sum += f[i].toInt()
      }
      out[i] = softLimit(sum)
    }
    return out
  }

  fun softLimit(sample: Int): Short {
    val absVal = abs(sample.toLong())
    if (absVal <= KNEE.toLong()) return sample.toShort()
    val excess = (absVal - KNEE.toLong()).toDouble()
    val compressed = KNEE + HEADROOM * (excess / (excess + HEADROOM))
    val clamped = compressed.toInt().coerceIn(0, 32_767)
    return (if (sample < 0) -clamped else clamped).toShort()
  }

  fun computeRms(pcm: ShortArray, sampleCount: Int = pcm.size): Double {
    val n = minOf(sampleCount, pcm.size)
    if (n <= 0) return 0.0
    var sumSq = 0.0
    for (i in 0 until n) {
      val v = pcm[i].toDouble()
      sumSq += v * v
    }
    return sqrt(sumSq / n.toDouble())
  }
}

object ParticipantRosterCodec {
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }
  private val HEX64_RE = Regex("^[0-9a-f]{64}$", RegexOption.IGNORE_CASE)
  const val MAX_ROSTER_BYTES = 4096

  fun encode(participants: List<CallParticipantUi>): ByteArray {
    val bounded = participants.take(CallRules.MAX_GROUP_CALL_PARTICIPANTS).map { p ->
      p.copy(
        pubFp = p.pubFp.lowercase(Locale.US),
        alias = p.alias.take(24),
        safetyNumber = p.safetyNumber.take(16),
      )
    }
    return json.encodeToString(bounded).toByteArray(Charsets.UTF_8)
  }

  fun decode(payload: ByteArray): List<CallParticipantUi>? {
    if (payload.isEmpty() || payload.size > MAX_ROSTER_BYTES) return null
    return try {
      val raw = json.decodeFromString<List<CallParticipantUi>>(String(payload, Charsets.UTF_8))
      if (raw.size > CallRules.MAX_GROUP_CALL_PARTICIPANTS) return null
      raw.filter { HEX64_RE.matches(it.pubFp) }.map { p ->
        p.copy(
          pubFp = p.pubFp.lowercase(Locale.US),
          alias = p.alias.take(24),
          safetyNumber = p.safetyNumber.take(16),
        )
      }
    } catch (_: Exception) {
      null
    }
  }
}
