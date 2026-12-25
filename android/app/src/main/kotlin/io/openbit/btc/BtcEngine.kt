package io.openbit.btc

import fr.acinq.secp256k1.Secp256k1
import io.openbit.crypto.CryptoEngine
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import java.math.BigDecimal
import java.math.BigInteger
import java.net.URLEncoder
import java.text.NumberFormat
import java.util.Locale

const val SATS_PER_BTC = 100_000_000L
const val MAX_BTC_SATS = 2_100_000_000_000_000L
const val HIGH_VALUE_THRESHOLD_SATS = 100_000L
const val DEFAULT_MIN_CONFIRMATIONS = 1
const val FINAL_CONFIRMATIONS = 6

enum class SettlementState {
  REQUESTED,
  MEMPOOL_SEEN,
  CONFIRMING,
  CONFIRMED,
  FINAL,
  REORGED,
  INVALID,
  UNVERIFIED,
  CLAIMED_UNVERIFIED,
  REPLAY_BLOCKED,
}

sealed interface BtcAddressResult {
  data class Valid(
    val address: String,
    val hrp: String,
    val version: Int,
    val type: String, // "P2WPKH" | "P2WSH" | "P2TR"
  ) : BtcAddressResult

  data class Invalid(val reason: String) : BtcAddressResult
}

sealed interface LightningResult {
  data class Valid(
    val invoice: String,
    val network: String,
    val sats: Long?,
    val paymentHash: String,
    val timestamp: Long,
    val expiry: Long,
    val payeePubkey: String,
  ) : LightningResult

  data class Invalid(val reason: String) : LightningResult
}

data class AddressEdges(
  val prefix: String,
  val middle: String,
  val suffix: String,
)

sealed interface AmountParseResult {
  data class Ok(val sats: Long) : AmountParseResult
  data class Error(val message: String) : AmountParseResult
}

sealed interface ParsedCommand {
  data class Commit(
    val kind: String,
    val text: String,
    val ttl: Int? = null,
    val meta: JsonObject? = null,
  ) : ParsedCommand

  data class Local(val command: String, val rest: String) : ParsedCommand
  data class OpenPaySheet(val tab: String) : ParsedCommand
  data class VerifyTx(val height: Int?, val txid: String, val blockHash: String? = null) : ParsedCommand
  data class Settle(val height: Int?) : ParsedCommand
  data class Error(val message: String) : ParsedCommand
}

data class SlashCommandSpec(
  val name: String,
  val args: String,
  val hint: String,
  val category: String,
)

object BtcEngine {
  private const val BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  private const val BECH32_CONST = 1
  private const val BECH32M_CONST = 0x2bc830a3
  private val BECH32_GEN = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

  val SLASH_COMMANDS = listOf(
    SlashCommandSpec("/pay", "[amt sats|btc to]", "Send or request BTC (on-chain or Lightning)", "crypto"),
    SlashCommandSpec("/split", "<amt> <sats|btc> [bc1...] <note>", "Split a Bitcoin bill across the room", "crypto"),
    SlashCommandSpec("/wallet", "<bc1q|bc1p>", "Sign & share your BTC receive address", "crypto"),
    SlashCommandSpec("/verifytx", "[block#] <txid>", "Verify a Bitcoin txid on Mempool", "crypto"),
    SlashCommandSpec("/settle", "[block#]", "Mark a Lightning payment as paid", "crypto"),
    SlashCommandSpec("/poll", "<q> | <opt1> | <opt2>", "Start an encrypted room poll", "chat"),
    SlashCommandSpec("/drop", "[30s|5m|1h] <message>", "Self-destructing burn message", "chat"),
    SlashCommandSpec("/vibe", "<status>", "Set your live encrypted status", "chat"),
    SlashCommandSpec("/event", "<title> | <when> [| <spot>]", "Event card with live RSVP", "chat"),
    SlashCommandSpec("/code", "<lang> | <code>", "Monospace code block", "chat"),
    SlashCommandSpec("/location", "[--exact] [note]", "Encrypted location drop", "security"),
    SlashCommandSpec("/paniccall", "[--geo] [msg]", "Emergency beacon to the room", "security"),
    SlashCommandSpec("/verify", "", "Audit Merkle-DAG, PoW & ECDSA signatures", "security"),
    SlashCommandSpec("/verifypeer", "[#N|@alias] [confirm]", "Verify peer key safety number out-of-band", "security"),
    SlashCommandSpec("/revoke", "<#N|@alias|pubFp>", "Revoke peer & rotate key via PCS", "security"),
    SlashCommandSpec("/invite", "", "Show self-certifying room invite URI", "local"),
    SlashCommandSpec("/ttl", "[5s..24h|off]", "Set default message auto-burn TTL (300s)", "security"),
    SlashCommandSpec("/rekey", "[pcs|psk|auto <N|off>]", "Rotate epoch key (PCS to verified peers)", "security"),
    SlashCommandSpec("/tor", "[on|off|status]", "Check Tor status or toggle Tor kill switch", "security"),
    SlashCommandSpec("/nick", "<alias>", "Rotate ephemeral handle", "local"),
    SlashCommandSpec("/who", "", "List peers & signed wallets", "local"),
    SlashCommandSpec("/lock", "", "Wipe memory & lock to Dialer", "security"),
    SlashCommandSpec("/nuke", "", "Wipe session keys & reset", "security"),
  )

  private fun bech32Polymod(values: IntArray): Int {
    var chk = 1
    for (v in values) {
      val top = chk ushr 25
      chk = ((chk and 0x1ffffff) shl 5) xor v
      for (i in 0 until 5) {
        if (((top ushr i) and 1) != 0) {
          chk = chk xor BECH32_GEN[i]
        }
      }
    }
    return chk
  }

  private fun hrpExpand(hrp: String): IntArray {
    val ret = IntArray(hrp.length * 2 + 1)
    for (i in hrp.indices) {
      ret[i] = hrp[i].code ushr 5
    }
    ret[hrp.length] = 0
    for (i in hrp.indices) {
      ret[hrp.length + 1 + i] = hrp[i].code and 31
    }
    return ret
  }

  private fun convertBits(data: IntArray, fromBits: Int, toBits: Int, pad: Boolean): IntArray? {
    var acc = 0
    var bits = 0
    val ret = ArrayList<Int>()
    val maxv = (1 shl toBits) - 1

    for (value in data) {
      if (value < 0 || (value ushr fromBits) != 0) return null
      acc = (acc shl fromBits) or value
      bits += fromBits
      while (bits >= toBits) {
        bits -= toBits
        ret.add((acc ushr bits) and maxv)
      }
    }

    if (pad) {
      if (bits > 0) ret.add((acc shl (toBits - bits)) and maxv)
    } else if (bits >= fromBits || ((acc shl (toBits - bits)) and maxv) != 0) {
      return null
    }
    return ret.toIntArray()
  }

  fun validateBtcAddress(raw: String): BtcAddressResult {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return BtcAddressResult.Invalid("Bitcoin address is required")
    if (trimmed.length < 14 || trimmed.length > 90) {
      return BtcAddressResult.Invalid("Invalid Bitcoin address length")
    }
    val hasLower = trimmed.any { it in 'a'..'z' }
    val hasUpper = trimmed.any { it in 'A'..'Z' }
    if (hasLower && hasUpper) {
      return BtcAddressResult.Invalid("Mixed case is invalid in Bech32 addresses")
    }
    val lower = trimmed.lowercase(Locale.US)
    if (lower.startsWith("tb1") || lower.startsWith("bcrt1")) {
      return BtcAddressResult.Invalid("Testnet/regtest addresses are blocked — mainnet bc1 addresses only")
    }
    if (Regex("^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$").matches(trimmed)) {
      return BtcAddressResult.Invalid("Legacy 1.../3... addresses are not supported — use bc1q (SegWit) or bc1p (Taproot)")
    }
    val pos = lower.lastIndexOf('1')
    if (pos < 1 || pos + 7 > lower.length) {
      return BtcAddressResult.Invalid("Malformed Bech32 address (missing separator or checksum)")
    }
    val hrp = lower.substring(0, pos)
    if (hrp != "bc") {
      return BtcAddressResult.Invalid("Only Bitcoin mainnet (bc1...) addresses are accepted")
    }
    val dataPart = lower.substring(pos + 1)
    val data = IntArray(dataPart.length)
    for (i in dataPart.indices) {
      val idx = BECH32_CHARSET.indexOf(dataPart[i])
      if (idx == -1) {
        return BtcAddressResult.Invalid("Invalid Bech32 character '${dataPart[i]}'")
      }
      data[i] = idx
    }
    val mod = bech32Polymod(hrpExpand(hrp) + data)
    if (mod != BECH32_CONST && mod != BECH32M_CONST) {
      return BtcAddressResult.Invalid("Invalid Bech32/Bech32m checksum — check for typos")
    }
    val payloadWords = data.copyOfRange(0, data.size - 6)
    if (payloadWords.isEmpty()) return BtcAddressResult.Invalid("Empty witness program")
    val version = payloadWords[0]
    if (version == 0 && mod != BECH32_CONST) {
      return BtcAddressResult.Invalid("Witness v0 (bc1q) must use Bech32 checksum")
    }
    if (version >= 1 && mod != BECH32M_CONST) {
      return BtcAddressResult.Invalid("Witness v1+ (bc1p) must use Bech32m checksum")
    }
    if (version != 0 && version != 1) {
      return BtcAddressResult.Invalid("Unsupported witness version v$version")
    }
    val program = convertBits(payloadWords.copyOfRange(1, payloadWords.size), 5, 8, false)
      ?: return BtcAddressResult.Invalid("Invalid witness program encoding")
    if (program.size < 2 || program.size > 40) {
      return BtcAddressResult.Invalid("Invalid witness program encoding")
    }
    if (version == 0) {
      return when (program.size) {
        20 -> BtcAddressResult.Valid(lower, "bc", 0, "P2WPKH")
        32 -> BtcAddressResult.Valid(lower, "bc", 0, "P2WSH")
        else -> BtcAddressResult.Invalid("Invalid witness v0 program length")
      }
    }
    if (program.size != 32) {
      return BtcAddressResult.Invalid("Taproot (bc1p) witness program must be 32 bytes")
    }
    return BtcAddressResult.Valid(lower, "bc", 1, "P2TR")
  }

  fun addressToElectrumScripthash(address: String): String {
    val check = validateBtcAddress(address)
    require(check is BtcAddressResult.Valid) { (check as BtcAddressResult.Invalid).reason }
    val pos = check.address.lastIndexOf('1')
    val dataPart = check.address.substring(pos + 1)
    val data = IntArray(dataPart.length) { BECH32_CHARSET.indexOf(dataPart[it]) }
    val payloadWords = data.copyOfRange(0, data.size - 6)
    val version = payloadWords[0]
    val program = convertBits(payloadWords.copyOfRange(1, payloadWords.size), 5, 8, false)
      ?: throw IllegalArgumentException("Invalid witness program")
    val opVersion = if (version == 0) 0x00 else 0x50 + version
    val scriptPubKey = ByteArray(2 + program.size)
    scriptPubKey[0] = opVersion.toByte()
    scriptPubKey[1] = program.size.toByte()
    for (i in program.indices) scriptPubKey[2 + i] = program[i].toByte()
    val digest = CryptoEngine.sha256Bytes(scriptPubKey)
    return CryptoEngine.toHex(digest.reversedArray())
  }

  private fun expandScientificDecimal(raw: String): String? {
    val m = Regex("^(\\d*)(?:\\.(\\d+))?[eE]([+-]?\\d+)$").matchEntire(raw.trim()) ?: return null
    val intPart = m.groupValues[1].ifEmpty { "0" }
    val fracPart = m.groupValues[2]
    if (m.groupValues[1].isEmpty() && m.groupValues[2].isEmpty()) return null
    val exp = m.groupValues[3].toIntOrNull() ?: return null
    if (exp < -20 || exp > 20) return null
    val digits = intPart + fracPart
    val decimalPos = intPart.length + exp
    return when {
      decimalPos <= 0 -> "0.${"0".repeat(-decimalPos)}$digits"
      decimalPos >= digits.length -> "$digits${"0".repeat(decimalPos - digits.length)}"
      else -> "${digits.substring(0, decimalPos)}.${digits.substring(decimalPos)}"
    }
  }

  fun btcToSats(input: String): Long? {
    var str = input.trim()
    if (str.contains('e', ignoreCase = true)) {
      str = expandScientificDecimal(str) ?: return null
    }
    val m = Regex("^(\\d*)(?:\\.(\\d+))?$").matchEntire(str) ?: return null
    if (m.groupValues[1].isEmpty() && m.groupValues[2].isEmpty()) return null
    val whole = m.groupValues[1].ifEmpty { "0" }
    val frac = m.groupValues[2]
    if (frac.length > 8) return null
    val fracPadded = frac.padEnd(8, '0')
    val total = BigInteger(whole) * BigInteger.valueOf(SATS_PER_BTC) + BigInteger(fracPadded)
    if (total <= BigInteger.ZERO || total > BigInteger.valueOf(MAX_BTC_SATS)) return null
    return total.toLong()
  }

  fun parseSatsInput(input: String): Long? {
    val trimmed = input.trim().replace(",", "")
    if (!Regex("^\\d+$").matches(trimmed)) return null
    val bi = trimmed.toBigIntegerOrNull() ?: return null
    if (bi <= BigInteger.ZERO || bi > BigInteger.valueOf(MAX_BTC_SATS)) return null
    return bi.toLong()
  }

  fun satsToBtc(sats: Long, trimTrailingZeros: Boolean = true): String {
    require(sats in 0..MAX_BTC_SATS) { "Invalid satoshi amount" }
    val whole = sats / SATS_PER_BTC
    val rem = sats % SATS_PER_BTC
    val frac = rem.toString().padStart(8, '0')
    if (!trimTrailingZeros) return "$whole.$frac"
    val trimmedFrac = frac.trimEnd('0')
    return if (trimmedFrac.isNotEmpty()) "$whole.$trimmedFrac" else whole.toString()
  }

  fun formatSats(sats: Long): String =
    "${NumberFormat.getNumberInstance(Locale.US).format(sats)} sats"

  fun formatBtc(sats: Long): String = "${satsToBtc(sats)} BTC"

  fun formatFiatEstimate(sats: Long, btcUsd: Double?): String? {
    if (btcUsd == null || !btcUsd.isFinite() || btcUsd <= 0.0) return null
    val usd = (sats.toDouble() / SATS_PER_BTC.toDouble()) * btcUsd
    if (usd > 0.0 && usd < 0.01) return "≈ <$0.01"
    val fmt = NumberFormat.getCurrencyInstance(Locale.US).apply {
      minimumFractionDigits = 2
      maximumFractionDigits = 2
    }
    return "≈ ${fmt.format(usd)}"
  }

  fun splitAddressEdges(address: String): AddressEdges {
    val clean = address.trim()
    if (clean.length <= 16) return AddressEdges(clean, "", "")
    return AddressEdges(
      prefix = clean.substring(0, 8),
      middle = clean.substring(8, clean.length - 6),
      suffix = clean.substring(clean.length - 6),
    )
  }

  fun shortBtcAddress(address: String): String {
    val edges = splitAddressEdges(address)
    return if (edges.middle.isNotEmpty()) "${edges.prefix}…${edges.suffix}" else edges.prefix
  }

  fun buildBip21Uri(
    address: String,
    sats: Long? = null,
    label: String? = null,
    message: String? = null,
  ): String {
    val check = validateBtcAddress(address)
    require(check is BtcAddressResult.Valid) { (check as BtcAddressResult.Invalid).reason }
    val params = ArrayList<String>()
    if (sats != null) {
      require(sats in 1..MAX_BTC_SATS) { "Invalid satoshi amount for BIP-21 URI" }
      params.add("amount=${satsToBtc(sats)}")
    }
    if (!label.isNullOrBlank()) {
      val enc = URLEncoder.encode(label.trim().take(64), "UTF-8").replace("+", "%20")
      params.add("label=$enc")
    }
    if (!message.isNullOrBlank()) {
      val enc = URLEncoder.encode(message.trim().take(120), "UTF-8").replace("+", "%20")
      params.add("message=$enc")
    }
    return if (params.isNotEmpty()) {
      "bitcoin:${check.address}?${params.joinToString("&")}"
    } else {
      "bitcoin:${check.address}"
    }
  }

  fun parseLightningInvoice(
    raw: String,
    nowSec: Long = System.currentTimeMillis() / 1000L,
  ): LightningResult {
    var trimmed = raw.trim()
    if (trimmed.lowercase(Locale.US).startsWith("lightning:")) {
      trimmed = trimmed.substring("lightning:".length).trim()
    }
    if (trimmed.isEmpty()) return LightningResult.Invalid("Lightning invoice is required")
    val hasLower = trimmed.any { it in 'a'..'z' }
    val hasUpper = trimmed.any { it in 'A'..'Z' }
    if (hasLower && hasUpper) {
      return LightningResult.Invalid("Mixed case is invalid in BOLT-11 Lightning invoices")
    }
    val lower = trimmed.lowercase(Locale.US)
    if (lower.startsWith("lntb") || lower.startsWith("lnbcrt") || lower.startsWith("lnsb")) {
      return LightningResult.Invalid("Testnet/regtest Lightning invoices are blocked — mainnet lnbc only")
    }
    if (!lower.startsWith("lnbc")) {
      return LightningResult.Invalid("Lightning invoice must start with lnbc (mainnet)")
    }
    val pos = lower.lastIndexOf('1')
    if (pos < 4 || pos + 7 > lower.length) {
      return LightningResult.Invalid("Malformed BOLT-11 invoice")
    }
    val hrp = lower.substring(0, pos)
    val dataPart = lower.substring(pos + 1)
    if (dataPart.length < 118) return LightningResult.Invalid("BOLT-11 invoice payload is too short")
    val data = IntArray(dataPart.length)
    for (i in dataPart.indices) {
      val idx = BECH32_CHARSET.indexOf(dataPart[i])
      if (idx == -1) return LightningResult.Invalid("Invalid Bech32 character '${dataPart[i]}'")
      data[i] = idx
    }
    val mod = bech32Polymod(hrpExpand(hrp) + data)
    if (mod != BECH32_CONST) return LightningResult.Invalid("Invalid BOLT-11 checksum")

    val payloadWords = data.copyOfRange(0, data.size - 6)
    if (payloadWords.size <= 111) {
      return LightningResult.Invalid("BOLT-11 invoice missing timestamp or signature")
    }
    val bodyWords = payloadWords.copyOfRange(0, payloadWords.size - 104)
    val sigWords = payloadWords.copyOfRange(payloadWords.size - 104, payloadWords.size)

    // First 7 5-bit words = 35-bit timestamp
    var tsSec = 0L
    for (i in 0 until 7) {
      tsSec = (tsSec shl 5) or bodyWords[i].toLong()
    }
    if (tsSec <= 0L) return LightningResult.Invalid("BOLT-11 invoice missing valid timestamp")

    var paymentHash: String? = null
    var expirySec = 3600L
    var payeeNodeKey: String? = null
    var idx = 7
    while (idx < bodyWords.size) {
      if (idx + 3 > bodyWords.size) return LightningResult.Invalid("Malformed BOLT-11 tagged field")
      val tag = bodyWords[idx]
      val fieldLen = (bodyWords[idx + 1] shl 5) or bodyWords[idx + 2]
      if (idx + 3 + fieldLen > bodyWords.size) {
        return LightningResult.Invalid("Truncated BOLT-11 tagged field")
      }
      val fieldWords = bodyWords.copyOfRange(idx + 3, idx + 3 + fieldLen)
      when (tag) {
        1 -> { // 'p' payment_hash
          if (fieldLen == 52) {
            val phBytes = convertBits(fieldWords, 5, 8, false)
            if (phBytes != null && phBytes.size == 32) {
              paymentHash = CryptoEngine.toHex(phBytes.map { it.toByte() }.toByteArray())
            }
          }
        }
        6 -> { // 'x' expiry
          var expVal = 0L
          for (w in fieldWords) {
            expVal = (expVal shl 5) or w.toLong()
          }
          expirySec = expVal
        }
        19 -> { // 'n' payee_node_key
          if (fieldLen == 53) {
            val nkBytes = convertBits(fieldWords, 5, 8, false)
            if (nkBytes != null && nkBytes.size == 33) {
              payeeNodeKey = CryptoEngine.toHex(nkBytes.map { it.toByte() }.toByteArray())
            }
          }
        }
      }
      idx += 3 + fieldLen
    }

    if (paymentHash == null || !Regex("^[0-9a-f]{64}$").matches(paymentHash)) {
      return LightningResult.Invalid("BOLT-11 invoice missing valid 32-byte payment_hash")
    }
    if (expirySec <= 0L) return LightningResult.Invalid("Invalid BOLT-11 expiry")
    if (nowSec > tsSec + expirySec) {
      return LightningResult.Invalid("Lightning invoice has expired")
    }

    // Verify 65-byte secp256k1 signature
    val sigInts = convertBits(sigWords, 5, 8, false)
      ?: return LightningResult.Invalid("Invalid BOLT-11 signature encoding")
    if (sigInts.size != 65) {
      return LightningResult.Invalid("BOLT-11 invoice missing 65-byte secp256k1 signature")
    }
    val sigBytes = ByteArray(65) { i -> sigInts[i].toByte() }
    val recId = sigBytes[64].toInt() and 0xFF
    if (recId !in 0..3) return LightningResult.Invalid("Invalid BOLT-11 signature recovery ID")

    val bodyInts = convertBits(bodyWords, 5, 8, true)
      ?: return LightningResult.Invalid("Invalid BOLT-11 body encoding")
    val bodyBytes = ByteArray(bodyInts.size) { i -> bodyInts[i].toByte() }
    val preimage = hrp.toByteArray(Charsets.US_ASCII) + bodyBytes
    val sighash = CryptoEngine.sha256Bytes(preimage)
    val sig64 = sigBytes.copyOfRange(0, 64)

    val compressedPubHex: String
    try {
      val recoveredUncompressed = Secp256k1.ecdsaRecover(sig64, sighash, recId)
      if (!Secp256k1.verify(sig64, sighash, recoveredUncompressed)) {
        return LightningResult.Invalid("Invalid BOLT-11 secp256k1 signature")
      }
      val prefixByte: Byte = if ((recoveredUncompressed[64].toInt() and 1) == 0) 0x02 else 0x03
      val compressed = byteArrayOf(prefixByte) + recoveredUncompressed.copyOfRange(1, 33)
      compressedPubHex = CryptoEngine.toHex(compressed)
      if (payeeNodeKey != null && !payeeNodeKey.equals(compressedPubHex, ignoreCase = true)) {
        return LightningResult.Invalid("BOLT-11 signature does not match payee_node_key")
      }
    } catch (_: Exception) {
      return LightningResult.Invalid("Invalid BOLT-11 secp256k1 signature")
    }

    val amtStr = hrp.substring(4)
    if (amtStr.isEmpty()) {
      return LightningResult.Valid(
        invoice = lower,
        network = "mainnet",
        sats = null,
        paymentHash = paymentHash,
        timestamp = tsSec,
        expiry = expirySec,
        payeePubkey = compressedPubHex,
      )
    }
    val amtMatch = Regex("^(\\d+)([munp])?$").matchEntire(amtStr)
      ?: return LightningResult.Invalid("Invalid BOLT-11 amount specification")
    val num = amtMatch.groupValues[1].toBigIntegerOrNull()
      ?: return LightningResult.Invalid("Invalid BOLT-11 amount")
    if (num <= BigInteger.ZERO) return LightningResult.Invalid("Invalid zero BOLT-11 amount")

    val mult = amtMatch.groupValues[2]
    val satsBig = when (mult) {
      "" -> num * BigInteger.valueOf(100_000_000L)
      "m" -> num * BigInteger.valueOf(100_000L)
      "u" -> num * BigInteger.valueOf(100L)
      "n" -> {
        if (num % BigInteger.TEN != BigInteger.ZERO) {
          return LightningResult.Invalid("Sub-satoshi Lightning invoice amount is not supported")
        }
        num / BigInteger.TEN
      }
      else -> { // "p"
        val tenK = BigInteger.valueOf(10_000L)
        if (num % tenK != BigInteger.ZERO) {
          return LightningResult.Invalid("Sub-satoshi Lightning invoice amount is not supported")
        }
        num / tenK
      }
    }
    if (satsBig <= BigInteger.ZERO || satsBig > BigInteger.valueOf(MAX_BTC_SATS)) {
      return LightningResult.Invalid("Lightning invoice amount exceeds Bitcoin supply")
    }
    return LightningResult.Valid(
      invoice = lower,
      network = "mainnet",
      sats = satsBig.toLong(),
      paymentHash = paymentHash,
      timestamp = tsSec,
      expiry = expirySec,
      payeePubkey = compressedPubHex,
    )
  }

  fun buildLightningUri(invoice: String): String {
    val check = parseLightningInvoice(invoice)
    require(check is LightningResult.Valid) { (check as LightningResult.Invalid).reason }
    return "lightning:${check.invoice}"
  }

  fun isValidTxId(txid: String): Boolean =
    Regex("^[0-9a-fA-F]{64}$").matches(txid.trim())

  fun parseBtcUnitAmount(rawAmount: String, rawUnit: String): AmountParseResult {
    val unit = rawUnit.uppercase(Locale.US)
    if (unit != "BTC" && unit != "SATS" && unit != "SAT") {
      return AmountParseResult.Error("BTC only — enter amount in sats or BTC")
    }
    val sats = if (unit == "BTC") btcToSats(rawAmount) else parseSatsInput(rawAmount)
    if (sats == null) {
      return AmountParseResult.Error(
        if (unit == "BTC") "Invalid BTC amount (max 8 decimals, up to 21M BTC)"
        else "Invalid satoshi amount (whole positive integers only)",
      )
    }
    return AmountParseResult.Ok(sats)
  }

  fun parseInteractiveAmount(rawInput: String): AmountParseResult {
    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) return AmountParseResult.Error("Amount is required")
    val tokens = trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
    if (tokens.size == 2) {
      val unitLower = tokens[1].lowercase(Locale.US)
      val kMatch = Regex("^(\\d[\\d,]*)k$", RegexOption.IGNORE_CASE).matchEntire(tokens[0])
      if (kMatch != null && (unitLower == "sats" || unitLower == "sat")) {
        val digits = kMatch.groupValues[1].replace(",", "")
        val big = digits.toBigIntegerOrNull() ?: return AmountParseResult.Error("Invalid satoshi amount")
        val sats = parseSatsInput((big * BigInteger.valueOf(1000L)).toString())
        return if (sats != null) AmountParseResult.Ok(sats)
        else AmountParseResult.Error("Invalid satoshi amount (exceeds 21M BTC supply)")
      }
      return parseBtcUnitAmount(tokens[0], tokens[1])
    }
    if (tokens.size > 2) {
      return AmountParseResult.Error("Enter amount like 10000 sats, 0.0001 btc, or 10k")
    }
    val single = tokens[0]
    val kMatch = Regex("^(\\d[\\d,]*)k$", RegexOption.IGNORE_CASE).matchEntire(single)
    if (kMatch != null) {
      val digits = kMatch.groupValues[1].replace(",", "")
      val big = digits.toBigIntegerOrNull() ?: return AmountParseResult.Error("Invalid satoshi amount")
      val sats = parseSatsInput((big * BigInteger.valueOf(1000L)).toString())
      return if (sats != null) AmountParseResult.Ok(sats)
      else AmountParseResult.Error("Invalid satoshi amount (exceeds 21M BTC supply)")
    }
    val inlineUnit = Regex("^([0-9,]+(?:\\.[0-9]+)?|\\.[0-9]+)(sats?|btc)$", RegexOption.IGNORE_CASE)
      .matchEntire(single)
    if (inlineUnit != null) {
      return parseBtcUnitAmount(inlineUnit.groupValues[1], inlineUnit.groupValues[2])
    }
    if (single.any { it in 'a'..'z' || it in 'A'..'Z' } &&
      !Regex("^[0-9.]+[eE][+-]?\\d+$").matches(single)
    ) {
      return AmountParseResult.Error("BTC only — enter amount in sats or BTC")
    }
    if (single.contains('.') || single.contains('e', ignoreCase = true)) {
      val sats = btcToSats(single)
      return if (sats != null) AmountParseResult.Ok(sats)
      else AmountParseResult.Error("Invalid BTC amount (max 8 decimals, up to 21M BTC)")
    }
    val sats = parseSatsInput(single)
    return if (sats != null) AmountParseResult.Ok(sats)
    else AmountParseResult.Error("Invalid satoshi amount (whole positive integers only)")
  }

  private fun looksLikeAddressOrInvoice(token: String): Boolean {
    val lower = token.lowercase(Locale.US)
    return lower.startsWith("bc1") ||
      lower.startsWith("tb1") ||
      lower.startsWith("bcrt1") ||
      lower.startsWith("lnbc") ||
      lower.startsWith("lntb") ||
      lower.startsWith("lnsb") ||
      lower.startsWith("lightning:") ||
      Regex("^[13][a-km-zA-HJ-NP-Z1-9]{20,}$").matches(token)
  }

  fun parseTtlSeconds(token: String): Int? {
    val m = Regex("^(\\d+)(s|m|h)$", RegexOption.IGNORE_CASE).matchEntire(token.trim()) ?: return null
    val n = m.groupValues[1].toIntOrNull() ?: return null
    if (n <= 0) return null
    return when (m.groupValues[2].lowercase(Locale.US)) {
      "s" -> n.coerceIn(5, 86400)
      "m" -> (n * 60).coerceAtMost(86400)
      else -> (n * 3600).coerceAtMost(86400)
    }
  }

  fun parseCommand(raw: String, resolvePeerPubFp: (String) -> Pair<String, String?>? = { null }): ParsedCommand {
    val input = raw.trim()
    if (input.isEmpty()) return ParsedCommand.Error("empty payload")
    if (!input.startsWith("/")) return ParsedCommand.Commit("msg", input)

    val spaceIdx = input.indexOfFirst { it.isWhitespace() }
    val head = (if (spaceIdx == -1) input else input.substring(0, spaceIdx)).lowercase(Locale.US)
    val rest = if (spaceIdx == -1) "" else input.substring(spaceIdx + 1).trim()

    return when (head) {
      "/pay" -> {
        if (rest.isEmpty()) return ParsedCommand.OpenPaySheet("send")
        val tokens = rest.split(Regex("\\s+")).filter { it.isNotEmpty() }
        val firstLower = tokens[0].lowercase(Locale.US)
        if (firstLower.startsWith("lnbc") || firstLower.startsWith("lntb") ||
          firstLower.startsWith("lnsb") || firstLower.startsWith("lightning:")
        ) {
          when (val ln = parseLightningInvoice(tokens[0])) {
            is LightningResult.Invalid -> return ParsedCommand.Error(ln.reason)
            is LightningResult.Valid -> {
              if (ln.sats == null) {
                return ParsedCommand.Error("Zero-amount Lightning invoice — use /pay <amt> sats <lnbc...> or tap ₿ Pay")
              }
              val note = tokens.drop(1).joinToString(" ")
              val btc = satsToBtc(ln.sats)
              return ParsedCommand.Commit(
                kind = "pay",
                text = "${formatSats(ln.sats)} ($btc BTC) → lightning",
                meta = buildJsonObject {
                  put("sats", JsonPrimitive(ln.sats))
                  put("btc", JsonPrimitive(btc))
                  put("asset", JsonPrimitive("BTC"))
                  put("rail", JsonPrimitive("lightning"))
                  put("invoice", JsonPrimitive(ln.invoice))
                  put("to", JsonPrimitive("lightning"))
                  if (note.isNotEmpty()) put("note", JsonPrimitive(note))
                },
              )
            }
          }
        }

        if (tokens.size < 3) {
          if (tokens.size >= 2) {
            val check = parseBtcUnitAmount(tokens[0], tokens[1])
            if (check is AmountParseResult.Error) return ParsedCommand.Error(check.message)
          }
          return ParsedCommand.Error("usage: /pay <amount> <sats|btc> <bc1...|lnbc...|@alias> [note]")
        }
        val amt = parseBtcUnitAmount(tokens[0], tokens[1])
        if (amt is AmountParseResult.Error) return ParsedCommand.Error(amt.message)
        val sats = (amt as AmountParseResult.Ok).sats
        val target = tokens[2]
        val note = tokens.drop(3).joinToString(" ")
        val btc = satsToBtc(sats)

        if (target.startsWith("@")) {
          val aliasTarget = target.substring(1).trim()
          if (aliasTarget.isEmpty()) return ParsedCommand.Error("Specify a valid @alias")
          val resolved = resolvePeerPubFp(aliasTarget)
          return ParsedCommand.Commit(
            kind = "pay",
            text = "${formatSats(sats)} ($btc BTC) → @$aliasTarget",
            meta = buildJsonObject {
              put("sats", JsonPrimitive(sats))
              put("btc", JsonPrimitive(btc))
              put("asset", JsonPrimitive("BTC"))
              put("rail", JsonPrimitive("onchain"))
              put("to", JsonPrimitive("@$aliasTarget"))
              if (resolved != null) {
                put("toPubFp", JsonPrimitive(resolved.first))
                if (resolved.second != null) {
                  put("address", JsonPrimitive(resolved.second!!))
                }
              }
              if (note.isNotEmpty()) put("note", JsonPrimitive(note))
            },
          )
        }

        val targetLower = target.lowercase(Locale.US)
        if (targetLower.startsWith("lnbc") || targetLower.startsWith("lntb") ||
          targetLower.startsWith("lnsb") || targetLower.startsWith("lightning:")
        ) {
          return when (val ln = parseLightningInvoice(target)) {
            is LightningResult.Invalid -> ParsedCommand.Error(ln.reason)
            is LightningResult.Valid -> {
              if (ln.sats != null && ln.sats != sats) {
                ParsedCommand.Error("Invoice amount (${formatSats(ln.sats)}) does not match ${formatSats(sats)}")
              } else {
                ParsedCommand.Commit(
                  kind = "pay",
                  text = "${formatSats(sats)} ($btc BTC) → lightning",
                  meta = buildJsonObject {
                    put("sats", JsonPrimitive(sats))
                    put("btc", JsonPrimitive(btc))
                    put("asset", JsonPrimitive("BTC"))
                    put("rail", JsonPrimitive("lightning"))
                    put("invoice", JsonPrimitive(ln.invoice))
                    put("to", JsonPrimitive("lightning"))
                    if (note.isNotEmpty()) put("note", JsonPrimitive(note))
                  },
                )
              }
            }
          }
        }

        when (val addr = validateBtcAddress(target)) {
          is BtcAddressResult.Invalid -> ParsedCommand.Error(
            if (looksLikeAddressOrInvoice(target)) addr.reason
            else "Target must be @alias, mainnet bc1... address, or lnbc... invoice",
          )
          is BtcAddressResult.Valid -> ParsedCommand.Commit(
            kind = "pay",
            text = "${formatSats(sats)} ($btc BTC) → ${shortBtcAddress(addr.address)}",
            meta = buildJsonObject {
              put("sats", JsonPrimitive(sats))
              put("btc", JsonPrimitive(btc))
              put("asset", JsonPrimitive("BTC"))
              put("rail", JsonPrimitive("onchain"))
              put("address", JsonPrimitive(addr.address))
              put("addressType", JsonPrimitive(addr.type))
              put("to", JsonPrimitive(shortBtcAddress(addr.address)))
              if (note.isNotEmpty()) put("note", JsonPrimitive(note))
            },
          )
        }
      }

      "/split" -> {
        if (rest.isEmpty()) return ParsedCommand.OpenPaySheet("split")
        val tokens = rest.split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.size < 2) return ParsedCommand.Error("usage: /split <amount> <sats|btc> [bc1...] <note>")
        val amt = parseBtcUnitAmount(tokens[0], tokens[1])
        if (amt is AmountParseResult.Error) return ParsedCommand.Error(amt.message)
        val sats = (amt as AmountParseResult.Ok).sats
        var address: String? = null
        var noteStart = 2
        if (tokens.size > 2 && looksLikeAddressOrInvoice(tokens[2])) {
          when (val addr = validateBtcAddress(tokens[2])) {
            is BtcAddressResult.Invalid -> return ParsedCommand.Error(addr.reason)
            is BtcAddressResult.Valid -> {
              address = addr.address
              noteStart = 3
            }
          }
        }
        val note = tokens.drop(noteStart).joinToString(" ").ifEmpty { "Bitcoin group split" }
        ParsedCommand.Commit(
          kind = "split",
          text = note,
          meta = buildJsonObject {
            put("sats", JsonPrimitive(sats))
            put("btc", JsonPrimitive(satsToBtc(sats)))
            put("asset", JsonPrimitive("BTC"))
            if (address != null) put("address", JsonPrimitive(address))
          },
        )
      }

      "/wallet" -> {
        if (rest.isEmpty()) return ParsedCommand.OpenPaySheet("wallet")
        when (val addr = validateBtcAddress(rest)) {
          is BtcAddressResult.Invalid -> ParsedCommand.Error("Invalid Bitcoin mainnet address: ${addr.reason}")
          is BtcAddressResult.Valid -> ParsedCommand.Commit(
            kind = "wallet",
            text = addr.address,
            meta = buildJsonObject {
              put("address", JsonPrimitive(addr.address))
              put("type", JsonPrimitive(addr.type))
            },
          )
        }
      }

      "/verifytx" -> {
        val tokens = rest.split(Regex("\\s+")).filter { it.isNotEmpty() }
        when {
          tokens.size == 1 && isValidTxId(tokens[0]) ->
            ParsedCommand.VerifyTx(null, tokens[0].lowercase(Locale.US))
          tokens.size == 2 && isValidTxId(tokens[0]) && isValidTxId(tokens[1]) ->
            ParsedCommand.VerifyTx(null, tokens[0].lowercase(Locale.US), tokens[1].lowercase(Locale.US))
          tokens.size == 2 && Regex("^#?\\d+$").matches(tokens[0]) && isValidTxId(tokens[1]) ->
            ParsedCommand.VerifyTx(tokens[0].removePrefix("#").toInt(), tokens[1].lowercase(Locale.US))
          tokens.size == 3 && Regex("^#?\\d+$").matches(tokens[0]) && isValidTxId(tokens[1]) && isValidTxId(tokens[2]) ->
            ParsedCommand.VerifyTx(tokens[0].removePrefix("#").toInt(), tokens[1].lowercase(Locale.US), tokens[2].lowercase(Locale.US))
          else -> ParsedCommand.Error("usage: /verifytx [block#] <64-hex txid> [64-hex blockHash]")
        }
      }

      "/settle" -> {
        val h = if (rest.isEmpty()) null
        else if (Regex("^#?\\d+$").matches(rest)) rest.removePrefix("#").toInt()
        else return ParsedCommand.Error("usage: /settle [block#]")
        ParsedCommand.Settle(h)
      }

      "/poll" -> {
        val parts = rest.split("|").map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.size < 3) {
          ParsedCommand.Error("usage: /poll <question> | <option 1> | <option 2>")
        } else {
          val question = parts[0]
          val opts = parts.drop(1).take(5)
          ParsedCommand.Commit(
            kind = "poll",
            text = question,
            meta = buildJsonObject {
              put("options", buildJsonArray { opts.forEach { add(JsonPrimitive(it)) } })
            },
          )
        }
      }

      "/drop" -> {
        val tokens = rest.split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return ParsedCommand.Error("usage: /drop [30s|5m|1h] <message>")
        val maybeTtl = parseTtlSeconds(tokens[0])
        val ttl = maybeTtl ?: 30
        val body = if (maybeTtl != null) tokens.drop(1).joinToString(" ").trim() else rest
        if (body.isEmpty()) return ParsedCommand.Error("usage: /drop [30s|5m|1h] <message>")
        ParsedCommand.Commit(
          kind = "drop",
          text = body,
          ttl = ttl,
          meta = buildJsonObject { put("ttl", JsonPrimitive(ttl)) },
        )
      }

      "/vibe" -> {
        val vibe = rest.take(28).trim()
        if (vibe.isEmpty()) ParsedCommand.Error("usage: /vibe <status>")
        else ParsedCommand.Commit("vibe", vibe, meta = buildJsonObject { put("vibe", JsonPrimitive(vibe)) })
      }

      "/event" -> {
        val parts = rest.split("|").map { it.trim() }
        val title = parts.getOrNull(0).orEmpty()
        if (title.isEmpty()) ParsedCommand.Error("usage: /event <title> | <when> [| <spot>]")
        else {
          val whenText = parts.getOrNull(1)?.ifEmpty { null } ?: "tbd"
          val spot = parts.getOrNull(2)?.ifEmpty { null }
          ParsedCommand.Commit(
            kind = "event",
            text = title,
            meta = buildJsonObject {
              put("when", JsonPrimitive(whenText))
              if (spot != null) put("spot", JsonPrimitive(spot))
            },
          )
        }
      }

      "/code" -> {
        val pipe = rest.indexOf('|')
        if (pipe == -1) ParsedCommand.Error("usage: /code <lang> | <code>")
        else {
          val lang = rest.substring(0, pipe).trim().ifEmpty { "txt" }
          val code = rest.substring(pipe + 1).trim()
          if (code.isEmpty()) ParsedCommand.Error("usage: /code <lang> | <code>")
          else ParsedCommand.Commit("code", code, meta = buildJsonObject { put("lang", JsonPrimitive(lang)) })
        }
      }

      "/location" -> {
        val exact = Regex("(?:^|\\s)--exact(?:\\s|$)", RegexOption.IGNORE_CASE).containsMatchIn(rest)
        val note = rest.replace(Regex("(?:^|\\s)--exact(?=\\s|$)", RegexOption.IGNORE_CASE), "").trim()
        ParsedCommand.Commit(
          kind = "location",
          text = note.ifEmpty { if (exact) "exact pin" else "fuzzy area pin" },
          meta = buildJsonObject { put("exact", JsonPrimitive(exact)) },
        )
      }

      "/paniccall" -> {
        val geo = Regex("(?:^|\\s)--geo(?:\\s|$)", RegexOption.IGNORE_CASE).containsMatchIn(rest)
        val msg = rest.replace(Regex("(?:^|\\s)--geo(?=\\s|$)", RegexOption.IGNORE_CASE), "").trim()
        ParsedCommand.Commit(
          kind = "panic",
          text = msg.ifEmpty { "requesting immediate assistance" },
          meta = buildJsonObject { put("geo", JsonPrimitive(geo)) },
        )
      }

      "/verify", "/verifypeer", "/revoke", "/invite", "/rekey", "/ttl", "/tor", "/lock", "/nuke", "/nick", "/who", "/clear", "/help" ->
        ParsedCommand.Local(head, rest)

      else -> ParsedCommand.Error("unknown command $head — try /help")
    }
  }
}
