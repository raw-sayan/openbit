package io.openbit

import io.openbit.btc.AmountParseResult
import io.openbit.btc.BtcAddressResult
import io.openbit.btc.BtcEngine
import io.openbit.btc.LightningResult
import io.openbit.btc.ParsedCommand
import io.openbit.net.ProxyEndpoint
import io.openbit.net.Socks5HttpClient
import io.openbit.state.ChainEngine
import io.openbit.state.DecodedBlock
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BtcEngineTest {
  private fun makeBech32(hrp: String, words: IntArray): String {
    val charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    fun polymod(vals: IntArray): Int {
      var chk = 1
      for (v in vals) {
        val top = chk ushr 25
        chk = ((chk and 0x1ffffff) shl 5) xor v
        for (i in 0 until 5) if (((top ushr i) and 1) != 0) chk = chk xor gen[i]
      }
      return chk
    }
    val hrpExp = IntArray(hrp.length * 2 + 1)
    for (i in hrp.indices) hrpExp[i] = hrp[i].code ushr 5
    hrpExp[hrp.length] = 0
    for (i in hrp.indices) hrpExp[hrp.length + 1 + i] = hrp[i].code and 31
    val mod = polymod(hrpExp + words + IntArray(6)) xor 1
    val checksum = IntArray(6) { i -> (mod ushr (5 * (5 - i))) and 31 }
    val all = words + checksum
    return "${hrp}1${all.joinToString("") { charset[it].toString() }}"
  }

  @Test
  fun validatesMainnetBech32AndBlocksTestnetLegacy() {
    val p2wpkh = BtcEngine.validateBtcAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assertTrue(p2wpkh is BtcAddressResult.Valid && p2wpkh.type == "P2WPKH")

    val p2wsh = BtcEngine.validateBtcAddress("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3")
    assertTrue(p2wsh is BtcAddressResult.Valid && p2wsh.type == "P2WSH")

    val p2tr = BtcEngine.validateBtcAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
    assertTrue(p2tr is BtcAddressResult.Valid && p2tr.type == "P2TR")

    // Corrupted checksum, mixed case, testnet, regtest, legacy
    assertTrue(BtcEngine.validateBtcAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") is BtcAddressResult.Invalid)
    assertTrue(BtcEngine.validateBtcAddress("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") is BtcAddressResult.Invalid)
    assertTrue(BtcEngine.validateBtcAddress("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx") is BtcAddressResult.Invalid)
    assertTrue(BtcEngine.validateBtcAddress("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080") is BtcAddressResult.Invalid)
    assertTrue(BtcEngine.validateBtcAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") is BtcAddressResult.Invalid)
  }

  @Test
  fun satoshiMathBip21AndBolt11Parity() {
    assertEquals(25_000L, BtcEngine.btcToSats("0.00025"))
    assertEquals(100_000L, BtcEngine.btcToSats(".001"))
    assertEquals(1L, BtcEngine.btcToSats("0.00000001"))
    assertNull(BtcEngine.btcToSats("0.000000001"))
    assertNull(BtcEngine.btcToSats("0"))
    assertNull(BtcEngine.btcToSats("-1"))
    assertEquals("0.00025", BtcEngine.satsToBtc(25_000L))
    assertEquals("1", BtcEngine.satsToBtc(100_000_000L))

    assertEquals(AmountParseResult.Ok(10_000L), BtcEngine.parseInteractiveAmount("10k"))
    assertEquals(AmountParseResult.Ok(10_000L), BtcEngine.parseInteractiveAmount("10,000sats"))
    assertEquals(AmountParseResult.Ok(25_000L), BtcEngine.parseInteractiveAmount("0.00025 btc"))
    assertTrue(BtcEngine.parseInteractiveAmount("0.5 ETH") is AmountParseResult.Error)

    val uri = BtcEngine.buildBip21Uri(
      address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      sats = 25_000L,
      message = "coffee split",
    )
    assertEquals("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.00025&message=coffee%20split", uri)

    val ln250k = makeBech32("lnbc2500u", intArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
    val lnRes = BtcEngine.parseLightningInvoice("lightning:$ln250k")
    assertTrue(lnRes is LightningResult.Valid && lnRes.sats == 250_000L)

    val lnTestnet = makeBech32("lntb2500u", intArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
    assertTrue(BtcEngine.parseLightningInvoice(lnTestnet) is LightningResult.Invalid)
  }

  @Test
  fun slashCommandsMatchCliAndWebBehavior() {
    assertTrue(BtcEngine.parseCommand("/pay") is ParsedCommand.OpenPaySheet)
    assertTrue(BtcEngine.parseCommand("/pay 0.5 ETH @bob") is ParsedCommand.Error)
    assertTrue(BtcEngine.parseCommand("/wallet tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx") is ParsedCommand.Error)

    val pay = BtcEngine.parseCommand("/pay 25000 sats bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 coffee")
    assertTrue(pay is ParsedCommand.Commit)
    val c = pay as ParsedCommand.Commit
    assertEquals("pay", c.kind)
    assertEquals("25000", c.meta?.get("sats")?.jsonPrimitive?.content)
    assertEquals("coffee", c.meta?.get("note")?.jsonPrimitive?.content)

    val drop = BtcEngine.parseCommand("/drop 5m midnight code") as ParsedCommand.Commit
    assertEquals("drop", drop.kind)
    assertEquals(300, drop.ttl)
    assertEquals("midnight code", drop.text)

    val vtx = BtcEngine.parseCommand("/verifytx #3 ${"a".repeat(64)}")
    assertEquals(ParsedCommand.VerifyTx(3, "a".repeat(64)), vtx)

    assertEquals(ParsedCommand.Local("/ttl", "5m"), BtcEngine.parseCommand("/ttl 5m"))
  }

  @Test
  fun socks5RejectsCrlfHeaderInjection() {
    var threw = false
    try {
      Socks5HttpClient.requestViaSocks5(
        proxy = ProxyEndpoint("127.0.0.1", 9050),
        urlStr = "https://mempool.space/api/blocks/tip/height",
        method = "GET",
        headers = mapOf("X-Test" to "abc\r\nEvil: 1"),
        body = null,
      )
    } catch (e: IllegalArgumentException) {
      threw = true
    }
    assertTrue(threw)
  }

  @Test
  fun chainStateBlocksTxIdReplayAcrossPayments() {
    val tx = "b".repeat(64)
    val pay1 = DecodedBlock(
      id = "1",
      height = 1L,
      alias = "alice",
      pubFp = "fp_a",
      kind = "pay",
      text = "pay 1",
      meta = null,
      hash = "h1",
      prevHash = "h0",
      nonce = 1L,
      createdAt = "2026-01-01T00:00:00Z",
      mine = false,
      sigValid = true,
    )
    val pay2 = DecodedBlock(
      id = "2",
      height = 2L,
      alias = "alice",
      pubFp = "fp_a",
      kind = "pay",
      text = "pay 2",
      meta = null,
      hash = "h2",
      prevHash = "h1",
      nonce = 2L,
      createdAt = "2026-01-01T00:00:01Z",
      mine = false,
      sigValid = true,
    )
    val s1 = DecodedBlock(
      id = "3",
      height = 3L,
      alias = "bob",
      pubFp = "fp_b",
      kind = "settle",
      text = "verified",
      meta = buildJsonObject {
        put("target", JsonPrimitive(1))
        put("txid", JsonPrimitive(tx))
        put("verifiedOnChain", JsonPrimitive(true))
      },
      hash = "h3",
      prevHash = "h2",
      nonce = 3L,
      createdAt = "2026-01-01T00:00:02Z",
      mine = false,
      sigValid = true,
    )
    val s2 = DecodedBlock(
      id = "4",
      height = 4L,
      alias = "bob",
      pubFp = "fp_b",
      kind = "settle",
      text = "verified",
      meta = buildJsonObject {
        put("target", JsonPrimitive(2))
        put("txid", JsonPrimitive(tx))
        put("verifiedOnChain", JsonPrimitive(true))
      },
      hash = "h4",
      prevHash = "h3",
      nonce = 4L,
      createdAt = "2026-01-01T00:00:03Z",
      mine = false,
      sigValid = true,
    )
    val folded = ChainEngine.foldBlocks(listOf(pay1, pay2, s1, s2))
    assertEquals(false, folded.settlements[1L]?.get("fp_b")?.replayBlocked)
    assertEquals(true, folded.settlements[2L]?.get("fp_b")?.replayBlocked)
    assertEquals(false, folded.settlements[2L]?.get("fp_b")?.verifiedOnChain)
  }
}
