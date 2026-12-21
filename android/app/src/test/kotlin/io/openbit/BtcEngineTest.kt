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
  companion object {
    const val SIGNED_LN_250K = "lnbc2500u1p45n5sqpp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzsxqxzjvhqq3v03g537q3k5yx5g7xsz6l2arlsgal3ju6ptt29224u9phralr4jyddyp53xgq9xpd2kf5e5v23d7aqa5kfxpdkqt9pa9g2wxvr4flcpv8as62"
    const val SIGNED_LN_ZERO = "lnbc1p45n5sqpp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzsxqxzjvhqq8ru8z7ff2mdfc7x7f4ty7dxfpccary9xgn0ruw50nmw7a83n7y0xwl0pq04zastwddyu4w58s454xy0ce66n0tak53z5fnztnyvhd4cqvmeaeg"
    const val SIGNED_LN_EXPIRED = "lnbc2500u1pj48ugqpp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzsxqzpuh5rk9aylr2fknvcv33aanqqrpjnn4aqfstg05m9aww0vhwtq27rj0k7lwh6vqav64nxn4dk2n8uph3gudnz35uj3vgvras6mwzgc8vsqyld64g"
    const val SIGNED_LN_TESTNET = "lntb2500u1p45n5sqpp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzsxqxzjvhqqsjxpv07705zwgk20cn2422efat5uhvg3ucrn4pps8y8xytnyq4ehsff70rfkwfqn5rnf8wtc58putn4czgcc8adjewps7lxn3vhmgmcp8v6tvr"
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

    val lnRes = BtcEngine.parseLightningInvoice("lightning:$SIGNED_LN_250K", nowSec = 1800000100L)
    assertTrue(lnRes is LightningResult.Valid && lnRes.sats == 250_000L)

    val lnZeroRes = BtcEngine.parseLightningInvoice(SIGNED_LN_ZERO, nowSec = 1800000100L)
    assertTrue(lnZeroRes is LightningResult.Valid && lnZeroRes.sats == null)

    assertTrue(BtcEngine.parseLightningInvoice(SIGNED_LN_EXPIRED, nowSec = 1800000100L) is LightningResult.Invalid)
    assertTrue(BtcEngine.parseLightningInvoice(SIGNED_LN_TESTNET, nowSec = 1800000100L) is LightningResult.Invalid)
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
    // Peer-asserted verifiedOnChain: true is NEVER trusted without local verification
    assertEquals(false, folded.settlements[1L]?.get("fp_b")?.verifiedOnChain)
    assertEquals(true, folded.settlements[2L]?.get("fp_b")?.replayBlocked)
    assertEquals(false, folded.settlements[2L]?.get("fp_b")?.verifiedOnChain)
  }
}
