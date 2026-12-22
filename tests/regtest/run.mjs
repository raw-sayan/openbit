/**
 * Real Bitcoin Core (-regtest) integration verification script.
 * Skips cleanly (exit 0) when bitcoind is not installed.
 *
 * Usage:
 *   node tests/regtest/run.mjs
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { SETTLEMENT_STATES, verifyTxOnMempool } from "../../bin/terminal-pay.mjs";

function findBitcoind() {
  if (process.env.BITCOIND_BIN && fs.existsSync(process.env.BITCOIND_BIN)) {
    return process.env.BITCOIND_BIN;
  }
  const probe = spawnSync("bitcoind", ["--version"], { stdio: "ignore" });
  if (probe.status === 0) return "bitcoind";
  return null;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on("error", reject);
  });
}

async function rpcCall(rpcUrl, rpcAuth, method, params = [], wallet = "") {
  const targetUrl = wallet ? `${rpcUrl}/wallet/${encodeURIComponent(wallet)}` : rpcUrl;
  const res = await fetch(targetUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Basic ${Buffer.from(rpcAuth, "utf8").toString("base64")}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: method, method, params }),
    signal: AbortSignal.timeout(30_000),
  });
  const txt = await res.text();
  let json;
  try {
    json = JSON.parse(txt);
  } catch {
    throw new Error(`RPC ${method} HTTP ${res.status}: ${txt}`);
  }
  if (json.error) {
    throw new Error(`RPC ${method} failed (${json.error.code}): ${json.error.message}`);
  }
  return json.result;
}

async function startRegtestNode({ bitcoindBin, txindex = true }) {
  const datadir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-regtest-"));
  const p2pPort = await getFreePort();
  const rpcPort = await getFreePort();
  const rpcUser = "openbitrpc";
  const rpcPass = "openbitsecret42";
  const rpcUrl = `http://127.0.0.1:${rpcPort}`;
  const rpcAuth = `${rpcUser}:${rpcPass}`;

  const args = [
    "-regtest",
    `-datadir=${datadir}`,
    `-port=${p2pPort}`,
    `-rpcport=${rpcPort}`,
    "-rpcbind=127.0.0.1",
    "-rpcallowip=127.0.0.1",
    `-rpcuser=${rpcUser}`,
    `-rpcpassword=${rpcPass}`,
    `-txindex=${txindex ? 1 : 0}`,
    "-server=1",
    "-listen=0",
    "-fallbackfee=0.0002",
    "-minrelaytxfee=0.00001",
    "-acceptnonstdtxn=1",
    "-dbcache=64",
    "-printtoconsole=0",
  ];

  const proc = spawn(bitcoindBin, args, { stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr += d.toString("utf8")));

  const rpc = (method, params = [], wallet = "") =>
    rpcCall(rpcUrl, rpcAuth, method, params, wallet);

  const stop = async () => {
    try {
      await rpc("stop");
    } catch {
      try {
        proc.kill("SIGTERM");
      } catch {
        /* ignore */
      }
    }
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try {
          proc.kill("SIGKILL");
        } catch {
          /* ignore */
        }
        resolve();
      }, 8000);
      proc.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
    fs.rmSync(datadir, { recursive: true, force: true });
  };

  // Wait for RPC ready (also wait for -txindex to sync on regtest genesis if enabled)
  const deadline = Date.now() + 25_000;
  let lastErr = null;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      await stop();
      throw new Error(`bitcoind exited early (${proc.exitCode}): ${stderr}`);
    }
    try {
      await rpc("getblockchaininfo");
      if (txindex) {
        const idx = await rpc("getindexinfo");
        if (!idx?.txindex?.synced) {
          await new Promise((r) => setTimeout(r, 150));
          continue;
        }
      }
      lastErr = null;
      break;
    } catch (err) {
      lastErr = err;
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  if (lastErr) {
    await stop();
    throw new Error(`Timed out waiting for bitcoind RPC (${lastErr.message}): ${stderr}`);
  }

  return { rpcUrl, rpcAuth, rpc, stop };
}

async function main() {
  const bitcoindBin = findBitcoind();
  if (!bitcoindBin) {
    console.log("SKIPPED: bitcoind not found on PATH or BITCOIND_BIN");
    process.exit(0);
  }

  console.log(`Using bitcoind: ${bitcoindBin}`);
  const nodeWithIdx = await startRegtestNode({ bitcoindBin, txindex: true });
  let nodeNoIdx = null;

  try {
    await nodeWithIdx.rpc("createwallet", ["testw"]);
    const minerAddr = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    await nodeWithIdx.rpc("generatetoaddress", [105, minerAddr], "testw");

    const addrA = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    const addrB = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    assert.ok(addrA.startsWith("bcrt1"), `Expected regtest bcrt1 address, got ${addrA}`);

    const baseOpts = {
      address: addrA,
      minSats: 100_000,
      btcRpcUrl: nodeWithIdx.rpcUrl,
      btcRpcAuth: nodeWithIdx.rpcAuth,
      allowRegtestAddress: true,
    };

    // 1. Unconfirmed tx -> MEMPOOL_SEEN
    const txid1 = await nodeWithIdx.rpc("sendtoaddress", [addrA, 0.001], "testw");
    const r0 = await verifyTxOnMempool({ ...baseOpts, txid: txid1, minConfirmations: 1 }, fetch);
    assert.equal(r0.state, SETTLEMENT_STATES.MEMPOOL_SEEN);
    assert.equal(r0.confirmed, false);
    assert.equal(r0.confirmations, 0);
    assert.equal(r0.paidSats, 100_000);
    console.log("PASS 1/9: Unconfirmed tx -> MEMPOOL_SEEN (0 conf)");

    // 2. 1 confirmation with --min-conf 1 -> CONFIRMED
    await nodeWithIdx.rpc("generatetoaddress", [1, minerAddr], "testw");
    const r1 = await verifyTxOnMempool({ ...baseOpts, txid: txid1, minConfirmations: 1 }, fetch);
    assert.equal(r1.state, SETTLEMENT_STATES.CONFIRMED);
    assert.equal(r1.confirmed, true);
    assert.equal(r1.confirmations, 1);
    console.log("PASS 2/9: 1 confirmation (--min-conf 1) -> CONFIRMED");

    // 3. --min-conf 6 stays CONFIRMING until 6, then FINAL
    await nodeWithIdx.rpc("generatetoaddress", [3, minerAddr], "testw");
    const r4 = await verifyTxOnMempool({ ...baseOpts, txid: txid1, minConfirmations: 6 }, fetch);
    assert.equal(r4.state, SETTLEMENT_STATES.CONFIRMING);
    assert.equal(r4.confirmed, false);
    assert.equal(r4.confirmations, 4);

    await nodeWithIdx.rpc("generatetoaddress", [2, minerAddr], "testw");
    const r6 = await verifyTxOnMempool({ ...baseOpts, txid: txid1, minConfirmations: 6 }, fetch);
    assert.equal(r6.state, SETTLEMENT_STATES.FINAL);
    assert.equal(r6.confirmed, true);
    assert.equal(r6.confirmations, 6);
    console.log("PASS 3/9: --min-conf 6 stays CONFIRMING at 4 conf and becomes FINAL at 6");

    // 4. Underpayment -> INVALID
    const rUnder = await verifyTxOnMempool(
      { ...baseOpts, txid: txid1, minSats: 150_000, minConfirmations: 1 },
      fetch,
    );
    assert.equal(rUnder.exactMatch, false);
    assert.equal(rUnder.state, SETTLEMENT_STATES.INVALID);
    console.log("PASS 4/9: Underpayment -> INVALID");

    // 5. Wrong address -> INVALID
    const rWrongAddr = await verifyTxOnMempool(
      { ...baseOpts, txid: txid1, address: addrB, minSats: 100_000 },
      fetch,
    );
    assert.equal(rWrongAddr.paidSats, 0);
    assert.equal(rWrongAddr.exactMatch, false);
    assert.equal(rWrongAddr.state, SETTLEMENT_STATES.INVALID);
    console.log("PASS 5/9: Wrong address -> INVALID");

    // 6. Wrong RPC credentials -> UNVERIFIED (must preserve prior confirmation, never INVALID/REORGED)
    const rBadAuth = await verifyTxOnMempool(
      {
        ...baseOpts,
        txid: txid1,
        btcRpcAuth: "wrong:creds",
        previouslyConfirmed: true,
      },
      fetch,
    );
    assert.equal(rBadAuth.state, SETTLEMENT_STATES.UNVERIFIED);
    console.log("PASS 6/9: Wrong RPC credentials -> UNVERIFIED");

    // 7. Node without -txindex -> UNVERIFIED without blockHash, CONFIRMED when blockHash supplied
    nodeNoIdx = await startRegtestNode({ bitcoindBin, txindex: false });
    await nodeNoIdx.rpc("createwallet", ["noidxw"]);
    const minerNoIdx = await nodeNoIdx.rpc("getnewaddress", ["", "bech32"], "noidxw");
    await nodeNoIdx.rpc("generatetoaddress", [102, minerNoIdx], "noidxw");
    const addrNoIdx = await nodeNoIdx.rpc("getnewaddress", ["", "bech32"], "noidxw");
    const txNoIdx = await nodeNoIdx.rpc("sendtoaddress", [addrNoIdx, 0.001], "noidxw");
    const minedHashes = await nodeNoIdx.rpc("generatetoaddress", [1, minerNoIdx], "noidxw");
    const bhNoIdx = minedHashes[0];

    const rNoIdxMissingBh = await verifyTxOnMempool(
      {
        txid: txNoIdx,
        address: addrNoIdx,
        minSats: 100_000,
        minConfirmations: 1,
        previouslyConfirmed: true,
        btcRpcUrl: nodeNoIdx.rpcUrl,
        btcRpcAuth: nodeNoIdx.rpcAuth,
        allowRegtestAddress: true,
      },
      fetch,
    );
    assert.equal(rNoIdxMissingBh.state, SETTLEMENT_STATES.UNVERIFIED);

    const rNoIdxWithBh = await verifyTxOnMempool(
      {
        txid: txNoIdx,
        address: addrNoIdx,
        minSats: 100_000,
        minConfirmations: 1,
        btcRpcUrl: nodeNoIdx.rpcUrl,
        btcRpcAuth: nodeNoIdx.rpcAuth,
        blockHash: bhNoIdx,
        allowRegtestAddress: true,
      },
      fetch,
    );
    assert.equal(rNoIdxWithBh.state, SETTLEMENT_STATES.CONFIRMED);
    assert.equal(rNoIdxWithBh.paidSats, 100_000);
    console.log(
      "PASS 7/9: -txindex=0 gives UNVERIFIED without blockHash & CONFIRMED with blockHash",
    );

    // 8. Real reorg via invalidateblock -> competing spend eviction -> REORGED
    const utxoAddr = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    await nodeWithIdx.rpc("sendtoaddress", [utxoAddr, 0.01], "testw");
    await nodeWithIdx.rpc("generatetoaddress", [1, minerAddr], "testw");
    const unspent = await nodeWithIdx.rpc("listunspent", [1, 999, [utxoAddr]], "testw");
    assert.equal(unspent.length, 1);
    const utxo = unspent[0];

    const reorgTarget = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    const rawTxA = await nodeWithIdx.rpc("createrawtransaction", [
      [{ txid: utxo.txid, vout: utxo.vout }],
      [{ [reorgTarget]: 0.005 }, { [minerAddr]: 0.0049 }],
    ]);
    const signedA = await nodeWithIdx.rpc("signrawtransactionwithwallet", [rawTxA], "testw");
    const txReorgId = await nodeWithIdx.rpc("sendrawtransaction", [signedA.hex]);
    const minedReorgBlock = (
      await nodeWithIdx.rpc("generatetoaddress", [1, minerAddr], "testw")
    )[0];

    const rPreReorg = await verifyTxOnMempool(
      {
        ...baseOpts,
        txid: txReorgId,
        address: reorgTarget,
        minSats: 500_000,
      },
      fetch,
    );
    assert.equal(rPreReorg.state, SETTLEMENT_STATES.CONFIRMED);

    // Invalidate that block, broadcast higher-fee conflicting spend, mine competing branch
    await nodeWithIdx.rpc("invalidateblock", [minedReorgBlock]);
    const conflictRaw = await nodeWithIdx.rpc("createrawtransaction", [
      [{ txid: utxo.txid, vout: utxo.vout }],
      [{ [addrB]: 0.005 }, { [minerAddr]: 0.0045 }],
    ]);
    const signedConflict = await nodeWithIdx.rpc(
      "signrawtransactionwithwallet",
      [conflictRaw],
      "testw",
    );
    await nodeWithIdx.rpc("sendrawtransaction", [signedConflict.hex]);
    await nodeWithIdx.rpc("generatetoaddress", [2, minerAddr], "testw");

    const rReorged = await verifyTxOnMempool(
      {
        ...baseOpts,
        txid: txReorgId,
        address: reorgTarget,
        minSats: 500_000,
        previouslyConfirmed: true,
      },
      fetch,
    );
    assert.equal(rReorged.state, SETTLEMENT_STATES.REORGED);
    console.log("PASS 8/9: Real invalidateblock + competing block -> REORGED");

    // 9. RBF replacement of unconfirmed tx -> original tx evicted (INVALID), replacement tx MEMPOOL_SEEN
    const addrC = await nodeWithIdx.rpc("getnewaddress", ["", "bech32"], "testw");
    const rawRbfInit = await nodeWithIdx.rpc("createrawtransaction", [[], [{ [addrC]: 0.0005 }]]);
    const fundedRbf = await nodeWithIdx.rpc(
      "fundrawtransaction",
      [rawRbfInit, { replaceable: true, fee_rate: 2 }],
      "testw",
    );
    const signedRbf = await nodeWithIdx.rpc(
      "signrawtransactionwithwallet",
      [fundedRbf.hex],
      "testw",
    );
    const txOrig = await nodeWithIdx.rpc("sendrawtransaction", [signedRbf.hex]);

    const rRbfBefore = await verifyTxOnMempool(
      { ...baseOpts, txid: txOrig, address: addrC, minSats: 50_000 },
      fetch,
    );
    assert.equal(rRbfBefore.state, SETTLEMENT_STATES.MEMPOOL_SEEN);

    const bumpRes = await nodeWithIdx.rpc("bumpfee", [txOrig, { fee_rate: 25 }], "testw");
    const txReplacement = bumpRes.txid;
    assert.notEqual(txReplacement, txOrig);

    const rOrigAfterBump = await verifyTxOnMempool(
      { ...baseOpts, txid: txOrig, address: addrC, minSats: 50_000 },
      fetch,
    );
    assert.equal(rOrigAfterBump.state, SETTLEMENT_STATES.INVALID);

    const rRepSeen = await verifyTxOnMempool(
      { ...baseOpts, txid: txReplacement, address: addrC, minSats: 50_000 },
      fetch,
    );
    assert.equal(rRepSeen.state, SETTLEMENT_STATES.MEMPOOL_SEEN);

    await nodeWithIdx.rpc("generatetoaddress", [1, minerAddr], "testw");
    const rRepConf = await verifyTxOnMempool(
      { ...baseOpts, txid: txReplacement, address: addrC, minSats: 50_000 },
      fetch,
    );
    assert.equal(rRepConf.state, SETTLEMENT_STATES.CONFIRMED);
    console.log(
      "PASS 9/9: RBF replacement evicts original tx (INVALID) and replacement reaches MEMPOOL_SEEN -> CONFIRMED",
    );

    console.log("ALL 9 REGTEST CHECKS PASSED");
  } finally {
    await nodeWithIdx.stop();
    if (nodeNoIdx) await nodeNoIdx.stop();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
