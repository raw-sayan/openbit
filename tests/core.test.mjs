import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as nodeCrypto from "node:crypto";
import { promisify } from "node:util";
import { argon2idAsync as nobleArgon2idAsync } from "@noble/hashes/argon2.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bech32 } from "@scure/base";
import {
  ARGON2_V4_PARAMS,
  DIAL_WORDS,
  MAX_TTL_SEC,
  canonicalEnvelopeV3,
  canonicalEnvelopeV4,
  canonicalPayloadV4,
  computeBlockIdV4,
  computeGateCredentials,
  computeGateId,
  createIdentity,
  createV4Invite,
  decryptLocalSecret,
  decryptMediaChunk,
  deriveArgon2id,
  deriveRoomBundle,
  dialCodeToPhrase,
  eciesUnwrapSeed,
  eciesWrapSeed,
  encodeV4Invite,
  encryptLocalSecret,
  encryptMediaChunk,
  ephemeralBlockAlias,
  epochAad,
  exportDurableIdentity,
  fromHex,
  generateHighEntropyRoomSecret,
  importDurableIdentity,
  makeAlias,
  mineGatePow,
  minePow,
  open,
  padPlaintext,
  parseV4Invite,
  randomPhrase,
  ratchetBundle,
  ratchetBundlePcs,
  resolveTarget,
  sanitizeTerminalText,
  seal,
  signEnvelope,
  toHex,
  unb64,
  verifyBlockHashV2,
  verifyEnvelope,
  verifyGatePow,
  verifyPayloadEnvelope,
  wipeBundle,
  wipeIdentity,
} from "../bin/crypto.mjs";
import { createDagLedger, sortDagNodes } from "../bin/dag.mjs";
import {
  clearNwcVault,
  decryptNip04,
  decryptNip44,
  encryptNip04,
  encryptNip44,
  getNwcBalance,
  getPublicKeyHex,
  loadNwcVault,
  nwcRpc,
  openDesktopWalletUri,
  parseNwcUri,
  payNwcInvoice,
  saveNwcVault,
  signNostrEvent,
  signSchnorr,
  verifyNostrEvent,
  verifyNwcPreimageHash,
  verifySchnorr,
  wipeNwcConfig,
} from "../bin/nwc.mjs";
import {
  DEFAULT_ESPLORA_MIRRORS,
  DEFAULT_PRICE_FEEDS,
  SETTLEMENT_STATES,
  addressToElectrumScripthash,
  applyBlockToLedgerState,
  btcToSats,
  buildBip21Uri,
  computePeerSafetyNumber,
  createSplitSnapshot,
  createTerminalLedgerState,
  fetchBtcPriceUsd,
  getBlockExpectedSats,
  getBlockTargetKeyStatus,
  getBlockWalletUri,
  isPeerVerified,
  parseElectrumUrl,
  parseInteractiveAmount,
  parseLightningInvoice,
  parseSatsInput,
  parseTerminalCryptoCommand,
  recordLocalSettlementVerification,
  resetBtcPriceCache,
  resolveTargetAddressForBlock,
  satsToBtc,
  selectRandomizedMirrors,
  splitAddressEdges,
  validateBtcAddress,
  validateEsploraUrl,
  validateLightningBlockAmount,
  verifyPeerFingerprint,
  verifyTxOnMempool,
} from "../bin/terminal-pay.mjs";
import {
  BLE_DEFAULT_MAX_HOPS,
  BLE_MAX_FRAME_BYTES,
  chunkBlePacket,
  createBleGossipMesh,
  decodeBleChunk,
  deriveBleServiceUuid,
  prepareBleRelayFrame,
} from "../bin/ble-mesh.mjs";
import {
  DEFAULT_NOSTR_FANOUT,
  DEFAULT_NOSTR_RELAYS,
  computeInnerPayloadHash,
  createEphemeralNostrEvent,
  createNostrMeshTransport,
  deriveNostrBlindedTag,
  getSubscriptionDayTags,
  loadNostrRelayPool,
  parseNostrWrappedBlock,
} from "../bin/nostr-transport.mjs";
import {
  TOR_EXPERT_BUNDLE_TARGETS,
  buildTorBridgeArgs,
  createCliTransport,
  createSocksFetch,
  detectTorProxy,
  extractTarGzSafely,
  findLocalTorBinary,
  installManagedTorBinary,
  isLoopbackEndpoint,
  parseProxyUrl,
  probeSocks5Port,
  resolveTorTransport,
  torControlAddOnion,
  torControlDelOnion,
  validateRelayEndpointUrl,
  validateTorBridgeLine,
} from "../bin/transport.mjs";
import zlib from "node:zlib";
import { WebSocketServer } from "ws";
import { createBlindRelay } from "../relay/server.mjs";

const { createHash, randomBytes } = nodeCrypto;

async function withIsolatedCliEnv(fn) {
  const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-test-cfg-"));
  const env = {
    ...process.env,
    OPENBIT_CONFIG_DIR: cfgDir,
    OPENBIT_PROXY: "",
    BITCHAIN_PROXY: "",
    OPENBIT_RELAY: "",
    BITCHAIN_RELAY: "",
  };
  try {
    return await fn(env);
  } finally {
    fs.rmSync(cfgDir, { recursive: true, force: true });
  }
}

function makeSignedBolt11(
  hrp,
  {
    ts = Math.floor(Date.now() / 1000),
    preimageHex = "ab".repeat(32),
    expiry = 3600,
    privHex = "0000000000000000000000000000000000000000000000000000000000000003",
    payeePub33Hex = "",
  } = {},
) {
  const toWords = (n, len) =>
    Array.from({ length: len }, (_, i) => (n >>> (5 * (len - 1 - i))) & 31);
  const tsWords = toWords(ts, 7);
  const ph = createHash("sha256").update(Buffer.from(preimageHex, "hex")).digest();
  const phWords = bech32.toWords(ph);
  const tags = [1, ...toWords(phWords.length, 2), ...phWords];
  if (expiry !== undefined) {
    const expWords = [];
    let v = expiry;
    do {
      expWords.unshift(v & 31);
      v >>>= 5;
    } while (v > 0);
    tags.push(6, ...toWords(expWords.length, 2), ...expWords);
  }
  if (payeePub33Hex) {
    const nWords = bech32.toWords(Buffer.from(payeePub33Hex, "hex"));
    tags.push(19, ...toWords(nWords.length, 2), ...nWords);
  }
  const bodyWords = [...tsWords, ...tags];
  const padBytes = [];
  let acc = 0;
  let bits = 0;
  for (const w of bodyWords) {
    acc = (acc << 5) | w;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      padBytes.push((acc >>> bits) & 255);
    }
  }
  if (bits > 0) padBytes.push((acc << (8 - bits)) & 255);
  const sighash = createHash("sha256")
    .update(Buffer.concat([Buffer.from(hrp, "ascii"), Buffer.from(padBytes)]))
    .digest();
  const priv = Buffer.from(privHex, "hex");
  const recSig = secp256k1.sign(sighash, priv, { prehash: false, format: "recovered" });
  const boltSig = Buffer.concat([Buffer.from(recSig.subarray(1)), Buffer.from([recSig[0]])]);
  return bech32.encode(hrp, [...bodyWords, ...bech32.toWords(boltSig)], 2048);
}

test("deriveRoomBundle separates v2 auth fingerprint and PIN isolates keys", async () => {
  const b1 = await deriveRoomBundle("amber beacon cipher drift");
  const b2 = await deriveRoomBundle("amber beacon cipher drift");
  const bPin = await deriveRoomBundle("amber beacon cipher drift", { pin: "9944" });
  const bV1 = await deriveRoomBundle("amber beacon cipher drift", { version: "v1" });

  assert.equal(b1.fingerprint.length, 64);
  assert.equal(b1.fingerprint, b2.fingerprint);
  assert.notEqual(b1.fingerprint, bPin.fingerprint);
  assert.notEqual(b1.fingerprint, bV1.fingerprint);

  const sealed = await seal(b1.aesKey, { t: "hello" }, b1.fingerprint);
  assert.deepEqual(await open(b2.aesKey, sealed.ciphertext, sealed.iv, b2.fingerprint), {
    t: "hello",
  });
  assert.equal(await open(b2.aesKey, sealed.ciphertext, sealed.iv, bPin.fingerprint), null);
  assert.equal(await open(bPin.aesKey, sealed.ciphertext, sealed.iv, b1.fingerprint), null);
});

test("ECDSA P-256 identity signs, rejects tampering, and PoW mines 00-prefix", async () => {
  const id = await createIdentity();
  const seq = "seq001";
  const pow = await minePow(seq);
  assert.ok(pow.hash.startsWith("00"));

  const canonical = JSON.stringify(["msg", "kazo42", "on my way", seq, id.pubFp, null]);
  const sig = await signEnvelope(id.signKey, canonical);
  assert.equal(await verifyEnvelope(id.pub, sig, canonical), true);

  const tampered = JSON.stringify(["msg", "evil99", "on my way", seq, id.pubFp, null]);
  assert.equal(await verifyEnvelope(id.pub, sig, tampered), false);
});

test("dialCodeToPhrase, resolveTarget, and randomPhrase work deterministically", async () => {
  const r = randomPhrase();
  const rWords = r.split(" ");
  assert.ok(rWords.length >= 24);
  assert.ok(rWords.every((w) => DIAL_WORDS.includes(w)));
  assert.match(makeAlias(), /^[a-z]{4,6}\d{2}$/);

  const d1 = await dialCodeToPhrase("4829");
  const d2 = await dialCodeToPhrase("4829");
  const dSalted = await dialCodeToPhrase("4829", "secret-salt");
  assert.equal(d1.phrase, d2.phrase);
  assert.equal(d1.phrase.split(" ").length, 4);
  assert.notEqual(d1.phrase, dSalted.phrase);

  const resolved = await resolveTarget("4829");
  assert.equal(resolved.fromDial, "4829");
  assert.equal(resolved.label, "dial-4829");
});

test("fixed-bucket ciphertext padding and unlinkable per-block p_alias preserve PayloadV2", async () => {
  const bundle = await deriveRoomBundle("amber beacon cipher drift");

  const shortSealed = await seal(bundle.aesKey, { v: 2, t: "hi" }, bundle.fingerprint);
  const mediumMsgSealed = await seal(
    bundle.aesKey,
    { v: 2, t: "x".repeat(600) },
    bundle.fingerprint,
  );
  assert.equal(unb64(shortSealed.ciphertext).length, 1024 + 16);
  assert.equal(unb64(mediumMsgSealed.ciphertext).length, 1024 + 16);
  assert.equal(shortSealed.ciphertext.length, mediumMsgSealed.ciphertext.length);

  const midBucket = await seal(bundle.aesKey, { v: 2, t: "x".repeat(1200) }, bundle.fingerprint);
  assert.equal(unb64(midBucket.ciphertext).length, 4096 + 16);

  const largeBucket = await seal(bundle.aesKey, { v: 2, t: "x".repeat(5000) }, bundle.fingerprint);
  assert.equal(unb64(largeBucket.ciphertext).length, 14400 + 16);
  assert.equal(largeBucket.ciphertext.length, 19224);

  const overBucket = await seal(bundle.aesKey, { v: 2, t: "x".repeat(15000) }, bundle.fingerprint);
  assert.equal(unb64(overBucket.ciphertext).length, 28800 + 16);

  assert.deepEqual(
    await open(bundle.aesKey, shortSealed.ciphertext, shortSealed.iv, bundle.fingerprint),
    { v: 2, t: "hi" },
  );
  assert.equal(padPlaintext(new Uint8Array(new ArrayBuffer(1024))).length, 1024);

  const aliases = Array.from({ length: 20 }, () => ephemeralBlockAlias());
  for (const a of aliases) assert.match(a, /^nd_[0-9a-f]{14}$/);
  assert.equal(new Set(aliases).size, 20);
});

test("epoch-key rotation isolates keys across epochs and rejects large jumps", async () => {
  const e0Bundle = await deriveRoomBundle("amber beacon cipher drift");
  const e1Bundle = await ratchetBundle(e0Bundle, 1, "deadbeef01020304");
  assert.equal(e1Bundle.epoch, 1);

  const s0 = await seal(e0Bundle.aesKey, { v: 2, t: "epoch 0" }, epochAad(e0Bundle));
  const s1 = await seal(e1Bundle.aesKey, { v: 2, t: "epoch 1" }, epochAad(e1Bundle));

  assert.equal(await open(e0Bundle.aesKey, s1.ciphertext, s1.iv, epochAad(e0Bundle)), null);
  assert.equal(await open(e1Bundle.aesKey, s0.ciphertext, s0.iv, epochAad(e1Bundle)), null);
  assert.deepEqual(await open(e1Bundle.aesKey, s1.ciphertext, s1.iv, epochAad(e1Bundle)), {
    v: 2,
    t: "epoch 1",
  });

  await assert.rejects(() => ratchetBundle(e1Bundle, 100, "hugejump"));
});

test("Bitcoin Bech32/Bech32m validation, satoshi math, BIP-21, and BOLT-11", () => {
  const p2wpkh = validateBtcAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(p2wpkh.valid, true);
  assert.equal(p2wpkh.type, "P2WPKH");

  const p2wsh = validateBtcAddress(
    "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
  );
  assert.equal(p2wsh.valid, true);
  assert.equal(p2wsh.type, "P2WSH");

  const p2tr = validateBtcAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  assert.equal(p2tr.valid, true);
  assert.equal(p2tr.type, "P2TR");

  assert.equal(validateBtcAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").valid, false);
  assert.equal(validateBtcAddress("Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").valid, false);
  assert.equal(validateBtcAddress("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").valid, false);
  assert.equal(validateBtcAddress("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").valid, false);
  assert.equal(validateBtcAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").valid, false);

  assert.equal(btcToSats("0.00025"), 25_000);
  assert.equal(btcToSats(".001"), 100_000);
  assert.equal(btcToSats("."), null);
  assert.equal(btcToSats("0.00000001"), 1);
  assert.equal(btcToSats("0.000000001"), null);
  assert.equal(btcToSats("0"), null);
  assert.equal(btcToSats("-0.01"), null);
  assert.equal(parseSatsInput("25000"), 25_000);
  assert.equal(parseSatsInput("12.5"), null);
  assert.equal(satsToBtc(25_000), "0.00025");
  assert.equal(satsToBtc(100_000_000), "1");

  const edges = splitAddressEdges("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(edges.prefix, "bc1qw508");
  assert.equal(edges.suffix, "v8f3t4");

  const uri = buildBip21Uri({
    address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    sats: 25_000,
    message: "coffee split",
  });
  assert.equal(
    uri,
    "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.00025&message=coffee%20split",
  );
  assert.throws(() =>
    buildBip21Uri({ address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", sats: 1000 }),
  );

  const ln250k = makeSignedBolt11("lnbc2500u");
  const parsedLn = parseLightningInvoice(`lightning:${ln250k}`);
  assert.equal(parsedLn.valid, true);
  assert.equal(parsedLn.sats, 250_000);
  assert.equal(parsedLn.paymentHash.length, 64);

  const lnZero = makeSignedBolt11("lnbc");
  const parsedZero = parseLightningInvoice(lnZero);
  assert.equal(parsedZero.valid, true);
  assert.equal(parsedZero.sats, null);

  const lnTestnet = makeSignedBolt11("lntb2500u");
  assert.equal(parseLightningInvoice(lnTestnet).valid, false);
  const lnSignet = makeSignedBolt11("lnsb2500u");
  assert.equal(parseLightningInvoice(lnSignet).valid, false);
});

test("terminal /pay UI helpers: commands, interactive amounts, anti-address-swap, BIP-21 QR, replay & mempool verify", async () => {
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const addr2 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
  const ln250k = makeSignedBolt11("lnbc2500u");
  const lnZero = makeSignedBolt11("lnbc");
  const lnTestnet = makeSignedBolt11("lntb2500u");
  const txid1 = "c".repeat(64);
  const txid2 = "d".repeat(64);

  assert.deepEqual(parseTerminalCryptoCommand("/pay"), { type: "open_pay_ui", initialTab: "send" });
  assert.deepEqual(parseTerminalCryptoCommand("/split"), {
    type: "open_pay_ui",
    initialTab: "split",
  });
  assert.deepEqual(parseTerminalCryptoCommand("/wallet"), {
    type: "open_pay_ui",
    initialTab: "wallet",
  });

  assert.deepEqual(parseInteractiveAmount("10000"), { sats: 10_000 });
  assert.deepEqual(parseInteractiveAmount("10k"), { sats: 10_000 });
  assert.deepEqual(parseInteractiveAmount("10k sats"), { sats: 10_000 });
  assert.deepEqual(parseInteractiveAmount("10,000sats"), { sats: 10_000 });
  assert.deepEqual(parseInteractiveAmount("25000 sats"), { sats: 25_000 });
  assert.deepEqual(parseInteractiveAmount("0.00025 btc"), { sats: 25_000 });
  assert.ok("error" in parseInteractiveAmount("0.5 ETH"));
  assert.ok("error" in parseInteractiveAmount("0"));
  assert.ok("error" in parseInteractiveAmount("0.000000001"));

  const state = createTerminalLedgerState();
  const now = new Date().toISOString();

  const w1 = applyBlockToLedgerState(state, {
    height: 1,
    alias: "alice",
    pubFp: "aaaa1111",
    kind: "wallet",
    text: addr1,
    meta: { address: addr1, type: "P2WPKH" },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  assert.equal(w1.keyCompromised, false);
  assert.equal(state.wallets.get("aaaa1111")?.address, addr1);

  const cmdToAlice = parseTerminalCryptoCommand("/pay 25000 sats @alice lunch", state);
  assert.equal(cmdToAlice?.type, "commit");
  assert.equal(cmdToAlice?.meta?.toPubFp, "aaaa1111");
  assert.equal(cmdToAlice?.meta?.address, addr1);

  const wForged = applyBlockToLedgerState(state, {
    height: 2,
    alias: "Alice",
    pubFp: "evil9999",
    kind: "wallet",
    text: addr2,
    meta: { address: addr2, type: "P2TR" },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  assert.equal(wForged.aliasConflict, true);
  assert.equal(wForged.keyCompromised, true);
  assert.equal(state.wallets.has("evil9999"), false);

  assert.equal(parseTerminalCryptoCommand("/pay 25000 sats @alice", state)?.type, "error");

  const lnDirect = parseTerminalCryptoCommand(`/pay ${ln250k} espresso`, state);
  assert.equal(lnDirect?.type, "commit");
  assert.equal(lnDirect?.meta?.rail, "lightning");
  assert.equal(lnDirect?.meta?.sats, 250_000);
  assert.equal(parseTerminalCryptoCommand(`/pay ${lnZero}`, state)?.type, "error");
  assert.equal(parseTerminalCryptoCommand(`/pay 5000 sats ${lnZero}`, state)?.type, "commit");
  assert.equal(parseTerminalCryptoCommand(`/pay 5000 sats ${ln250k}`, state)?.type, "error");
  assert.equal(parseTerminalCryptoCommand(`/pay ${lnTestnet}`, state)?.type, "error");
  assert.equal(parseTerminalCryptoCommand("/pay 10 SOL @bob", state)?.type, "error");
  assert.equal(
    parseTerminalCryptoCommand("/wallet tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", state)?.type,
    "error",
  );

  applyBlockToLedgerState(state, {
    height: 3,
    alias: "bob",
    pubFp: "bbbb2222",
    kind: "pay",
    text: "25,000 sats (0.00025 BTC) → @alice",
    meta: {
      sats: 25_000,
      asset: "BTC",
      rail: "onchain",
      to: "@alice",
      toPubFp: "aaaa1111",
      note: "tea",
    },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  const payBlock = state.payBlocks.get(3);
  assert.ok(payBlock);
  assert.equal(resolveTargetAddressForBlock(state, payBlock).address, addr1);
  assert.equal(getBlockWalletUri(state, payBlock), `bitcoin:${addr1}?amount=0.00025&message=tea`);

  applyBlockToLedgerState(state, {
    height: 4,
    alias: "bob",
    pubFp: "bbbb2222",
    kind: "pay",
    text: "forged pay",
    meta: { sats: 25_000, asset: "BTC", rail: "onchain", address: addr2 },
    createdAt: now,
    sigValid: false,
    shredded: false,
  });
  assert.equal(getBlockWalletUri(state, state.payBlocks.get(4)), null);

  applyBlockToLedgerState(state, {
    height: 5,
    alias: "alice",
    pubFp: "aaaa1111",
    kind: "split",
    text: "dinner",
    meta: { sats: 40_000, asset: "BTC" },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  assert.equal(getBlockExpectedSats(state, state.payBlocks.get(5)), 13_334);

  applyBlockToLedgerState(state, {
    height: 20,
    alias: "dave",
    pubFp: "dddd4444",
    kind: "msg",
    text: "hi",
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  const cmdToDave = parseTerminalCryptoCommand("/pay 5000 sats @dave", state);
  assert.equal(cmdToDave?.type, "commit");
  assert.equal(cmdToDave?.meta?.toPubFp, "dddd4444");

  const s1 = applyBlockToLedgerState(state, {
    height: 6,
    alias: "bob",
    pubFp: "bbbb2222",
    kind: "settle",
    text: "verified",
    meta: { target: 3, txid: txid1, verifiedOnChain: true, paidSats: 25_000, confirmations: 1 },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  // Untrusted peer claims of verifiedOnChain: true must NEVER be trusted without local verification
  assert.equal(s1.settlement?.verifiedOnChain, false);
  assert.equal(s1.settlement?.state, SETTLEMENT_STATES.CLAIMED_UNVERIFIED);

  const sReplay = applyBlockToLedgerState(state, {
    height: 7,
    alias: "bob",
    pubFp: "bbbb2222",
    kind: "settle",
    text: "replay",
    meta: { target: 5, txid: txid1, verifiedOnChain: true, paidSats: 13_334, confirmations: 1 },
    createdAt: now,
    sigValid: true,
    shredded: false,
  });
  assert.equal(sReplay.settlement?.replayBlocked, true);
  assert.equal(sReplay.settlement?.verifiedOnChain, false);
  assert.equal(sReplay.settlement?.state, SETTLEMENT_STATES.REPLAY_BLOCKED);

  assert.deepEqual(parseTerminalCryptoCommand("/qr 3", state), { type: "qr", height: 3 });
  assert.deepEqual(parseTerminalCryptoCommand(`/verifytx #3 ${txid2}`, state), {
    type: "verifytx",
    height: 3,
    txid: txid2,
  });
  assert.deepEqual(parseTerminalCryptoCommand("/settle 3", state), { type: "settle", height: 3 });

  const mockFetch = async (input) => {
    const u = String(input);
    if (u.endsWith(`/api/tx/${txid2}`)) {
      return new Response(
        JSON.stringify({
          txid: txid2,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: true, block_height: 870_000 },
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/api/blocks/tip/height")) return new Response("870001", { status: 200 });
    return new Response("Not found", { status: 404 });
  };
  const vOk = await verifyTxOnMempool({ txid: txid2, address: addr1, minSats: 25_000 }, mockFetch);
  assert.equal(vOk.ok, true);
  assert.equal(vOk.exactMatch, true);
  assert.equal(vOk.confirmations, 2);

  const vShort = await verifyTxOnMempool(
    { txid: txid2, address: addr1, minSats: 50_000 },
    mockFetch,
  );
  assert.equal(vShort.ok, true);
  assert.equal(vShort.exactMatch, false);

  const vMissing = await verifyTxOnMempool(
    { txid: "e".repeat(64), address: addr1, minSats: 1000 },
    mockFetch,
  );
  assert.equal(vMissing.ok, false);
  assert.equal(vMissing.found, false);
});

test("zero-dependency blind relay handles rooms, blocks, verification, and TTL shredding", async () => {
  const relay = createBlindRelay({ dataFile: null });
  const fp = "a".repeat(64);
  const joinPow = mineGatePow("join_room", fp);
  assert.throws(() => relay.joinRoom({ p_code_hash: "not-hex", p_label: "x" }));
  assert.throws(() => relay.joinRoom({ p_code_hash: fp, p_label: "stealth-ops" }));

  const joined = relay.joinRoom({
    p_code_hash: fp,
    p_label: "stealth-ops",
    p_pow_ts: joinPow.ts,
    p_pow_nonce: joinPow.nonce,
  });
  assert.equal(joined[0]?.label, "sealed");
  assert.equal(joined[0]?.height, 0);

  relay.commitBlock({
    p_code_hash: fp,
    p_alias: "nd_01020304050607",
    p_ciphertext: "ct1",
    p_iv: "iv1",
    p_kind: "msg",
  });
  relay.commitBlock({
    p_code_hash: fp,
    p_alias: "nd_01020304050607",
    p_ciphertext: "secret-drop",
    p_iv: "iv2",
    p_kind: "msg",
    p_ttl_seconds: 10,
  });

  assert.equal(relay.verifyChain({ p_code_hash: fp })[0]?.valid, true);
  assert.equal(relay.purgeExpired(Date.now() + 20_000), 1);

  const fetched = relay.fetchBlocks({ p_code_hash: fp, p_after: 0 });
  assert.equal(fetched.length, 2);
  assert.equal(fetched[1]?.ciphertext, "__shredded__");
  assert.equal(fetched[1]?.iv, "");
  assert.equal(fetched[1]?.shredded, true);
  assert.equal(relay.verifyChain({ p_code_hash: fp })[0]?.valid, true);

  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const relayUrl = `http://127.0.0.1:${addr.port}`;

    const health = await (await fetch(`${relayUrl}/health`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.rooms, 1);

    const transport = createCliTransport({ relayUrl });
    assert.equal(transport.mode, "relay");
    const fp2 = "b".repeat(64);
    const pow2 = mineGatePow("join_room", fp2);
    const j = await transport.rpc("join_room", {
      p_code_hash: fp2,
      p_label: "r2",
      p_pow_ts: pow2.ts,
      p_pow_nonce: pow2.nonce,
    });
    assert.equal(j.error, null);
    assert.equal(j.data[0]?.label, "sealed");

    const bad = await transport.rpc("unknown_op", {});
    assert.ok(bad.error);
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("relay shred leaves zero ciphertext in JSON snapshot and verifyChain passes after purge", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bitchain-relay-audit-"));
  const dataFile = path.join(tmpDir, "relay.json");
  try {
    const relay = createBlindRelay({ dataFile });
    const fp = "a".repeat(64);
    const pow = mineGatePow("join_room", fp);
    relay.joinRoom({
      p_code_hash: fp,
      p_label: "shred-audit",
      p_pow_ts: pow.ts,
      p_pow_nonce: pow.nonce,
    });
    assert.equal(fs.readFileSync(dataFile, "utf8").includes("shred-audit"), false);
    const secretCiphertext = "SUPER_SECRET_CIPHERTEXT_MUST_BE_ERASED";
    relay.commitBlock({
      p_code_hash: fp,
      p_alias: "nd_1234567890abcd",
      p_ciphertext: secretCiphertext,
      p_iv: "AQIDBAUGBwgJCgsM",
      p_kind: "msg",
      p_ttl_seconds: 1,
    });
    relay.commitBlock({
      p_code_hash: fp,
      p_alias: "nd_2234567890abcd",
      p_ciphertext: "SECOND_BLOCK_KEPT",
      p_iv: "AQIDBAUGBwgJCgsN",
      p_kind: "msg",
      p_ttl_seconds: null,
    });

    assert.ok(fs.readFileSync(dataFile, "utf8").includes(secretCiphertext));
    assert.equal(relay.purgeExpired(Date.now() + 5_000), 1);

    const afterRaw = fs.readFileSync(dataFile, "utf8");
    assert.equal(afterRaw.includes(secretCiphertext), false);
    assert.equal(afterRaw.includes("AQIDBAUGBwgJCgsM"), false);
    assert.equal(afterRaw.includes("_seed"), false);

    const reloaded = createBlindRelay({ dataFile });
    const verify = reloaded.verifyChain({ p_code_hash: fp });
    assert.equal(verify[0].valid, true);
    assert.equal(verify[0].blocks, 2);

    assert.throws(
      () =>
        reloaded.commitBlock({
          p_code_hash: fp,
          p_alias: "nd_3234567890abcd",
          p_ciphertext: "abc",
          p_iv: "bad iv with spaces!",
          p_kind: "msg",
        }),
      /invalid iv/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SOCKS5h Tor transport resolves hostnames remotely (ATYP=0x03) and decodes chunked HTTP", async () => {
  assert.deepEqual(parseProxyUrl("socks5h://127.0.0.1:9050"), {
    host: "127.0.0.1",
    port: 9050,
  });
  assert.deepEqual(parseProxyUrl("127.0.0.1:9150"), { host: "127.0.0.1", port: 9150 });
  assert.throws(() => parseProxyUrl("http://127.0.0.1:8080"));

  const relay = createBlindRelay({ dataFile: null });
  const httpServer = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const httpAddr = httpServer.address();
  assert.ok(httpAddr && typeof httpAddr === "object");

  const capturedTargets = [];
  const socksServer = net.createServer((client) => {
    let stage = 0;
    let upstream = null;
    client.on("data", (chunk) => {
      if (stage === 0) {
        stage = 1;
        client.write(Buffer.from([0x05, 0x00]));
      } else if (stage === 1) {
        const atyp = chunk[3] ?? 0;
        let host = "";
        let port = 0;
        if (atyp === 0x03) {
          const len = chunk[4] ?? 0;
          host = chunk.subarray(5, 5 + len).toString("utf8");
          port = chunk.readUInt16BE(5 + len);
        }
        capturedTargets.push({ atyp, host, port });
        stage = 2;
        upstream = net.connect(httpAddr.port, "127.0.0.1", () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        });
        upstream.on("data", (d) => client.write(d));
        upstream.on("end", () => client.end());
        upstream.on("error", () => client.destroy());
      } else if (upstream) {
        upstream.write(chunk);
      }
    });
    client.on("close", () => upstream?.destroy());
  });
  await new Promise((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
  const socksAddr = socksServer.address();
  assert.ok(socksAddr && typeof socksAddr === "object");

  try {
    const proxyUrl = `socks5h://127.0.0.1:${socksAddr.port}`;
    const onionRelay = "http://bitchain77test.onion:8787";
    const transport = createCliTransport({ relayUrl: onionRelay, proxyUrl });
    assert.equal(transport.mode, "relay+tor");

    const fpC = "c".repeat(64);
    const powC = mineGatePow("join_room", fpC);
    const res = await transport.rpc("join_room", {
      p_code_hash: fpC,
      p_label: "onion-room",
      p_pow_ts: powC.ts,
      p_pow_nonce: powC.nonce,
    });
    assert.equal(res.error, null);
    assert.equal(res.data[0]?.label, "sealed");

    assert.equal(capturedTargets.length, 1);
    assert.equal(capturedTargets[0]?.atyp, 0x03);
    assert.equal(capturedTargets[0]?.host, "bitchain77test.onion");
    assert.equal(capturedTargets[0]?.port, 8787);

    const socksFetch = createSocksFetch(proxyUrl);
    const health = await socksFetch(`${onionRelay}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);
  } finally {
    await new Promise((resolve) => socksServer.close(() => resolve()));
    await new Promise((resolve) => httpServer.close(() => resolve()));
  }
});

test("transport SOCKS5h blocks CRLF injection and >255 byte hostnames", async () => {
  const socksFetch = createSocksFetch("socks5h://127.0.0.1:9050");
  await assert.rejects(
    socksFetch("http://example.com/ok", { headers: { "X-Evil": "1\r\nInjected: bad" } }),
    /invalid header value|Invalid HTTP header value/,
  );
  await assert.rejects(
    socksFetch(`http://${"a".repeat(256)}.com/`),
    /Invalid target hostname length/,
  );
});

test("openbit CLI --help and terminal-only direct dial (no -c required) with TTL burn", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const help = spawnSync(process.execPath, [cliPath, "--help"], { encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--tor/);
  assert.match(help.stdout, /--relay/);
  assert.match(help.stdout, /openbit setup/);
  assert.doesNotMatch(help.stdout, /--web|Web \+ Phone QR/);

  const relay = createBlindRelay({ dataFile: null });
  const creds = await computeGateCredentials("apex comet halo galaxy", "INDD-4829");
  const bundle = creds.bundle;
  const claimPow = mineGatePow("claim_gate_and_join", creds.gateId);
  relay.claimGateAndJoin({
    p_gate_id: creds.gateId,
    p_verifier: creds.verifier,
    p_code_hash: bundle.fingerprint,
    p_label: "dial-4829",
    p_pow_ts: claimPow.ts,
    p_pow_nonce: claimPow.nonce,
  });
  const senderId = await createIdentity();
  const seq = "seqdrop01";
  const canonical = canonicalEnvelopeV3({
    version: 3,
    kind: "drop",
    alias: "alice",
    pubFp: senderId.pubFp,
    clientSeq: seq,
    t: "burn-after-reading",
    meta: { ttl: 1 },
    ttl: 1,
    epoch: 0,
    roomFp: bundle.fingerprint,
  });
  const sig = await signEnvelope(senderId.signKey, canonical);
  const sealed = await seal(
    bundle.aesKey,
    {
      v: 3,
      kind: "drop",
      t: "burn-after-reading",
      alias: "alice",
      pub: senderId.pub,
      pubFp: senderId.pubFp,
      sig,
      clientSeq: seq,
      clientNonce: 1,
      clientPow: "00ab",
      ttl: 1,
      epoch: 0,
      meta: { ttl: 1 },
    },
    epochAad(bundle),
  );
  relay.commitBlock({
    p_code_hash: bundle.fingerprint,
    p_alias: ephemeralBlockAlias(),
    p_ciphertext: sealed.ciphertext,
    p_iv: sealed.iv,
    p_kind: "msg",
  });
  await new Promise((r) => setTimeout(r, 1100));

  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const run = await withIsolatedCliEnv(
      (cliEnv) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              cliPath,
              "4829",
              "--relay",
              `http://127.0.0.1:${addr.port}`,
              "--pass",
              "INDD-4829",
              "--nick",
              "bob",
            ],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const killTimer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(killTimer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end("/verify\n/quit\n");
        }),
    );
    assert.equal(run.status, 0, `CLI stderr: ${run.stderr}`);
    assert.match(run.stdout, /burned locally \(TTL expired\)/);
    assert.doesNotMatch(run.stdout, /burn-after-reading/);
    assert.match(run.stdout, /chain intact/);
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("computeGateCredentials enforces case sensitivity and hardened 8-64 char bounds", async () => {
  await assert.rejects(() => computeGateCredentials("amber beacon", "ABC1234"));
  await assert.rejects(() => computeGateCredentials("amber beacon", "aaaaaaaa"));
  await assert.rejects(() => computeGateCredentials("amber beacon", "a".repeat(65)));

  const cUpper = await computeGateCredentials("4982", "INDD-4982");
  const cUpper2 = await computeGateCredentials("4982", "INDD-4982\n");
  const cLower = await computeGateCredentials("4982", "indd-4982");

  assert.equal(cUpper.gateId, await computeGateId("4982"));
  assert.equal(cUpper.verifier, cUpper2.verifier);
  assert.equal(cUpper.bundle.fingerprint, cUpper2.bundle.fingerprint);
  assert.notEqual(cUpper.verifier, cUpper.bundle.fingerprint);
  assert.notEqual(cUpper.verifier, cLower.verifier);
  assert.notEqual(cUpper.bundle.fingerprint, cLower.bundle.fingerprint);
});

test("relay passcode gate enforces creator claim, PoW, opaque labels, rate-limits 5 fails, and persists", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bitchain-gate-relay-"));
  const dataFile = path.join(tmpDir, "relay.json");
  try {
    const relay = createBlindRelay({
      dataFile,
      rateLimits: { probePerIpPerMin: 30, verifyPerIpPerMin: 30 },
    });
    const phrase = (await dialCodeToPhrase("4982")).phrase;
    const creator = await computeGateCredentials(phrase, "INDD-4982");
    const wrong = await computeGateCredentials(phrase, "XXXX-9999");

    // Probe without PoW is rejected
    assert.throws(() => relay.probeGate({ p_gate_id: creator.gateId }), /proof-of-work/);

    const probe0Pow = mineGatePow("probe_gate", creator.gateId);
    assert.deepEqual(
      relay.probeGate({
        p_gate_id: creator.gateId,
        p_pow_ts: probe0Pow.ts,
        p_pow_nonce: probe0Pow.nonce,
      }),
      [{ exists: false, locked_seconds: 0, kdf_version: 4, kdf_salt: null }],
    );

    const claimPow = mineGatePow("claim_gate_and_join", creator.gateId);
    const claimed = relay.claimGateAndJoin({
      p_gate_id: creator.gateId,
      p_verifier: creator.verifier,
      p_code_hash: creator.bundle.fingerprint,
      p_label: "dial-4982",
      p_pow_ts: claimPow.ts,
      p_pow_nonce: claimPow.nonce,
    });
    // Server must NOT store or return readable label
    assert.equal(claimed[0]?.label, "sealed");
    assert.equal(fs.readFileSync(dataFile, "utf8").includes("dial-4982"), false);

    const probe1Pow = mineGatePow("probe_gate", creator.gateId);
    assert.deepEqual(
      relay.probeGate({
        p_gate_id: creator.gateId,
        p_pow_ts: probe1Pow.ts,
        p_pow_nonce: probe1Pow.nonce,
      }),
      [{ exists: true, locked_seconds: 0, kdf_version: 3, kdf_salt: null }],
    );

    // Duplicate claim rejected (409)
    const dupPow = mineGatePow("claim_gate_and_join", wrong.gateId);
    assert.throws(
      () =>
        relay.claimGateAndJoin({
          p_gate_id: wrong.gateId,
          p_verifier: wrong.verifier,
          p_code_hash: wrong.bundle.fingerprint,
          p_label: "dial-4982",
          p_pow_ts: dupPow.ts,
          p_pow_nonce: dupPow.nonce,
        }),
      /channel already exists/,
    );

    // 4 wrong attempts -> access denied; 5th -> locked for 60s
    for (let i = 1; i <= 4; i++) {
      const vPow = mineGatePow("verify_gate_and_join", wrong.gateId);
      assert.throws(
        () =>
          relay.verifyGateAndJoin({
            p_gate_id: wrong.gateId,
            p_verifier: wrong.verifier,
            p_code_hash: wrong.bundle.fingerprint,
            p_pow_ts: vPow.ts,
            p_pow_nonce: vPow.nonce,
          }),
        /Wrong channel passcode/,
      );
    }
    const v5Pow = mineGatePow("verify_gate_and_join", wrong.gateId);
    assert.throws(
      () =>
        relay.verifyGateAndJoin({
          p_gate_id: wrong.gateId,
          p_verifier: wrong.verifier,
          p_code_hash: wrong.bundle.fingerprint,
          p_pow_ts: v5Pow.ts,
          p_pow_nonce: v5Pow.nonce,
        }),
      /locked for 60s/,
    );

    const probeLockedPow = mineGatePow("probe_gate", creator.gateId);
    const probeLocked = relay.probeGate({
      p_gate_id: creator.gateId,
      p_pow_ts: probeLockedPow.ts,
      p_pow_nonce: probeLockedPow.nonce,
    });
    assert.equal(probeLocked[0]?.exists, true);
    assert.ok((probeLocked[0]?.locked_seconds ?? 0) > 0);

    // Even correct passcode must wait during 60s cooldown
    const vCooldownPow = mineGatePow("verify_gate_and_join", creator.gateId);
    assert.throws(
      () =>
        relay.verifyGateAndJoin({
          p_gate_id: creator.gateId,
          p_verifier: creator.verifier,
          p_code_hash: creator.bundle.fingerprint,
          p_pow_ts: vCooldownPow.ts,
          p_pow_nonce: vCooldownPow.nonce,
        }),
      /Too many wrong passcodes/,
    );

    // Reload from JSON snapshot preserves gate lock
    const reloaded = createBlindRelay({ dataFile });
    const pReloadPow = mineGatePow("probe_gate", creator.gateId);
    assert.equal(
      reloaded.probeGate({
        p_gate_id: creator.gateId,
        p_pow_ts: pReloadPow.ts,
        p_pow_nonce: pReloadPow.nonce,
      })[0]?.exists,
      true,
    );
    const vReloadPow = mineGatePow("verify_gate_and_join", creator.gateId);
    assert.throws(
      () =>
        reloaded.verifyGateAndJoin({
          p_gate_id: creator.gateId,
          p_verifier: creator.verifier,
          p_code_hash: creator.bundle.fingerprint,
          p_pow_ts: vReloadPow.ts,
          p_pow_nonce: vReloadPow.nonce,
        }),
      /Too many wrong passcodes/,
    );

    // Fresh relay allows exact creator passcode and resets failCount
    const relay2 = createBlindRelay({ dataFile: null });
    const c2Pow = mineGatePow("claim_gate_and_join", creator.gateId);
    relay2.claimGateAndJoin({
      p_gate_id: creator.gateId,
      p_verifier: creator.verifier,
      p_code_hash: creator.bundle.fingerprint,
      p_pow_ts: c2Pow.ts,
      p_pow_nonce: c2Pow.nonce,
    });
    const w2Pow = mineGatePow("verify_gate_and_join", wrong.gateId);
    assert.throws(
      () =>
        relay2.verifyGateAndJoin({
          p_gate_id: wrong.gateId,
          p_verifier: wrong.verifier,
          p_code_hash: wrong.bundle.fingerprint,
          p_pow_ts: w2Pow.ts,
          p_pow_nonce: w2Pow.nonce,
        }),
      /Wrong channel passcode/,
    );
    const okPow = mineGatePow("verify_gate_and_join", creator.gateId);
    const verified = relay2.verifyGateAndJoin({
      p_gate_id: creator.gateId,
      p_verifier: creator.verifier,
      p_code_hash: creator.bundle.fingerprint,
      p_pow_ts: okPow.ts,
      p_pow_nonce: okPow.nonce,
    });
    assert.equal(verified[0]?.label, "sealed");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI end-to-end: openbit 4982 prompts creator passcode, rejects XXXX-9999, unlocks with INDD-4982", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relay = createBlindRelay({ dataFile: null });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const runCli = (stdinText) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              cliPath,
              "4982",
              "--relay",
              `http://127.0.0.1:${server.address().port}`,
              "--nick",
              "peer",
            ],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(stdinText);
        });

      // Creator A: mismatch first, then sets INDD-4982 + confirms INDD-4982, runs /verify and /quit
      const aliceRun = await runCli(
        "INDD-4982\nNOPE-4982\nINDD-4982\nINDD-4982\nhello-from-alice\n/verify\n/quit\n",
      );
      assert.equal(aliceRun.status, 0, `Alice stderr: ${aliceRun.stderr}`);
      assert.match(aliceRun.stdout, /set creator passcode/i);
      assert.match(aliceRun.stdout, /Passcodes did not match/);
      assert.match(aliceRun.stdout, /\(burn 300s\)/);
      assert.match(aliceRun.stdout, /chain intact/);
      assert.ok(aliceRun.stdout.includes("\x1b[2J\x1b[3J\x1b[H"));

      // Joiner B: enters wrong passcode XXXX-9999 first, rejected, retries INDD-4982, sees Alice's message
      const bobRun = await runCli("XXXX-9999\nINDD-4982\n/verify\n/quit\n");
      assert.equal(bobRun.status, 0, `Bob stderr: ${bobRun.stderr}`);
      assert.match(bobRun.stdout, /Room #dial-4982 locked — enter passcode/i);
      assert.match(bobRun.stdout, /Wrong channel passcode/);
      assert.match(bobRun.stdout, /hello-from-alice/);
      assert.match(bobRun.stdout, /chain intact/);
    });
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("NWC BIP-340 Schnorr vectors, NIP-04, parseNwcUri, and encrypted wallet.enc vault", async () => {
  // Official BIP-340 Test Vectors 0 & 1
  const vec0Sig = signSchnorr(
    Buffer.from("0000000000000000000000000000000000000000000000000000000000000000", "hex"),
    Buffer.from("0000000000000000000000000000000000000000000000000000000000000003", "hex"),
    Buffer.from("0000000000000000000000000000000000000000000000000000000000000000", "hex"),
  );
  assert.equal(
    getPublicKeyHex("0000000000000000000000000000000000000000000000000000000000000003"),
    "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
  );
  assert.equal(
    vec0Sig.toString("hex").toUpperCase(),
    "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
  );
  assert.equal(
    verifySchnorr(
      Buffer.from("0000000000000000000000000000000000000000000000000000000000000000", "hex"),
      Buffer.from("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", "hex"),
      vec0Sig,
    ),
    true,
  );

  const vec1Sig = signSchnorr(
    Buffer.from("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "hex"),
    Buffer.from("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF", "hex"),
    Buffer.from("0000000000000000000000000000000000000000000000000000000000000001", "hex"),
  );
  assert.equal(
    getPublicKeyHex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"),
    "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
  );
  assert.equal(
    vec1Sig.toString("hex").toUpperCase(),
    "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
  );
  assert.equal(
    verifySchnorr(
      Buffer.from("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "hex"),
      Buffer.from("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "hex"),
      vec1Sig,
    ),
    true,
  );
  // Tampered message rejected
  assert.equal(
    verifySchnorr(
      Buffer.from("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C80", "hex"),
      Buffer.from("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "hex"),
      vec1Sig,
    ),
    false,
  );

  // NIP-04 & Nostr event verification
  const privA = "0000000000000000000000000000000000000000000000000000000000000003";
  const privB = "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF".toLowerCase();
  const pubA = getPublicKeyHex(privA);
  const pubB = getPublicKeyHex(privB);

  const encMsg = encryptNip04('{"method":"get_balance"}', privA, pubB);
  assert.equal(decryptNip04(encMsg, privB, pubA), '{"method":"get_balance"}');

  const nostrEv = signNostrEvent({ kind: 23194, content: encMsg, tags: [["p", pubB]] }, privA);
  assert.equal(verifyNostrEvent(nostrEv), true);
  assert.equal(verifyNostrEvent({ ...nostrEv, content: "tampered" }), false);

  // parseNwcUri validation
  const validUri = `nostr+walletconnect://${pubB}?relay=wss%3A%2F%2Frelay.getalby.com%2Fv1&secret=${privA}&lud16=satoshi%40getalby.com`;
  const parsed = parseNwcUri(validUri);
  assert.equal(parsed.walletPubkey, pubB);
  assert.equal(parsed.clientPubkey, pubA);
  assert.equal(parsed.relay, "wss://relay.getalby.com/v1");
  assert.equal(parsed.lud16, "satoshi@getalby.com");

  assert.throws(() =>
    parseNwcUri(`nostr+walletconnect://badkey?relay=wss://x.com&secret=${privA}`),
  );
  assert.throws(() =>
    parseNwcUri(`nostr+walletconnect://${pubB}?relay=ws://insecure.com&secret=${privA}`),
  );
  assert.throws(() =>
    parseNwcUri(`nostr+walletconnect://${pubB}?relay=wss://x.com&secret=${"0".repeat(64)}`),
  );

  // Local AES-GCM secret helper + wallet.enc vault (explicit device-key mode 0600 + default Argon2id passphrase mode)
  const keyHex = randomBytes(32).toString("hex");
  const sealed = await encryptLocalSecret("secret-nwc-payload", keyHex);
  assert.equal(await decryptLocalSecret(sealed, keyHex), "secret-nwc-payload");
  assert.equal(await decryptLocalSecret(sealed, "f".repeat(64)), null);

  const tmpVault = fs.mkdtempSync(path.join(os.tmpdir(), "bitchain-nwc-vault-"));
  try {
    // Task 2: device-key mode requires explicit opt-in; default without passphrase throws
    await assert.rejects(saveNwcVault(parsed, { vaultDir: tmpVault }));
    await saveNwcVault(parsed, { vaultDir: tmpVault, allowDeviceKey: true });
    const rawEnc = fs.readFileSync(path.join(tmpVault, "wallet.enc"), "utf8");
    assert.equal(rawEnc.includes(privA), false);
    const walletMode = fs.statSync(path.join(tmpVault, "wallet.enc")).mode & 0o777;
    if (process.platform === "win32") {
      assert.equal(walletMode & 0o111, 0);
    } else {
      assert.equal(walletMode, 0o600);
    }

    const loaded = await loadNwcVault({ vaultDir: tmpVault });
    assert.equal(loaded.exists, true);
    assert.equal(loaded.locked, false);
    assert.equal(loaded.config?.walletPubkey, pubB);

    // Weak numeric PIN "9876" is rejected; strong 10+ char passphrase succeeds
    await assert.rejects(saveNwcVault(parsed, { unlockPin: "9876", vaultDir: tmpVault }));
    const strongPin = "vault-horse-9876!";
    await saveNwcVault(parsed, { unlockPin: strongPin, vaultDir: tmpVault });
    const lockedRes = await loadNwcVault({ vaultDir: tmpVault });
    assert.equal(lockedRes.locked, true);
    assert.equal(lockedRes.config, null);

    const badPinRes = await loadNwcVault({ unlockPin: "wrong-passphrase-0", vaultDir: tmpVault });
    assert.equal(badPinRes.locked, true);
    assert.equal(badPinRes.config, null);

    const unlockedRes = await loadNwcVault({ unlockPin: strongPin, vaultDir: tmpVault });
    assert.equal(unlockedRes.locked, false);
    assert.equal(unlockedRes.config?.secret, privA);

    clearNwcVault({ vaultDir: tmpVault });
    assert.equal((await loadNwcVault({ vaultDir: tmpVault })).exists, false);
  } finally {
    fs.rmSync(tmpVault, { recursive: true, force: true });
  }

  // openDesktopWalletUri rejects unsafe URIs synchronously
  const unsafe = await openDesktopWalletUri(
    'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";rm -rf /',
  );
  assert.equal(unsafe.ok, false);
});

test("NWC NIP-47 get_balance and pay_invoice round-trip over local WebSocket relay (direct & SOCKS5h)", async () => {
  const walletPriv =
    "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF".toLowerCase();
  const walletPub = getPublicKeyHex(walletPriv);
  const clientPriv = "0000000000000000000000000000000000000000000000000000000000000003";
  const fakePreimage = "ab".repeat(32);

  // Minimal RFC 6455 WebSocket mock Nostr NIP-47 relay
  const wsServer = http.createServer();
  const wsSockets = new Set();
  const sendWsText = (socket, text) => {
    const payload = Buffer.from(text, "utf8");
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.from([0x81, len]);
    } else {
      header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    }
    socket.write(Buffer.concat([header, payload]));
  };

  wsServer.on("upgrade", (req, socket) => {
    wsSockets.add(socket);
    socket.on("close", () => wsSockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "\r\n",
      ].join("\r\n"),
    );

    let buf = Buffer.alloc(0);
    let subId = "sub";
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        }
        const need = off + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        let payload = buf.subarray(off + (masked ? 4 : 0), need);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          const copy = Buffer.from(payload);
          for (let i = 0; i < copy.length; i++) copy[i] ^= mask[i & 3];
          payload = copy;
        }
        buf = buf.subarray(need);
        if ((b0 & 0x0f) === 0x8) {
          socket.end();
          return;
        }
        const msg = JSON.parse(payload.toString("utf8"));
        if (msg[0] === "REQ") {
          subId = msg[1];
          sendWsText(socket, JSON.stringify(["EOSE", subId]));
        } else if (msg[0] === "EVENT") {
          const ev = msg[1];
          assert.equal(verifyNostrEvent(ev), true);
          sendWsText(socket, JSON.stringify(["OK", ev.id, true, ""]));
          const reqObj = JSON.parse(decryptNip04(ev.content, walletPriv, ev.pubkey));
          let replyObj;
          if (reqObj.method === "get_balance") {
            replyObj = { result_type: "get_balance", result: { balance: 420_000_000 } };
          } else if (reqObj.method === "pay_invoice") {
            replyObj = { result_type: "pay_invoice", result: { preimage: fakePreimage } };
          }
          const replyEnc = encryptNip04(JSON.stringify(replyObj), walletPriv, ev.pubkey);
          const replyEv = signNostrEvent(
            {
              kind: 23195,
              content: replyEnc,
              tags: [
                ["p", ev.pubkey],
                ["e", ev.id],
              ],
            },
            walletPriv,
          );
          sendWsText(socket, JSON.stringify(["EVENT", subId, replyEv]));
        }
      }
    });
  });

  await new Promise((resolve) => wsServer.listen(0, "127.0.0.1", resolve));
  const wsPort = wsServer.address().port;

  // Mock SOCKS5h proxy for Tor NWC WebSocket test
  const capturedHosts = [];
  const socksServer = net.createServer((client) => {
    let stage = 0;
    let upstream = null;
    client.on("data", (chunk) => {
      if (stage === 0) {
        stage = 1;
        client.write(Buffer.from([0x05, 0x00]));
      } else if (stage === 1) {
        const len = chunk[4] ?? 0;
        const host = chunk.subarray(5, 5 + len).toString("utf8");
        const port = chunk.readUInt16BE(5 + len);
        capturedHosts.push({ atyp: chunk[3], host, port });
        stage = 2;
        upstream = net.connect(wsPort, "127.0.0.1", () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        });
        upstream.on("data", (d) => client.write(d));
        upstream.on("end", () => client.end());
        upstream.on("error", () => client.destroy());
      } else if (upstream) {
        upstream.write(chunk);
      }
    });
    client.on("close", () => upstream?.destroy());
  });
  await new Promise((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
  const socksPort = socksServer.address().port;

  try {
    const directCfg = parseNwcUri(
      `nostr+walletconnect://${walletPub}?relay=${encodeURIComponent(`ws://127.0.0.1:${wsPort}`)}&secret=${clientPriv}`,
    );
    const bal = await getNwcBalance(directCfg);
    assert.equal(bal.balanceSats, 420_000);

    const ln250k = makeSignedBolt11("lnbc2500u", { preimageHex: fakePreimage });
    const onionCfg = parseNwcUri(
      `nostr+walletconnect://${walletPub}?relay=${encodeURIComponent(`ws://wallet77test.onion:${wsPort}`)}&secret=${clientPriv}`,
    );
    const paid = await payNwcInvoice(onionCfg, ln250k, {
      proxyUrl: `socks5h://127.0.0.1:${socksPort}`,
    });
    assert.equal(paid.preimage, fakePreimage);
    assert.equal(paid.preimageHash.length, 64);
    assert.equal(capturedHosts[0]?.atyp, 0x03);
    assert.equal(capturedHosts[0]?.host, "wallet77test.onion");
  } finally {
    for (const s of wsSockets) s.destroy();
    socksServer.closeAllConnections?.();
    wsServer.closeAllConnections?.();
    await new Promise((resolve) => socksServer.close(() => resolve()));
    await new Promise((resolve) => wsServer.close(() => resolve()));
  }
});

test("terminal-pay parses /wallet connect|balance|disconnect, /open, and NWC settle state", () => {
  const walletPub = getPublicKeyHex(
    "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
  );
  const clientPriv = "0000000000000000000000000000000000000000000000000000000000000003";
  const uri = `nostr+walletconnect://${walletPub}?relay=wss://relay.example.com&secret=${clientPriv}`;

  assert.deepEqual(parseTerminalCryptoCommand(`/wallet connect ${uri}`), {
    type: "nwc_connect",
    uri,
  });
  assert.deepEqual(parseTerminalCryptoCommand("/wallet balance"), { type: "nwc_balance" });
  assert.deepEqual(parseTerminalCryptoCommand("/wallet disconnect"), { type: "nwc_disconnect" });
  assert.deepEqual(parseTerminalCryptoCommand("/open 4"), { type: "open_uri", height: 4 });
  assert.deepEqual(parseTerminalCryptoCommand("/pay #4"), { type: "pay_nwc", height: 4 });
  assert.deepEqual(parseTerminalCryptoCommand("/paynwc 4"), { type: "pay_nwc", height: 4 });
  assert.deepEqual(parseTerminalCryptoCommand("/paynwc"), { type: "pay_nwc", height: null });

  const state = createTerminalLedgerState();
  const s = applyBlockToLedgerState(state, {
    height: 10,
    alias: "alice",
    pubFp: "aaaa1111",
    kind: "settle",
    text: "paid via NWC",
    meta: { target: 4, settledVia: "nwc", preimageHash: "f".repeat(64), paidSats: 25_000 },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  assert.equal(s.settlement?.settledVia, "nwc");
  assert.equal(s.settlement?.preimageHash, "f".repeat(64));

  // Spoofed Lightning invoice amount (meta.sats=100 vs invoice=250,000 sats) must be blocked
  const ln250k = makeSignedBolt11("lnbc2500u");
  applyBlockToLedgerState(state, {
    height: 11,
    alias: "mallory",
    pubFp: "dead1111",
    kind: "pay",
    text: "100 sats -> lightning",
    meta: { sats: 100, rail: "lightning", invoice: ln250k },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  const spoofedBlock = state.payBlocks.get(11);
  assert.equal(validateLightningBlockAmount(spoofedBlock).valid, false);
  assert.equal(getBlockExpectedSats(state, spoofedBlock), null);
  assert.equal(getBlockWalletUri(state, spoofedBlock), null);
});

test("CLI exits cleanly when piped stdin reaches EOF right after passcode entry", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relay = createBlindRelay({ dataFile: null });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const run = await withIsolatedCliEnv(
      (cliEnv) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [cliPath, "4982", "--relay", `http://127.0.0.1:${server.address().port}`],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(new Error("CLI hung after piped EOF"));
          }, 6000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end("INDD-4982\nINDD-4982\n");
        }),
    );
    assert.equal(run.status, 0, `CLI stderr: ${run.stderr}`);
    assert.match(run.stdout, /dial-4982/);
    assert.match(run.stdout, /end-to-end encrypted/);
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("relay anti-flood rate-limits probe_gate and room creation and blocks PoW replay", () => {
  const relay = createBlindRelay({
    dataFile: null,
    rateLimits: { probePerIpPerMin: 2, createPerIpPerMin: 2 },
  });
  const gid = "d".repeat(64);
  const p1 = mineGatePow("probe_gate", gid);
  assert.equal(verifyGatePow("probe_gate", gid, p1.ts, p1.nonce), true);
  assert.equal(verifyGatePow("probe_gate", gid, p1.ts, p1.nonce, { nowSec: p1.ts + 500 }), false);

  relay.probeGate({ p_gate_id: gid, p_pow_ts: p1.ts, p_pow_nonce: p1.nonce });
  // Replaying same PoW is rejected
  assert.throws(
    () => relay.probeGate({ p_gate_id: gid, p_pow_ts: p1.ts, p_pow_nonce: p1.nonce }),
    /already redeemed/,
  );

  // 3rd probe in same window hits rate limit
  const p3 = mineGatePow("probe_gate", gid);
  assert.throws(
    () => relay.probeGate({ p_gate_id: gid, p_pow_ts: p3.ts, p_pow_nonce: p3.nonce }),
    /Rate limit exceeded/,
  );

  // Room creation rate limit
  const fp1 = "1".repeat(64);
  const fp2 = "2".repeat(64);
  const fp3 = "3".repeat(64);
  const j1 = mineGatePow("join_room", fp1);
  const j2 = mineGatePow("join_room", fp2);
  const j3 = mineGatePow("join_room", fp3);
  relay.joinRoom({ p_code_hash: fp1, p_pow_ts: j1.ts, p_pow_nonce: j1.nonce });
  relay.joinRoom({ p_code_hash: fp2, p_pow_ts: j2.ts, p_pow_nonce: j2.nonce });
  assert.throws(
    () => relay.joinRoom({ p_code_hash: fp3, p_pow_ts: j3.ts, p_pow_nonce: j3.nonce }),
    /Rate limit exceeded/,
  );
});

test("Tor auto-detection, fail-closed --tor/.onion, and direct-fallback prompt", async () => {
  assert.equal(isLoopbackEndpoint("http://127.0.0.1:8787"), true);
  assert.equal(isLoopbackEndpoint("http://localhost:8787"), true);
  assert.equal(isLoopbackEndpoint("https://example.supabase.co"), false);

  const mockSocks = net.createServer((sock) => {
    sock.once("data", () => {
      sock.write(Buffer.from([0x05, 0x00]));
    });
  });
  await new Promise((resolve) => mockSocks.listen(0, "127.0.0.1", resolve));
  const sockPort = mockSocks.address().port;

  try {
    assert.equal(await probeSocks5Port("127.0.0.1", sockPort), true);
    const detected = await detectTorProxy({ ports: [sockPort] });
    assert.equal(detected, `socks5h://127.0.0.1:${sockPort}`);

    // Explicit --tor fails closed when Tor is absent
    await assert.rejects(
      () =>
        resolveTorTransport({
          explicitTor: true,
          detectProxy: async () => null,
          startTor: async () => null,
        }),
      /fail-closed/,
    );

    // .onion relay fails closed when Tor is absent
    await assert.rejects(
      () =>
        resolveTorTransport({
          relayUrl: "http://abc123.onion:8787",
          detectProxy: async () => null,
          startTor: async () => null,
        }),
      /fail-closed/,
    );

    // Default behavior (Tor on by default): fails closed when Tor is absent and --direct was not passed
    await assert.rejects(
      () =>
        resolveTorTransport({
          relayUrl: "https://remote.example",
          isTTY: false,
          detectProxy: async () => null,
          hasBinary: () => false,
          installTor: null,
          startTor: async () => null,
        }),
      /fail-closed/i,
    );

    // TTY prompt declining direct fallback aborts safely
    await assert.rejects(
      () =>
        resolveTorTransport({
          relayUrl: "https://remote.example",
          isTTY: true,
          requirePrompt: true,
          detectProxy: async () => null,
          hasBinary: () => false,
          installTor: null,
          startTor: async () => null,
          promptDirect: async () => false,
        }),
      /fail-closed/i,
    );

    // TTY install prompt triggers verified installer and starts Tor automatically
    let installedCalled = false;
    const installedRes = await resolveTorTransport({
      relayUrl: "https://remote.example",
      isTTY: true,
      detectProxy: async () => null,
      hasBinary: () => installedCalled,
      promptInstall: async () => true,
      installTor: async () => {
        installedCalled = true;
        return "/tmp/mock-tor";
      },
      startTor: async () =>
        installedCalled ? { proxyUrl: detected, pid: 12345, stop() {} } : null,
    });
    assert.equal(installedCalled, true);
    assert.equal(installedRes.proxyUrl, detected);
    assert.equal(installedRes.directFallback, false);

    // Explicit --direct (Kill Switch off) allows direct HTTPS with warning, but still blocks .onion
    const directRes = await resolveTorTransport({
      relayUrl: "https://remote.example",
      allowDirect: true,
      detectProxy: async () => null,
      startTor: async () => null,
    });
    assert.equal(directRes.proxyUrl, "");
    assert.equal(directRes.directFallback, true);

    await assert.rejects(
      () =>
        resolveTorTransport({
          relayUrl: "http://abc123.onion:8787",
          allowDirect: true,
          detectProxy: async () => null,
          startTor: async () => null,
        }),
      /fail-closed/,
    );

    // Auto-detects running SOCKS5 proxy
    const autoRes = await resolveTorTransport({
      relayUrl: "https://remote.example",
      detectProxy: async () => detected,
      startTor: async () => null,
    });
    assert.equal(autoRes.proxyUrl, detected);
    assert.equal(autoRes.directFallback, false);

    // CLI --tor with unreachable proxy fails closed with non-zero exit
    const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
    const torFail = spawnSync(
      process.execPath,
      [cliPath, "4982", "--proxy", "socks5h://127.0.0.1:1", "--pass", "INDD-4982"],
      { encoding: "utf8" },
    );
    assert.notEqual(torFail.status, 0);
    assert.match(torFail.stderr, /fail-closed/i);

    // CLI `tor off` / `tor on` / `tor status` subcommands persist kill switch state
    await withIsolatedCliEnv(async (cliEnv) => {
      const offRes = spawnSync(process.execPath, [cliPath, "tor", "off"], {
        encoding: "utf8",
        env: cliEnv,
      });
      assert.equal(offRes.status, 0);
      assert.match(offRes.stdout, /Direct mode/i);
      const statusOff = spawnSync(process.execPath, [cliPath, "tor", "status"], {
        encoding: "utf8",
        env: cliEnv,
      });
      assert.equal(statusOff.status, 0);
      assert.match(statusOff.stdout, /direct \(OFF\)/i);
      const onRes = spawnSync(process.execPath, [cliPath, "tor", "on"], {
        encoding: "utf8",
        env: cliEnv,
      });
      assert.equal(onRes.status, 0);
      assert.match(onRes.stdout, /enabled by default/i);
    });
  } finally {
    await new Promise((resolve) => mockSocks.close(() => resolve()));
  }
});

function buildTestTarGz(entries) {
  const blocks = [];
  for (const { name, data = Buffer.alloc(0), type = "0", mode = 0o755 } of entries) {
    const hdr = Buffer.alloc(512, 0);
    hdr.write(name.slice(0, 99), 0, "utf8");
    hdr.write(mode.toString(8).padStart(7, "0") + "\0", 100, "ascii");
    hdr.write("0000000\0", 108, "ascii");
    hdr.write("0000000\0", 116, "ascii");
    hdr.write(data.length.toString(8).padStart(11, "0") + "\0", 124, "ascii");
    hdr.write("00000000000\0", 136, "ascii");
    hdr.fill(" ", 148, 156);
    hdr.write(type, 156, "ascii");
    hdr.write("ustar\0", 257, "ascii");
    hdr.write("00", 263, "ascii");
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    hdr.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
    blocks.push(hdr);
    if (data.length > 0) {
      const pad = (512 - (data.length % 512)) % 512;
      blocks.push(data);
      if (pad > 0) blocks.push(Buffer.alloc(pad, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

test("Tor tar.gz extraction rejects path traversal and installer rejects SHA-256 mismatch", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-tar-test-"));
  try {
    const traversalTar = buildTestTarGz([
      { name: "../escaped.txt", data: Buffer.from("pwned", "utf8") },
    ]);
    assert.throws(() => extractTarGzSafely(traversalTar, tmpDir), /Unsafe tar entry/i);

    const symlinkTar = buildTestTarGz([{ name: "tor/tor", type: "2" }]);
    assert.throws(() => extractTarGzSafely(symlinkTar, tmpDir), /Unsupported tar entry/i);

    const targetKey = `${process.platform}:${process.arch}`;
    if (TOR_EXPERT_BUNDLE_TARGETS[targetKey]) {
      const badPayload = Buffer.from("corrupted-binary-archive");
      const srv = http.createServer((_req, res) => {
        res.writeHead(200);
        res.end(badPayload);
      });
      await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
      try {
        await assert.rejects(
          () =>
            installManagedTorBinary({
              configDir: tmpDir,
              baseUrl: `http://127.0.0.1:${srv.address().port}`,
            }),
          /SHA-256 mismatch/i,
        );
        assert.equal(findLocalTorBinary({ configDir: tmpDir }), null);
      } finally {
        await new Promise((resolve) => srv.close(() => resolve()));
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Dual-branch decoy passcode, /ttl auto-burn, auto-/rekey, and /lock scrollback wipe", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relay = createBlindRelay({ dataFile: null });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const runCli = (args, stdinText) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [cliPath, "7331", "--relay", `http://127.0.0.1:${server.address().port}`, ...args],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(stdinText);
        });

      // Creator sets primary passcode + optional decoy passcode, tests /ttl and --rekey-every 2, then /lock
      const creatorRun = await runCli(
        [
          "--pass",
          "REAL-PASS-7331",
          "--decoy-pass",
          "DECOY-PASS-7331",
          "--rekey-every",
          "2",
          "--nick",
          "alice",
        ],
        "real-secret-one\n/ttl\n/ttl 45s\nreal-secret-two\n/lock\n",
      );
      assert.equal(creatorRun.status, 0, `Creator stderr: ${creatorRun.stderr}`);
      assert.match(creatorRun.stdout, /Auto-delete timer:.*300s/);
      assert.match(creatorRun.stdout, /Auto-delete timer set → 45s/);
      assert.match(creatorRun.stdout, /\(burn 45s\)/);
      assert.match(creatorRun.stdout, /Epoch key rotated \(e1, legacy PSK\)/);
      assert.match(creatorRun.stdout, /Session locked & screen cleared/);
      assert.ok(creatorRun.stdout.includes("\x1b[2J\x1b[3J\x1b[H"));

      // Unlocking with decoy passcode opens harmless decoy room without exposing real secrets
      const decoyRun = await runCli(["--pass", "DECOY-PASS-7331", "--nick", "guest"], "/quit\n");
      assert.equal(decoyRun.status, 0, `Decoy stderr: ${decoyRun.stderr}`);
      assert.match(decoyRun.stdout, /running ~10m late for coffee/);
      assert.doesNotMatch(decoyRun.stdout, /real-secret-one/);
      assert.doesNotMatch(decoyRun.stdout, /real-secret-two/);
    });
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("CLI starts local room server automatically when no Supabase or --relay is configured", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const run = await withIsolatedCliEnv(
    (cliEnv) =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [cliPath, "5512"], {
          stdio: ["pipe", "pipe", "pipe"],
          env: {
            ...cliEnv,
            SUPABASE_URL: "",
            VITE_SUPABASE_URL: "",
            SUPABASE_PUBLISHABLE_KEY: "",
            VITE_SUPABASE_PUBLISHABLE_KEY: "",
          },
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
        child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
        child.on("error", reject);
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          reject(new Error("Zero-setup CLI hung"));
        }, 12_000);
        child.on("exit", (code) => {
          clearTimeout(timer);
          resolve({ status: code, stdout, stderr });
        });
        child.stdin.end("ZEROSETUP1\nZEROSETUP1\nhello-zero-setup\n/quit\n");
      }),
  );
  assert.equal(run.status, 0, `Zero-setup stderr: ${run.stderr}`);
  assert.match(run.stdout, /local room server/i);
  assert.match(run.stdout, /hello-zero-setup/);
});

test("Phase 1 & 10: full 256-bit pubFp, zero default-valid state, V3 canonical envelope, and durable identity", async () => {
  const id = await createIdentity({ exportable: true, durable: true });
  assert.equal(id.pubFp.length, 64);
  const attacker = await createIdentity();
  const roomFp = "a".repeat(64);

  // Missing signature or pub or clientSeq must fail (zero default-valid state)
  assert.equal(
    (await verifyPayloadEnvelope({ v: 2, kind: "msg", t: "hi", alias: "a" }, { roomFp })).valid,
    false,
  );
  assert.equal(
    (
      await verifyPayloadEnvelope(
        { v: 3, kind: "msg", t: "hi", alias: "a", pub: id.pub, pubFp: id.pubFp, clientSeq: "s1" },
        { roomFp },
      )
    ).valid,
    false,
  );
  // Legacy v1 must never be treated as authenticated
  assert.equal(
    (await verifyPayloadEnvelope({ v: 1, kind: "msg", t: "hi" }, { roomFp })).valid,
    false,
  );

  // Forged pubFp (attacker signs with attacker's key but claims victim's pubFp) must be rejected
  const forgedCan = canonicalEnvelopeV3({
    version: 3,
    kind: "wallet",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq1",
    t: "bc1q...",
    meta: null,
    ttl: null,
    epoch: 0,
    roomFp,
  });
  const attackerSig = await signEnvelope(attacker.signKey, forgedCan);
  const forgedCheck = await verifyPayloadEnvelope(
    {
      v: 3,
      kind: "wallet",
      alias: "alice",
      pubFp: id.pubFp,
      clientSeq: "seq1",
      t: "bc1q...",
      pub: attacker.pub,
      sig: attackerSig,
    },
    { roomFp },
  );
  assert.equal(forgedCheck.valid, false);

  // Valid V3 envelope verifies and rejects tampering of ttl, epoch, or roomFp
  const meta = { z: 1, a: { c: 3, b: 2 } };
  const validCan = canonicalEnvelopeV3({
    version: 3,
    kind: "pay",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq2",
    t: "1000 sats",
    meta,
    ttl: 300,
    epoch: 1,
    roomFp,
  });
  const sig = await signEnvelope(id.signKey, validCan);
  const okRes = await verifyPayloadEnvelope(
    {
      v: 3,
      kind: "pay",
      alias: "alice",
      pubFp: id.pubFp,
      clientSeq: "seq2",
      t: "1000 sats",
      meta: { a: { b: 2, c: 3 }, z: 1 },
      ttl: 300,
      epoch: 1,
      pub: id.pub,
      sig,
    },
    { roomFp },
  );
  assert.equal(okRes.valid, true);
  assert.equal(okRes.derivedPubFp, id.pubFp);

  // Tampered roomFp or epoch rejected
  assert.equal(
    (
      await verifyPayloadEnvelope(
        {
          v: 3,
          kind: "pay",
          alias: "alice",
          pubFp: id.pubFp,
          clientSeq: "seq2",
          t: "1000 sats",
          meta,
          ttl: 300,
          epoch: 1,
          pub: id.pub,
          sig,
        },
        { roomFp: "b".repeat(64) },
      )
    ).valid,
    false,
  );

  // Durable identity round-trip
  const exported = await exportDurableIdentity(id);
  const reimported = await importDurableIdentity(exported);
  assert.equal(reimported.pubFp, id.pubFp);
  assert.equal(reimported.durable, true);
});

test("Phase 2: Argon2id v4 KDF, random salt, and server-enforced gate-to-room binding", async () => {
  const c1 = await computeGateCredentials("epoch drift flint ember", "INDD-4982", {
    version: "v4",
  });
  const c2 = await computeGateCredentials("epoch drift flint ember", "INDD-4982", {
    version: "v4",
  });
  assert.equal(c1.kdfVersion, 4);
  assert.equal(c1.kdfSalt.length, 32);
  assert.notEqual(c1.kdfSalt, c2.kdfSalt);
  assert.notEqual(c1.bundle.fingerprint, c2.bundle.fingerprint);

  const c1Reproduced = await computeGateCredentials("epoch drift flint ember", "INDD-4982", {
    version: "v4",
    kdfSalt: c1.kdfSalt,
  });
  assert.equal(c1Reproduced.bundle.fingerprint, c1.bundle.fingerprint);
  assert.equal(c1Reproduced.verifier, c1.verifier);

  // Server-enforced gate-to-room binding
  const relay = createBlindRelay({ dataFile: null });
  const decoy = await computeGateCredentials("epoch drift flint ember", "DECOY-4982", {
    version: "v4",
    kdfSalt: c1.kdfSalt,
  });
  const claimPow = mineGatePow("claim_gate_and_join", c1.gateId);
  relay.claimGateAndJoin({
    p_gate_id: c1.gateId,
    p_verifier: c1.verifier,
    p_code_hash: c1.bundle.fingerprint,
    p_decoy_verifier: decoy.verifier,
    p_decoy_code_hash: decoy.bundle.fingerprint,
    p_kdf_version: 4,
    p_kdf_salt: c1.kdfSalt,
    p_pow_ts: claimPow.ts,
    p_pow_nonce: claimPow.nonce,
  });

  // Cannot bypass gate via joinRoom
  const bypassPow = mineGatePow("join_room", c1.bundle.fingerprint);
  assert.throws(
    () =>
      relay.joinRoom({
        p_code_hash: c1.bundle.fingerprint,
        p_pow_ts: bypassPow.ts,
        p_pow_nonce: bypassPow.nonce,
      }),
    /passcode-protected/,
  );

  // Cannot inject arbitrary room fingerprint or swap decoy verifier with primary room fingerprint
  const injectPow = mineGatePow("verify_gate_and_join", c1.gateId);
  assert.throws(
    () =>
      relay.verifyGateAndJoin({
        p_gate_id: c1.gateId,
        p_verifier: decoy.verifier,
        p_code_hash: c1.bundle.fingerprint,
        p_pow_ts: injectPow.ts,
        p_pow_nonce: injectPow.nonce,
      }),
    /Wrong channel passcode/,
  );
  const arbitraryPow = mineGatePow("verify_gate_and_join", c1.gateId);
  assert.throws(
    () =>
      relay.verifyGateAndJoin({
        p_gate_id: c1.gateId,
        p_verifier: c1.verifier,
        p_code_hash: "f".repeat(64),
        p_pow_ts: arbitraryPow.ts,
        p_pow_nonce: arbitraryPow.nonce,
      }),
    /Wrong channel passcode/,
  );
});

test("Phase 4: confirmation policy (0-conf MEMPOOL_SEEN vs CONFIRMED/FINAL/REORGED) and immutable split snapshot", async () => {
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const txid = "e".repeat(64);

  // 0-conf unconfirmed tx must stay MEMPOOL_SEEN and NOT confirmed
  const zeroConfFetch = async (input) => {
    if (String(input).includes("/api/tx/")) {
      return new Response(
        JSON.stringify({
          txid,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: false },
        }),
        { status: 200 },
      );
    }
    return new Response("870000", { status: 200 });
  };
  const r0 = await verifyTxOnMempool(
    { txid, address: addr1, minSats: 25_000, minConfirmations: 1 },
    zeroConfFetch,
  );
  assert.equal(r0.ok, true);
  assert.equal(r0.confirmed, false);
  assert.equal(r0.confirmedMatch, false);
  assert.equal(r0.state, SETTLEMENT_STATES.MEMPOOL_SEEN);
  assert.equal(r0.authoritative, false);

  // 6-conf tx transitions to FINAL
  const sixConfFetch = async (input) => {
    if (String(input).includes("/api/tx/")) {
      return new Response(
        JSON.stringify({
          txid,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: true, block_height: 870_000 },
        }),
        { status: 200 },
      );
    }
    return new Response("870005", { status: 200 });
  };
  const r6 = await verifyTxOnMempool(
    { txid, address: addr1, minSats: 25_000, minConfirmations: 1 },
    sixConfFetch,
  );
  assert.equal(r6.confirmed, true);
  assert.equal(r6.confirmedMatch, true);
  assert.equal(r6.confirmations, 6);
  assert.equal(r6.state, SETTLEMENT_STATES.FINAL);

  // Non-authoritative mempool.space 404 must NOT downgrade previouslyConfirmed to REORGED (Task 3a)
  const rNonAuth404 = await verifyTxOnMempool(
    { txid, address: addr1, minSats: 25_000, previouslyConfirmed: true },
    async () => new Response("Not found", { status: 404 }),
  );
  assert.equal(rNonAuth404.ok, false);
  assert.equal(rNonAuth404.state, SETTLEMENT_STATES.UNVERIFIED);

  // Authoritative Bitcoin Core RPC (-5 missing tx) after prior confirm transitions to REORGED
  const rReorg = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      previouslyConfirmed: true,
      btcRpcUrl: "http://127.0.0.1:8332",
    },
    async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "getindexinfo") {
        return new Response(
          JSON.stringify({ result: { txindex: { synced: true } }, error: null }),
          {
            status: 200,
          },
        );
      }
      return new Response(
        JSON.stringify({
          result: null,
          error: { code: -5, message: "No such mempool or blockchain transaction" },
        }),
        { status: 200 },
      );
    },
  );
  assert.equal(rReorg.ok, false);
  assert.equal(rReorg.state, SETTLEMENT_STATES.REORGED);

  // Immutable split snapshot stays fixed when new peers join later
  const state = createTerminalLedgerState();
  state.peers.set("fp_alice", { alias: "alice", pubFp: "fp_alice", at: "" });
  state.peers.set("fp_bob", { alias: "bob", pubFp: "fp_bob", at: "" });
  const snap = createSplitSnapshot(state, 60_000, "fp_alice");
  applyBlockToLedgerState(state, {
    height: 1,
    alias: "alice",
    pubFp: "fp_alice",
    kind: "split",
    text: "lunch",
    meta: {
      sats: 60_000,
      participants: snap.participants,
      participantCount: snap.participantCount,
      perPeerSats: snap.perPeerSats,
    },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  // Later peer joins
  state.peers.set("fp_carol", { alias: "carol", pubFp: "fp_carol", at: "" });
  state.peers.set("fp_dave", { alias: "dave", pubFp: "fp_dave", at: "" });
  assert.equal(getBlockExpectedSats(state, state.payBlocks.get(1)), 30_000);
});

test("Phase 5: BOLT-11 expiry/sig, preimage SHA-256 check, NIP-44 v2, and strict NWC correlation", async () => {
  const expired = makeSignedBolt11("lnbc2500u", { ts: 1700000000, expiry: 60 });
  assert.equal(parseLightningInvoice(expired).valid, false);
  assert.match(parseLightningInvoice(expired).reason, /expired/);

  // Tampering last character breaks signature or checksum
  const validInv = makeSignedBolt11("lnbc2500u");
  const badInv = validInv.slice(0, -1) + (validInv.endsWith("q") ? "p" : "q");
  assert.equal(parseLightningInvoice(badInv).valid, false);

  // NIP-44 v2 encrypt/decrypt & tamper rejection
  const privA = "0000000000000000000000000000000000000000000000000000000000000003";
  const privB = "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF".toLowerCase();
  const pubA = getPublicKeyHex(privA);
  const pubB = getPublicKeyHex(privB);
  const ct44 = encryptNip44('{"method":"get_balance"}', privA, pubB);
  assert.equal(decryptNip44(ct44, privB, pubA), '{"method":"get_balance"}');
  const buf44 = Buffer.from(ct44, "base64");
  buf44[buf44.length - 1] ^= 0xff;
  assert.throws(() => decryptNip44(buf44.toString("base64"), privB, pubA), /MAC verification/);

  // Strict NWC response correlation rejects missing `e` tag and mismatched preimage
  const wsServer = http.createServer();
  const wsSockets = new Set();
  const sendWsText = (socket, text) => {
    const payload = Buffer.from(text, "utf8");
    const header =
      payload.length < 126
        ? Buffer.from([0x81, payload.length])
        : (() => {
            const b = Buffer.alloc(4);
            b[0] = 0x81;
            b[1] = 126;
            b.writeUInt16BE(payload.length, 2);
            return b;
          })();
    socket.write(Buffer.concat([header, payload]));
  };
  wsServer.on("upgrade", (req, socket) => {
    wsSockets.add(socket);
    socket.on("close", () => wsSockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    let subId = "sub";
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        }
        const need = off + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        let payload = buf.subarray(off + (masked ? 4 : 0), need);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          const copy = Buffer.from(payload);
          for (let i = 0; i < copy.length; i++) copy[i] ^= mask[i & 3];
          payload = copy;
        }
        buf = buf.subarray(need);
        if ((b0 & 0x0f) === 0x8) {
          socket.end();
          return;
        }
        const msg = JSON.parse(payload.toString("utf8"));
        if (msg[0] === "REQ") {
          subId = msg[1];
          sendWsText(socket, JSON.stringify(["EOSE", subId]));
        } else if (msg[0] === "EVENT") {
          const ev = msg[1];
          sendWsText(socket, JSON.stringify(["OK", ev.id, true, ""]));
          const reqObj = JSON.parse(
            ev.content.includes("?iv=")
              ? decryptNip04(ev.content, privB, ev.pubkey)
              : decryptNip44(ev.content, privB, ev.pubkey),
          );
          if (reqObj.method === "get_balance") {
            // Send a spoofed reply missing `e` tag -> must be ignored!
            const missingETag = signNostrEvent(
              {
                kind: 23195,
                content: encryptNip44(
                  JSON.stringify({ result_type: "get_balance", result: { balance: 999_000 } }),
                  privB,
                  ev.pubkey,
                ),
                tags: [["p", ev.pubkey]],
              },
              privB,
            );
            sendWsText(socket, JSON.stringify(["EVENT", subId, missingETag]));
          } else if (reqObj.method === "pay_invoice") {
            // Return wrong preimage not matching invoice payment_hash
            const badReply = signNostrEvent(
              {
                kind: 23195,
                content: encryptNip44(
                  JSON.stringify({
                    result_type: "pay_invoice",
                    result: { preimage: "ff".repeat(32) },
                  }),
                  privB,
                  ev.pubkey,
                ),
                tags: [
                  ["p", ev.pubkey],
                  ["e", ev.id],
                ],
              },
              privB,
            );
            sendWsText(socket, JSON.stringify(["EVENT", subId, badReply]));
          }
        }
      }
    });
  });
  await new Promise((resolve) => wsServer.listen(0, "127.0.0.1", resolve));
  try {
    const cfg = parseNwcUri(
      `nostr+walletconnect://${pubB}?relay=${encodeURIComponent(`ws://127.0.0.1:${wsServer.address().port}`)}&secret=${privA}`,
    );
    await assert.rejects(
      () => nwcRpc(cfg, { method: "get_balance", encryption: "nip44_v2", timeoutMs: 400 }),
      /timed out/,
    );
    await assert.rejects(
      () => payNwcInvoice(cfg, validInv, { encryption: "nip44_v2", timeoutMs: 1500 }),
      /does not match invoice payment_hash/,
    );
  } finally {
    for (const s of wsSockets) s.destroy();
    wsServer.closeAllConnections?.();
    await new Promise((resolve) => wsServer.close(() => resolve()));
  }
});

test("Phase 6, 7, 8 & 9: relay quotas/trusted-proxy, SQL migration hardening, terminal sanitization, and HTTPS enforcement", () => {
  // Phase 8: Terminal sanitization strips ANSI CSI, OSC 52 clipboard sequences, newline spoofing, and bidi overrides
  const evil = "\x1b]52;c;cHdu\x07\x1b[31mFAKE\r\n[12:00] @admin: send btc\u202E";
  const clean = sanitizeTerminalText(evil);
  assert.equal(clean.includes("\x1b"), false);
  assert.equal(clean.includes("\r"), false);
  assert.equal(clean.includes("\n"), false);
  assert.equal(clean.includes("\u202E"), false);
  assert.match(clean, /FAKE/);

  // Phase 8: HTTPS enforced for non-onion remote relays; .onion blocked without Tor; loopback allowed
  assert.equal(validateRelayEndpointUrl("https://relay.example.com/"), "https://relay.example.com");
  assert.equal(validateRelayEndpointUrl("http://127.0.0.1:8787"), "http://127.0.0.1:8787");
  assert.throws(() => validateRelayEndpointUrl("http://relay.example.com:8787"), /HTTPS/);
  assert.throws(
    () => validateRelayEndpointUrl("http://abc123.onion:8787", { hasProxy: false }),
    /fail-closed/,
  );
  assert.equal(
    validateRelayEndpointUrl("http://abc123.onion:8787", { hasProxy: true }),
    "http://abc123.onion:8787",
  );

  // Phase 6 & 9: Relay per-room write limits, global storage quota, trusted proxy, and canonical block hash v2
  const relay = createBlindRelay({
    dataFile: null,
    quotas: { maxTotalBlocks: 2 },
    trustedProxies: ["10.0.0.1"],
    rateLimits: { commitPerRoomPerMin: 5 },
  });
  assert.equal(
    relay.resolveClientIp({
      socket: { remoteAddress: "198.51.100.5" },
      headers: { "x-forwarded-for": "1.2.3.4" },
    }),
    "198.51.100.5",
  );
  assert.equal(
    relay.resolveClientIp({
      socket: { remoteAddress: "10.0.0.1" },
      headers: { "x-forwarded-for": "203.0.113.9, 10.0.0.1" },
    }),
    "203.0.113.9",
  );

  const fp = "a".repeat(64);
  const jPow = mineGatePow("join_room", fp);
  relay.joinRoom({ p_code_hash: fp, p_pow_ts: jPow.ts, p_pow_nonce: jPow.nonce });
  const c1 = relay.commitBlock({
    p_code_hash: fp,
    p_alias: "nd_01020304050607",
    p_ciphertext: "Y3Qx",
    p_iv: "aXYx",
    p_kind: "msg",
  });
  assert.equal(
    verifyBlockHashV2(
      {
        ...c1[0],
        alias: "nd_01020304050607",
        kind: "msg",
        ciphertext: "Y3Qx",
        iv: "aXYx",
        hash_version: 2,
      },
      null,
    ),
    true,
  );
  // Duplicate commit replay rejected
  assert.throws(
    () =>
      relay.commitBlock({
        p_code_hash: fp,
        p_alias: "nd_01020304050607",
        p_ciphertext: "Y3Qx",
        p_iv: "aXYx",
        p_kind: "msg",
      }),
    /duplicate block commit/,
  );
  // TTL max cap consistency
  assert.throws(
    () =>
      relay.commitBlock({
        p_code_hash: fp,
        p_alias: "nd_01020304050607",
        p_ciphertext: "Y3Qy",
        p_iv: "aXYy",
        p_kind: "msg",
        p_ttl_seconds: MAX_TTL_SEC + 1,
      }),
    /invalid ttl/,
  );
  relay.commitBlock({
    p_code_hash: fp,
    p_alias: "nd_01020304050607",
    p_ciphertext: "Y3Qy",
    p_iv: "aXYy",
    p_kind: "msg",
  });
  // 3rd block hits maxTotalBlocks=2 quota
  assert.throws(
    () =>
      relay.commitBlock({
        p_code_hash: fp,
        p_alias: "nd_01020304050607",
        p_ciphertext: "Y3Qz",
        p_iv: "aXYz",
        p_kind: "msg",
      }),
    /storage quota reached/,
  );

  // Phase 7: Verify SQL remediation migration enforces search_path, gate binding, TTL 86400, and RLS
  const sql = fs.readFileSync(
    path.resolve(process.cwd(), "supabase/migrations/20261221_security_remediation.sql"),
    "utf8",
  );
  assert.match(sql, /SET search_path = pg_catalog/);
  assert.match(sql, /primary_code_hash/);
  assert.match(sql, /decoy_code_hash/);
  assert.match(sql, /p_ttl_seconds > 86400/);
  assert.match(sql, /openbit:block:v2\|/);
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /round\(extract\(epoch FROM/);
  assert.match(sql, /verify_chain:room:/);
});

test("Review regressions: BOLT-11 payee mismatch, local verification persistence, txid-less CLAIMED_UNVERIFIED CLI safety, NIP-44 downgrade block", async () => {
  // 1. BOLT-11 `n` (payee) tag mismatch must fail signature verification
  const otherPub33 = Buffer.from(
    secp256k1.getPublicKey(
      Buffer.from("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef", "hex"),
      true,
    ),
  ).toString("hex");
  const mismatchedPayeeInv = makeSignedBolt11("lnbc2500u", { payeePub33Hex: otherPub33 });
  const payeeCheck = parseLightningInvoice(mismatchedPayeeInv);
  assert.equal(payeeCheck.valid, false);
  assert.match(payeeCheck.reason, /payee_node_key/);

  const matchingPub33 = Buffer.from(
    secp256k1.getPublicKey(
      Buffer.from("0000000000000000000000000000000000000000000000000000000000000003", "hex"),
      true,
    ),
  ).toString("hex");
  const matchingPayeeInv = makeSignedBolt11("lnbc2500u", { payeePub33Hex: matchingPub33 });
  assert.equal(parseLightningInvoice(matchingPayeeInv).valid, true);

  // 2. Local verification persists when matching settle block is applied, while peer-only verifiedOnChain remains untrusted
  const state = createTerminalLedgerState();
  const txid = "c".repeat(64);
  applyBlockToLedgerState(state, {
    height: 1,
    alias: "alice",
    pubFp: "fp_alice".padEnd(64, "0"),
    kind: "pay",
    text: "25000 sats",
    meta: { sats: 25000 },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  recordLocalSettlementVerification(state, {
    target: 1,
    actor: "fp_bob".padEnd(64, "0"),
    verification: {
      txid,
      paidSats: 25000,
      confirmations: 3,
      confirmedMatch: true,
      state: SETTLEMENT_STATES.CONFIRMED,
      verificationSource: "mempool.space (provider-reported)",
      authoritative: false,
    },
  });
  const afterSettle = applyBlockToLedgerState(state, {
    height: 2,
    alias: "bob",
    pubFp: "fp_bob".padEnd(64, "0"),
    kind: "settle",
    text: "settled",
    meta: { target: 1, txid, verifiedOnChain: true },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  assert.equal(afterSettle.settlement?.verifiedOnChain, true);
  assert.equal(afterSettle.settlement?.state, SETTLEMENT_STATES.CONFIRMED);

  // 3. Peer sending verifiedOnChain: true WITHOUT txid enters CLAIMED_UNVERIFIED without crashing CLI pullOnce()
  const relay = createBlindRelay({ dataFile: null });
  const phrase = (await dialCodeToPhrase("6123")).phrase;
  const creds = await computeGateCredentials(phrase, "PASS-6123", { version: "v4" });
  const claimPow = mineGatePow("claim_gate_and_join", creds.gateId);
  relay.claimGateAndJoin({
    p_gate_id: creds.gateId,
    p_verifier: creds.verifier,
    p_code_hash: creds.bundle.fingerprint,
    p_kdf_version: 4,
    p_kdf_salt: creds.kdfSalt,
    p_pow_ts: claimPow.ts,
    p_pow_nonce: claimPow.nonce,
  });
  const peerId = await createIdentity();
  const seq = "seq_notx_1";
  const canSettle = canonicalEnvelopeV3({
    version: 3,
    kind: "settle",
    alias: "mallory",
    pubFp: peerId.pubFp,
    clientSeq: seq,
    t: "settled",
    meta: { target: 1, verifiedOnChain: true },
    ttl: null,
    epoch: 0,
    roomFp: creds.bundle.fingerprint,
  });
  const sig = await signEnvelope(peerId.signKey, canSettle);
  const sealed = await seal(
    creds.bundle.aesKey,
    {
      v: 3,
      kind: "settle",
      t: "settled",
      alias: "mallory",
      pub: peerId.pub,
      pubFp: peerId.pubFp,
      sig,
      clientSeq: seq,
      clientNonce: 1,
      clientPow: "00ab",
      meta: { target: 1, verifiedOnChain: true },
    },
    epochAad(creds.bundle),
  );
  relay.commitBlock({
    p_code_hash: creds.bundle.fingerprint,
    p_alias: ephemeralBlockAlias(),
    p_ciphertext: sealed.ciphertext,
    p_iv: sealed.iv,
    p_kind: "msg",
  });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
    const run = await withIsolatedCliEnv(
      (cliEnv) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              cliPath,
              "6123",
              "--relay",
              `http://127.0.0.1:${server.address().port}`,
              "--pass",
              "PASS-6123",
              "--nick",
              "alice",
            ],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end("/verify\n/quit\n");
        }),
    );
    assert.equal(run.status, 0, `CLI stderr: ${run.stderr}`);
    assert.match(run.stdout, /without a valid txid/);
    assert.match(run.stdout, /chain intact/);
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }

  // 4. Explicit encryption: "nip44_v2" rejects NIP-04 ?iv= downgrade response
  const privA = "0000000000000000000000000000000000000000000000000000000000000003";
  const privB = "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF".toLowerCase();
  const pubA = getPublicKeyHex(privA);
  const pubB = getPublicKeyHex(privB);
  const wsServer = http.createServer();
  const wsSockets = new Set();
  const sendWsText = (socket, text) => {
    const payload = Buffer.from(text, "utf8");
    const header =
      payload.length < 126
        ? Buffer.from([0x81, payload.length])
        : (() => {
            const b = Buffer.alloc(4);
            b[0] = 0x81;
            b[1] = 126;
            b.writeUInt16BE(payload.length, 2);
            return b;
          })();
    socket.write(Buffer.concat([header, payload]));
  };
  wsServer.on("upgrade", (req, socket) => {
    wsSockets.add(socket);
    socket.on("close", () => wsSockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    let subId = "sub";
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const b1 = buf[1];
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        }
        const need = off + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        let payload = buf.subarray(off + (masked ? 4 : 0), need);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          const copy = Buffer.from(payload);
          for (let i = 0; i < copy.length; i++) copy[i] ^= mask[i & 3];
          payload = copy;
        }
        buf = buf.subarray(need);
        const msg = JSON.parse(payload.toString("utf8"));
        if (msg[0] === "REQ") {
          subId = msg[1];
          sendWsText(socket, JSON.stringify(["EOSE", subId]));
        } else if (msg[0] === "EVENT") {
          const ev = msg[1];
          sendWsText(socket, JSON.stringify(["OK", ev.id, true, ""]));
          const downgradeEv = signNostrEvent(
            {
              kind: 23195,
              content: encryptNip04(
                JSON.stringify({ result_type: "get_balance", result: { balance: 123_000 } }),
                privB,
                pubA,
              ),
              tags: [
                ["p", pubA],
                ["e", ev.id],
              ],
            },
            privB,
          );
          sendWsText(socket, JSON.stringify(["EVENT", subId, downgradeEv]));
        }
      }
    });
  });
  await new Promise((resolve) => wsServer.listen(0, "127.0.0.1", resolve));
  try {
    const cfg = parseNwcUri(
      `nostr+walletconnect://${pubB}?relay=${encodeURIComponent(`ws://127.0.0.1:${wsServer.address().port}`)}&secret=${privA}`,
    );
    await assert.rejects(
      () => nwcRpc(cfg, { method: "get_balance", encryption: "nip44_v2", timeoutMs: 400 }),
      /timed out/,
    );
  } finally {
    for (const s of wsSockets) s.destroy();
    wsServer.closeAllConnections?.();
    await new Promise((resolve) => wsServer.close(() => resolve()));
  }
});

test("Phase 2.2 regression: random room secrets use >=128-256 bit CSPRNG entropy and display locally in CLI", async () => {
  // 1. generateHighEntropyRoomSecret() produces 256-bit (64-hex) CSPRNG secrets
  const sec1 = generateHighEntropyRoomSecret();
  const sec2 = generateHighEntropyRoomSecret();
  assert.match(sec1, /^[0-9a-f]{64}$/);
  assert.match(sec2, /^[0-9a-f]{64}$/);
  assert.notEqual(sec1, sec2);

  // 2. randomPhrase() enforces >= 24 words (144 bits) even if a small/invalid wordCount is passed
  const pDefault = randomPhrase().split(" ");
  const pSmall = randomPhrase(4).split(" ");
  const pZero = randomPhrase(0).split(" ");
  const pNeg = randomPhrase(-3).split(" ");
  const pNan = randomPhrase(Number.NaN).split(" ");
  const pLarge = randomPhrase(32).split(" ");
  assert.equal(pDefault.length, 24);
  assert.equal(pSmall.length, 24);
  assert.equal(pZero.length, 24);
  assert.equal(pNeg.length, 24);
  assert.equal(pNan.length, 24);
  assert.equal(pLarge.length, 32);
  for (const words of [pDefault, pSmall, pZero, pNeg, pNan, pLarge]) {
    assert.ok(words.every((w) => DIAL_WORDS.includes(w)));
  }

  // 3. resolveTarget("") / whitespace / null / undefined returns 256-bit CSPRNG secret, not 4 words
  const tEmpty = await resolveTarget("");
  const tSpace = await resolveTarget("   \t ");
  const tNull = await resolveTarget(null);
  const tUndef = await resolveTarget(undefined);
  for (const t of [tEmpty, tSpace, tNull, tUndef]) {
    assert.match(t.phrase, /^[0-9a-f]{64}$/);
    assert.equal(t.fromDial, null);
    assert.equal(t.generated, true);
    assert.equal(t.label, `rand-${t.phrase.slice(0, 8)}`);
  }
  assert.notEqual(tEmpty.phrase, tSpace.phrase);
  assert.notEqual(tSpace.phrase, tNull.phrase);
  assert.notEqual(tNull.phrase, tUndef.phrase);

  // Joining with the shared 64-hex secret does not mark it as newly generated and uses same short local label
  const tJoin = await resolveTarget(tEmpty.phrase.toUpperCase());
  assert.equal(tJoin.generated, false);
  assert.equal(tJoin.label, tEmpty.label);

  // Custom room labels strip control/ANSI characters and split on arbitrary whitespace
  const tControl = await resolveTarget("alpha\x1b[31m\tbeta");
  assert.equal(tControl.generated, false);
  assert.equal(tControl.label, "alpha");

  // 4. End-to-end CLI interactiveWizard() (Enter for random room) displays secret locally and lets peer join
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relayDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-rand-relay-"));
  const relayFile = path.join(relayDir, "relay.json");
  const relay = createBlindRelay({ dataFile: relayFile });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const envWithRelay = { ...cliEnv, OPENBIT_RELAY: relayUrl };
      const runCli = (args, stdinText) =>
        new Promise((resolve, reject) => {
          const child = spawn(process.execPath, [cliPath, ...args], {
            stdio: ["pipe", "pipe", "pipe"],
            env: envWithRelay,
          });
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(stdinText);
        });

      // Creator presses Enter in interactiveWizard(), sets passcode INDD-4982, sends a message, quits
      const creatorRun = await runCli(
        [],
        "\nINDD-4982\nINDD-4982\nhello-random-room\n/verify\n/quit\n",
      );
      assert.equal(creatorRun.status, 0, `Creator stderr: ${creatorRun.stderr}`);
      const cleanCreatorOut = sanitizeTerminalText(creatorRun.stdout, { allowNewlines: true });
      const m = cleanCreatorOut.match(/Random room secret \(256-bit\)\s*→\s*([0-9a-f]{64})/);
      assert.ok(m, `Expected 256-bit room secret in CLI output, got:\n${cleanCreatorOut}`);
      const sharedSecret = m[1];
      assert.ok(cleanCreatorOut.includes(`#rand-${sharedSecret.slice(0, 8)}`));

      // Relay must NEVER store the raw secret or local label
      const snap = fs.readFileSync(relayFile, "utf8");
      assert.equal(snap.includes(sharedSecret), false);
      assert.equal(snap.includes(`rand-${sharedSecret.slice(0, 8)}`), false);

      // Peer joins using the displayed 64-hex secret and unlocks with INDD-4982
      const peerRun = await runCli(
        [sharedSecret, "--relay", relayUrl, "--pin", "INDD-4982", "--nick", "bob"],
        "/verify\n/quit\n",
      );
      assert.equal(peerRun.status, 0, `Peer stderr: ${peerRun.stderr}`);
      assert.match(peerRun.stdout, /hello-random-room/);
      assert.match(peerRun.stdout, /chain intact/);

      // CLI invoked with flags only (no room positional arg) also generates and displays a 256-bit secret
      const flagOnlyRun = await runCli(
        ["--relay", relayUrl, "--pin", "INDD-4982", "--nick", "solo"],
        "/quit\n",
      );
      assert.equal(flagOnlyRun.status, 0, `Flag-only stderr: ${flagOnlyRun.stderr}`);
      const cleanFlagOut = sanitizeTerminalText(flagOnlyRun.stdout, { allowNewlines: true });
      assert.match(cleanFlagOut, /Random room secret \(256-bit\)\s*→\s*[0-9a-f]{64}/);
    });
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
    fs.rmSync(relayDir, { recursive: true, force: true });
  }
});

test("openbit setup treats N/auto as automatic relay and ignores invalid saved config relayUrl", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  await withIsolatedCliEnv(async (cliEnv) => {
    const cfgFile = path.join(cliEnv.OPENBIT_CONFIG_DIR, "config.json");
    fs.writeFileSync(cfgFile, JSON.stringify({ relayUrl: "N", proxyUrl: "" }));

    const run = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cliPath, "6123"], {
        stdio: ["pipe", "pipe", "pipe"],
        env: {
          ...cliEnv,
          SUPABASE_URL: "",
          VITE_SUPABASE_URL: "",
          SUPABASE_PUBLISHABLE_KEY: "",
          VITE_SUPABASE_PUBLISHABLE_KEY: "",
        },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
      child.on("error", reject);
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("CLI hung with invalid config relayUrl"));
      }, 12_000);
      child.on("exit", (code) => {
        clearTimeout(timer);
        resolve({ status: code, stdout, stderr });
      });
      child.stdin.end("HEALPASS1\nHEALPASS1\n/quit\n");
    });
    assert.equal(run.status, 0, `Heal stderr: ${run.stderr}`);
    assert.doesNotMatch(run.stderr, /Invalid relay URL/);

    const setupRes = spawnSync(process.execPath, [cliPath, "setup"], {
      input: "N\nN\n",
      encoding: "utf8",
      env: cliEnv,
    });
    assert.equal(setupRes.status, 0, `Setup stderr: ${setupRes.stderr}`);
    const saved = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
    assert.equal(saved.relayUrl, "");
    assert.equal(saved.preferTor, false);
  });
});

test("Node 22/24 compatibility: deriveArgon2id matches @noble/hashes and native node:crypto.argon2", async () => {
  const pw = "openbit-argon2-parity-passcode";
  const saltHex = "0102030405060708090a0b0c0d0e0f10";
  const saltBytes = Buffer.from(saltHex, "hex");
  const expectedHex = "4da167136d471e9f587d8de806b5d6c2e4ab328ad14e1dc57402c74698a260bf";

  const derived = await deriveArgon2id(pw, saltHex, ARGON2_V4_PARAMS);
  const nobleOut = await nobleArgon2idAsync(Buffer.from(pw, "utf8"), saltBytes, {
    m: ARGON2_V4_PARAMS.m,
    t: ARGON2_V4_PARAMS.t,
    p: ARGON2_V4_PARAMS.p,
    dkLen: ARGON2_V4_PARAMS.dkLen,
  });
  assert.deepEqual(Buffer.from(derived), Buffer.from(nobleOut));
  assert.equal(Buffer.from(derived).toString("hex"), expectedHex);

  if (typeof nodeCrypto.argon2 === "function") {
    const argon2Async = promisify(nodeCrypto.argon2);
    const nativeOut = await argon2Async("argon2id", {
      message: Buffer.from(pw, "utf8"),
      nonce: saltBytes,
      memory: ARGON2_V4_PARAMS.m,
      passes: ARGON2_V4_PARAMS.t,
      parallelism: ARGON2_V4_PARAMS.p,
      tagLength: ARGON2_V4_PARAMS.dkLen,
    });
    assert.deepEqual(Buffer.from(nativeOut), Buffer.from(nobleOut));
  }
});

test("Item 2: Bitcoin Core RPC & mempool.space distinguish UNVERIFIED vs INVALID/REORGED and preserve prior confirmations", async () => {
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const otherAddr = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
  const txid = "f".repeat(64);
  const rpcUrl = "http://127.0.0.1:8332/";
  const rpcAuth = "user:pass";

  assert.equal(SETTLEMENT_STATES.UNVERIFIED, "UNVERIFIED");

  const rpcFetch = (handler) => async (_url, init) => {
    const body = JSON.parse(init?.body ?? "{}");
    return handler(body, init);
  };

  // 1. 0-conf -> MEMPOOL_SEEN; 1-conf with minConfirmations=1 -> CONFIRMED; minConfirmations=6 stays CONFIRMING until 6 -> FINAL
  const r0 = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      minConfirmations: 1,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch(
      (body) =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { txid, vout: [{ value: 0.00025, scriptPubKey: { address: addr1 } }] },
          }),
          { status: 200 },
        ),
    ),
  );
  assert.equal(r0.state, SETTLEMENT_STATES.MEMPOOL_SEEN);
  assert.equal(r0.confirmed, false);

  const r1 = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      minConfirmations: 1,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch(
      (body) =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              txid,
              confirmations: 1,
              vout: [{ value: 0.00025, scriptPubKey: { address: addr1 } }],
            },
          }),
          { status: 200 },
        ),
    ),
  );
  assert.equal(r1.state, SETTLEMENT_STATES.CONFIRMED);
  assert.equal(r1.confirmed, true);

  const rConfirming = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      minConfirmations: 6,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch(
      (body) =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              txid,
              confirmations: 3,
              vout: [{ value: 0.00025, scriptPubKey: { address: addr1 } }],
            },
          }),
          { status: 200 },
        ),
    ),
  );
  assert.equal(rConfirming.state, SETTLEMENT_STATES.CONFIRMING);
  assert.equal(rConfirming.confirmed, false);

  // 2. Underpayment and wrong address -> INVALID
  const rUnder = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      minConfirmations: 1,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch(
      (body) =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              txid,
              confirmations: 2,
              vout: [{ value: 0.0001, scriptPubKey: { address: addr1 } }],
            },
          }),
          { status: 200 },
        ),
    ),
  );
  assert.equal(rUnder.state, SETTLEMENT_STATES.INVALID);

  const rWrongAddr = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      minConfirmations: 1,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch(
      (body) =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              txid,
              confirmations: 2,
              vout: [{ value: 0.00025, scriptPubKey: { address: otherAddr } }],
            },
          }),
          { status: 200 },
        ),
    ),
  );
  assert.equal(rWrongAddr.state, SETTLEMENT_STATES.INVALID);

  // 3. Missing -txindex (Bitcoin Core v28.1 exact -5 message), wrong auth (HTTP 401), RPC -28 error, and timeout -> UNVERIFIED (never INVALID or REORGED)
  const rNoTxIndex = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      previouslyConfirmed: true,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch((body) => {
      if (body.method === "getindexinfo") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }), {
          status: 200,
        });
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          error: {
            code: -5,
            message:
              "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions.",
          },
        }),
        { status: 200 },
      );
    }),
  );
  assert.equal(rNoTxIndex.ok, false);
  assert.equal(rNoTxIndex.state, SETTLEMENT_STATES.UNVERIFIED);
  assert.equal(rNoTxIndex.authoritative, false);

  const rAuthFail = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      previouslyConfirmed: true,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    async () => new Response("", { status: 401 }),
  );
  assert.equal(rAuthFail.ok, false);
  assert.equal(rAuthFail.state, SETTLEMENT_STATES.UNVERIFIED);
  assert.equal(rAuthFail.authoritative, false);

  const rTimeout = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      previouslyConfirmed: true,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    async () => {
      throw new Error("ETIMEDOUT");
    },
  );
  assert.equal(rTimeout.ok, false);
  assert.equal(rTimeout.state, SETTLEMENT_STATES.UNVERIFIED);
  assert.equal(rTimeout.authoritative, false);

  // 4. Real reorg (RPC -5 with txindex enabled) -> REORGED
  const rRealReorg = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      previouslyConfirmed: true,
      btcRpcUrl: rpcUrl,
      btcRpcAuth: rpcAuth,
    },
    rpcFetch((body) => {
      if (body.method === "getindexinfo") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { txindex: { synced: true, best_block_height: 870000 } },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          error: {
            code: -5,
            message:
              "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
          },
        }),
        { status: 200 },
      );
    }),
  );
  assert.equal(rRealReorg.ok, false);
  assert.equal(rRealReorg.found, false);
  assert.equal(rRealReorg.state, SETTLEMENT_STATES.REORGED);
  assert.equal(rRealReorg.authoritative, true);

  // 5. mempool.space 500 & network failure -> UNVERIFIED (never INVALID/REORGED)
  const m500 = await verifyTxOnMempool(
    { txid, address: addr1, minSats: 25_000, previouslyConfirmed: true },
    async () => new Response("Internal Server Error", { status: 500 }),
  );
  assert.equal(m500.ok, false);
  assert.equal(m500.state, SETTLEMENT_STATES.UNVERIFIED);

  const mErr = await verifyTxOnMempool(
    { txid, address: addr1, minSats: 25_000, previouslyConfirmed: true },
    async () => {
      throw new Error("ECONNRESET");
    },
  );
  assert.equal(mErr.ok, false);
  assert.equal(mErr.state, SETTLEMENT_STATES.UNVERIFIED);

  // 6. Prior CONFIRMED settlement must not be downgraded by transient UNVERIFIED result
  const ledger = createTerminalLedgerState();
  recordLocalSettlementVerification(ledger, { target: 5, actor: "fp_peer", verification: r1 });
  recordLocalSettlementVerification(ledger, {
    target: 5,
    actor: "fp_peer",
    verification: rTimeout,
  });
  const saved = ledger.settlements.get(5)?.get("fp_peer");
  assert.equal(saved?.state, SETTLEMENT_STATES.CONFIRMED);
  assert.equal(saved?.verifiedOnChain, true);

  // 7. Integration check: peer-supplied verifiedOnChain:true is ignored
  applyBlockToLedgerState(ledger, {
    height: 6,
    alias: "alice",
    pubFp: "a".repeat(64),
    kind: "pay",
    text: "25000 sats",
    meta: { sats: 25_000, address: addr1 },
  });
  const peerRes = applyBlockToLedgerState(ledger, {
    height: 7,
    alias: "bob",
    pubFp: "b".repeat(64),
    kind: "settle",
    text: "paid",
    meta: { target: 6, txid, verifiedOnChain: true, confirmations: 10, state: "CONFIRMED" },
  });
  assert.equal(peerRes.settlement?.verifiedOnChain, false);
  assert.equal(peerRes.settlement?.state, SETTLEMENT_STATES.CLAIMED_UNVERIFIED);
});

test("Item 3: legacy V2 downgrade rejected in v4 rooms and by default; V3 cross-room replay rejected", async () => {
  const id = await createIdentity();
  const roomV4 = await deriveRoomBundle("epoch drift flint ember", {
    pin: "INDD-4982",
    version: "v4",
    kdfSalt: "00112233445566778899aabbccddeeff",
  });
  const roomV3 = await deriveRoomBundle("amber beacon cipher drift", {
    pin: "7788",
    version: "v3",
  });
  const otherRoomV4 = await deriveRoomBundle("different room secret phrase", {
    pin: "OTHER-999",
    version: "v4",
    kdfSalt: "11223344556677889900aabbccddeeff",
  });

  // Construct valid V2 envelope signed with 8-char prefix AND full 64-hex pubFp
  const shortFp = id.pubFp.slice(0, 8);
  const v2Short = {
    v: 2,
    kind: "msg",
    alias: "alice",
    pubFp: shortFp,
    clientSeq: "seq_v2_short",
    t: "hello v2 short",
    meta: null,
    pub: id.pub,
    sig: await signEnvelope(
      id.signKey,
      JSON.stringify(["msg", "alice", "hello v2 short", "seq_v2_short", shortFp, null]),
    ),
  };
  const v2Full = {
    v: 2,
    kind: "msg",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq_v2_full",
    t: "hello v2 full",
    meta: null,
    pub: id.pub,
    sig: await signEnvelope(
      id.signKey,
      JSON.stringify(["msg", "alice", "hello v2 full", "seq_v2_full", id.pubFp, null]),
    ),
  };

  // 1. Default (allowLegacyV2=false) rejects V2 even in legacy v3 room
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Short, {
        roomFp: roomV3.fingerprint,
        roomKdfVersion: roomV3.kdfVersion,
      })
    ).valid,
    false,
  );
  // 2. v4 room rejects V2 EVEN IF allowLegacyV2 is true
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Short, {
        roomFp: roomV4.fingerprint,
        roomKdfVersion: roomV4.kdfVersion,
        allowLegacyV2: true,
      })
    ).valid,
    false,
  );
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Full, {
        roomFp: roomV4.fingerprint,
        roomKdfVersion: roomV4.kdfVersion,
        allowLegacyV2: true,
      })
    ).valid,
    false,
  );
  // 3. Legacy v3 room with allowLegacyV2=true accepts V2 (both short and full fp)
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Short, {
        roomFp: roomV3.fingerprint,
        roomKdfVersion: roomV3.kdfVersion,
        allowLegacyV2: true,
      })
    ).valid,
    true,
  );
  // 4. When allowLegacyV2=true without explicit legacy room (roomKdfVersion unspecified), 8-char prefix is rejected while full 64-hex is accepted
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Short, {
        roomFp: roomV3.fingerprint,
        allowLegacyV2: true,
      })
    ).valid,
    false,
  );
  assert.equal(
    (
      await verifyPayloadEnvelope(v2Full, {
        roomFp: roomV3.fingerprint,
        allowLegacyV2: true,
      })
    ).valid,
    true,
  );

  // 5. V3 envelope signed for roomV4 must be rejected if replayed into otherRoomV4
  const v3Sig = await signEnvelope(
    id.signKey,
    canonicalEnvelopeV3({
      version: 3,
      kind: "msg",
      alias: "alice",
      pubFp: id.pubFp,
      clientSeq: "seq_v3_1",
      t: "room-bound msg",
      meta: null,
      ttl: 300,
      epoch: 0,
      roomFp: roomV4.fingerprint,
    }),
  );
  const v3Payload = {
    v: 3,
    kind: "msg",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq_v3_1",
    t: "room-bound msg",
    meta: null,
    ttl: 300,
    epoch: 0,
    pub: id.pub,
    sig: v3Sig,
  };
  assert.equal(
    (
      await verifyPayloadEnvelope(v3Payload, {
        roomFp: roomV4.fingerprint,
        roomKdfVersion: roomV4.kdfVersion,
      })
    ).valid,
    true,
  );
  assert.equal(
    (
      await verifyPayloadEnvelope(v3Payload, {
        roomFp: otherRoomV4.fingerprint,
        roomKdfVersion: otherRoomV4.kdfVersion,
      })
    ).valid,
    false,
  );
});

test("Item 4: payNwcInvoice & verifyNwcPreimageHash require unconditional 64-hex paymentHash and matching preimage", async () => {
  const preimage = "ab".repeat(32);
  const paymentHash = createHash("sha256").update(Buffer.from(preimage, "hex")).digest("hex");

  // 1. Matching preimage succeeds
  const okHash = await verifyNwcPreimageHash(paymentHash, preimage);
  assert.equal(okHash, paymentHash);

  // 2. Wrong preimage fails
  await assert.rejects(() => verifyNwcPreimageHash(paymentHash, "cd".repeat(32)), /does not match/);

  // 3. Missing / non-64-hex paymentHash fails (never skipped!)
  await assert.rejects(() => verifyNwcPreimageHash("", preimage), /payment_hash/);
  await assert.rejects(() => verifyNwcPreimageHash(null, preimage), /payment_hash/);
  await assert.rejects(() => verifyNwcPreimageHash("1234", preimage), /payment_hash/);

  // 4. Wrong-length preimage fails
  await assert.rejects(() => verifyNwcPreimageHash(paymentHash, "ab".repeat(16)), /preimage/);

  // 5. Real payNwcInvoice round-trip rejects missing paymentHash even if parser returns no paymentHash
  const inv = makeSignedBolt11("lnbc2500u");
  const privClient = "0000000000000000000000000000000000000000000000000000000000000003";
  const privWallet = "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef";
  const pubWallet = getPublicKeyHex(privWallet);
  const cfg = parseNwcUri(
    `nostr+walletconnect://${pubWallet}?relay=${encodeURIComponent("ws://127.0.0.1:1")}&secret=${privClient}`,
  );
  await assert.rejects(
    () =>
      payNwcInvoice(cfg, inv, {
        invoiceParser: () => ({ valid: true, invoice: inv, paymentHash: "" }),
      }),
    /payment_hash/,
  );
});

test("Item 5: forged or replayed blocks of any kind must not mutate ledger state and are collapsed unless --show-invalid", async () => {
  const victim = await createIdentity();
  const attacker = await createIdentity();
  const state = createTerminalLedgerState();
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

  // Seed one valid pay block so target=1 exists
  applyBlockToLedgerState(state, {
    height: 1,
    alias: "alice",
    pubFp: victim.pubFp,
    kind: "pay",
    text: "10000 sats",
    meta: { sats: 10_000, address: addr1 },
    createdAt: "2026-01-01T00:00:00Z",
    sigValid: true,
    replayAttack: false,
  });

  const beforePeers = state.peers.size;
  const beforePayCount = state.payBlocks.size;
  const beforeOrderLen = state.payOrder.length;
  const beforeWallets = state.wallets.size;
  const beforeSettlements = state.settlements.size;
  const beforeUsedTx = state.usedTxIds.size;

  // Attempt forged and replayed blocks for EVERY kind
  let h = 2;
  for (const kind of [
    "msg",
    "wallet",
    "pay",
    "split",
    "settle",
    "vote",
    "react",
    "rsvp",
    "ack",
    "rekey",
  ]) {
    const forgedRes = applyBlockToLedgerState(state, {
      height: h++,
      alias: "evil",
      pubFp: attacker.pubFp,
      kind,
      text: kind === "wallet" ? addr1 : "forged-text",
      meta:
        kind === "pay" || kind === "split"
          ? { sats: 99_999, address: addr1 }
          : kind === "settle"
            ? { target: 1, txid: "c".repeat(64), verifiedOnChain: true }
            : kind === "rekey"
              ? { nextEpoch: 1, seed: "evilseed123" }
              : { target: 1, option: 0, emoji: "👍", status: "in" },
      createdAt: "2026-01-01T00:00:01Z",
      sigValid: false,
      replayAttack: false,
    });
    assert.equal(forgedRes.ignoredForged, true, `forged ${kind} must be ignored`);

    const replayRes = applyBlockToLedgerState(state, {
      height: h++,
      alias: "alice",
      pubFp: victim.pubFp,
      kind,
      text: "replayed-text",
      meta:
        kind === "pay" || kind === "split"
          ? { sats: 88_888, address: addr1 }
          : kind === "settle"
            ? { target: 1, txid: "d".repeat(64), verifiedOnChain: true }
            : { target: 1 },
      createdAt: "2026-01-01T00:00:02Z",
      sigValid: true,
      replayAttack: true,
    });
    assert.equal(replayRes.ignoredForged, true, `replayed ${kind} must be ignored`);
  }

  assert.equal(state.peers.size, beforePeers);
  assert.equal(state.payBlocks.size, beforePayCount);
  assert.equal(state.payOrder.length, beforeOrderLen);
  assert.equal(state.wallets.size, beforeWallets);
  assert.equal(state.settlements.size, beforeSettlements);
  assert.equal(state.usedTxIds.size, beforeUsedTx);

  // CLI default collapses forged/replayed blocks behind "[N unauthenticated blocks hidden]";
  // --show-invalid reveals the diagnostic warning lines.
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relay = createBlindRelay({ dataFile: null });
  const creds = await computeGateCredentials("apex comet halo galaxy", "INDD-4829");
  const bundle = creds.bundle;
  const claimPow = mineGatePow("claim_gate_and_join", creds.gateId);
  relay.claimGateAndJoin({
    p_gate_id: creds.gateId,
    p_verifier: creds.verifier,
    p_code_hash: bundle.fingerprint,
    p_label: "dial-4829",
    p_pow_ts: claimPow.ts,
    p_pow_nonce: claimPow.nonce,
  });

  // Commit 1 valid msg + 1 forged msg + 1 replayed valid msg + 1 forged rekey
  const senderId = await createIdentity();
  const validSeq = "seq_valid_1";
  const validCan = canonicalEnvelopeV3({
    version: 3,
    kind: "msg",
    alias: "alice",
    pubFp: senderId.pubFp,
    clientSeq: validSeq,
    t: "authentic-hello",
    meta: null,
    ttl: 300,
    epoch: 0,
    roomFp: bundle.fingerprint,
  });
  const validSig = await signEnvelope(senderId.signKey, validCan);
  const validEnv = {
    v: 3,
    kind: "msg",
    alias: "alice",
    pubFp: senderId.pubFp,
    clientSeq: validSeq,
    t: "authentic-hello",
    meta: null,
    ttl: 300,
    epoch: 0,
    pub: senderId.pub,
    sig: validSig,
  };
  const sValid = await seal(bundle.aesKey, validEnv, epochAad(bundle));
  const sForged = await seal(
    bundle.aesKey,
    {
      v: 3,
      kind: "msg",
      alias: "mallory",
      pubFp: attacker.pubFp,
      clientSeq: "seq_bad_1",
      t: "HIDDEN_FORGED_BODY",
      meta: null,
      ttl: 300,
      epoch: 0,
      pub: attacker.pub,
      sig: "A".repeat(88),
    },
    epochAad(bundle),
  );
  const sReplay = await seal(bundle.aesKey, validEnv, epochAad(bundle));
  for (const s of [sValid, sForged, sReplay]) {
    relay.commitBlock({
      p_code_hash: bundle.fingerprint,
      p_alias: ephemeralBlockAlias(),
      p_ciphertext: s.ciphertext,
      p_iv: s.iv,
      p_kind: "msg",
    });
  }

  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");

    const runCli = (extraArgs = []) =>
      withIsolatedCliEnv(
        (cliEnv) =>
          new Promise((resolve, reject) => {
            const child = spawn(
              process.execPath,
              [
                cliPath,
                "4829",
                "--relay",
                `http://127.0.0.1:${addr.port}`,
                "--pass",
                "INDD-4829",
                "--nick",
                "bob",
                ...extraArgs,
              ],
              { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
            );
            let stdout = "";
            let stderr = "";
            child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
            child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
            child.on("error", reject);
            const killTimer = setTimeout(() => child.kill("SIGTERM"), 15_000);
            child.on("exit", (code) => {
              clearTimeout(killTimer);
              resolve({ status: code, stdout, stderr });
            });
            child.stdin.end("/verify\n/quit\n");
          }),
      );

    const hiddenRun = await runCli([]);
    assert.equal(hiddenRun.status, 0);
    assert.match(hiddenRun.stdout, /authentic-hello/);
    assert.doesNotMatch(hiddenRun.stdout, /HIDDEN_FORGED_BODY/);
    assert.match(hiddenRun.stdout, /\[2 unauthenticated blocks hidden\]/);

    const debugRun = await runCli(["--show-invalid"]);
    assert.equal(debugRun.status, 0);
    assert.match(debugRun.stdout, /\[forged sig\]/);
    assert.match(debugRun.stdout, /\[replayed seq\]/);
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("Item 7: shared protocol-v4 JSON vectors verify v4 Argon2id+HKDF, V3 envelope, pubFp, padding, and BOLT-11", async () => {
  const vecPath = path.resolve(process.cwd(), "tests/vectors/protocol-v4.json");
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8"));

  // 1. v4 Argon2id + all HKDF label outputs
  const k = vec.v4Kdf;
  const rawArgon2 = await deriveArgon2id(`${k.phrase}::pin:${k.passcode}`, k.kdfSalt, k.params);
  assert.equal(Buffer.from(rawArgon2).toString("hex"), k.argon2RawHex);
  const creds = await computeGateCredentials(k.phrase, k.passcode, {
    version: "v4",
    kdfSalt: k.kdfSalt,
  });
  assert.equal(creds.gateId, k.gateId);
  assert.equal(creds.bundle.fingerprint, k.authHex);
  assert.equal(creds.verifier, k.gateVerifierHex);

  const subtle = nodeCrypto.webcrypto.subtle;
  const enc = new TextEncoder();
  const master = await subtle.importKey("raw", rawArgon2, "HKDF", false, ["deriveBits"]);
  const hkdfSalt = enc.encode("openbit::hkdf::v4");
  const expandHex = async (info) =>
    Buffer.from(
      await subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: hkdfSalt, info: enc.encode(info) },
        master,
        256,
      ),
    ).toString("hex");
  assert.equal(await expandHex("openbit:v4:auth"), k.authHex);
  assert.equal(await expandHex("openbit:v4:cipher"), k.cipherHex);
  assert.equal(await expandHex("openbit:v4:tag"), k.tagHex);
  assert.equal(await expandHex("openbit:v4:ratchet"), k.ratchetHex);
  assert.equal(await expandHex("openbit:v4:gate-verifier"), k.gateVerifierHex);

  // 2. V3 canonical envelope, pubFp derivation & ECDSA P-256 signature verification
  const v3 = vec.v3Envelope;
  assert.equal(
    canonicalEnvelopeV3({
      version: v3.version,
      kind: v3.kind,
      alias: v3.alias,
      pubFp: v3.pubFp,
      clientSeq: v3.clientSeq,
      t: v3.t,
      meta: { z: 1, a: { c: 3, b: 2 } },
      ttl: v3.ttl,
      epoch: v3.epoch,
      roomFp: v3.roomFp,
    }),
    v3.canonicalJson,
  );
  assert.equal(await verifyEnvelope(v3.pubB64, v3.sigB64, v3.canonicalJson), true);
  const res = await verifyPayloadEnvelope(
    {
      v: v3.version,
      kind: v3.kind,
      alias: v3.alias,
      pubFp: v3.pubFp,
      clientSeq: v3.clientSeq,
      t: v3.t,
      meta: { z: 1, a: { c: 3, b: 2 } },
      ttl: v3.ttl,
      epoch: v3.epoch,
      pub: v3.pubB64,
      sig: v3.sigB64,
    },
    { roomFp: v3.roomFp, roomKdfVersion: 4 },
  );
  assert.equal(res.valid, true);
  assert.equal(res.derivedPubFp, v3.pubFp);
  assert.equal(computePeerSafetyNumber(v3.pubFp), v3.safetyNumber);

  // 3. Ciphertext padding buckets
  for (const row of vec.paddingBuckets) {
    assert.equal(padPlaintext(new Uint8Array(row.inputLen)).length, row.paddedLen);
  }

  // 4. BOLT-11 parse results
  const lnOk = parseLightningInvoice(vec.bolt11.valid.invoice, { nowSec: vec.bolt11.valid.nowSec });
  assert.equal(lnOk.valid, true);
  assert.equal(lnOk.sats, vec.bolt11.valid.sats);
  assert.equal(lnOk.paymentHash, vec.bolt11.valid.paymentHash);
  assert.equal(
    parseLightningInvoice(vec.bolt11.expired.invoice, { nowSec: vec.bolt11.expired.nowSec }).valid,
    false,
  );
  assert.equal(
    parseLightningInvoice(vec.bolt11.testnet.invoice, { nowSec: vec.bolt11.testnet.nowSec }).valid,
    false,
  );
});

test("Item 9: relay HTTP body/ciphertext limits, per-IP/per-room/global rate limits, room/block/byte quotas, atomic persistence & --ephemeral", async () => {
  // 1. HTTP 413 oversized request body & >32768 ciphertext rejection
  const rLimit = createBlindRelay({ dataFile: null, powDifficulty: 0 });
  const srv = http.createServer((req, res) => void rLimit.handleHttp(req, res));
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const port = srv.address().port;
    const hugeBody = JSON.stringify({ p_code_hash: "a".repeat(64), pad: "x".repeat(70_000) });
    const res413 = await fetch(`http://127.0.0.1:${port}/rpc/join_room`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: hugeBody,
    });
    assert.equal(res413.status, 413);

    const fp = "a".repeat(64);
    rLimit.joinRoom({ p_code_hash: fp });
    assert.throws(
      () =>
        rLimit.commitBlock({
          p_code_hash: fp,
          p_alias: "nd_01020304050607",
          p_ciphertext: "A".repeat(32_769),
          p_iv: "aXYx",
          p_kind: "msg",
        }),
      /invalid payload/,
    );
  } finally {
    await new Promise((resolve) => srv.close(() => resolve()));
  }

  // 2. Per-IP, per-room, and global rate limits
  const rlRelay = createBlindRelay({
    dataFile: null,
    powDifficulty: 0,
    rateLimits: {
      commitPerIpPerMin: 2,
      commitPerRoomPerMin: 2,
      commitGlobalPerMin: 3,
      rpcPerIpPerMin: 100,
    },
  });
  const fpA = "a".repeat(64);
  const fpB = "b".repeat(64);
  rlRelay.joinRoom({ p_code_hash: fpA }, "10.0.0.1");
  rlRelay.joinRoom({ p_code_hash: fpB }, "10.0.0.2");

  // Room A hits per-room limit across two different IPs
  rlRelay.commitBlock(
    { p_code_hash: fpA, p_alias: "nd_1", p_ciphertext: "Y3Qx", p_iv: "aXYx" },
    "10.0.0.1",
  );
  rlRelay.commitBlock(
    { p_code_hash: fpA, p_alias: "nd_2", p_ciphertext: "Y3Qy", p_iv: "aXYy" },
    "10.0.0.2",
  );
  assert.throws(
    () =>
      rlRelay.commitBlock(
        { p_code_hash: fpA, p_alias: "nd_3", p_ciphertext: "Y3Qz", p_iv: "aXYz" },
        "10.0.0.3",
      ),
    /Rate limit exceeded/,
  );
  // Global limit = 3: 3rd overall commit to Room B succeeds from IP3, 4th from fresh IP4 hits global limit
  rlRelay.commitBlock(
    { p_code_hash: fpB, p_alias: "nd_4", p_ciphertext: "Y3Q0", p_iv: "aXY0" },
    "10.0.0.3",
  );
  assert.throws(
    () =>
      rlRelay.commitBlock(
        { p_code_hash: fpB, p_alias: "nd_5", p_ciphertext: "Y3Q1", p_iv: "aXY1" },
        "10.0.0.4",
      ),
    /Rate limit exceeded/,
  );

  // 3. Quota exhaustion: maxRooms, maxBlocksPerRoom, maxTotalBytes
  const qRoom = createBlindRelay({
    dataFile: null,
    powDifficulty: 0,
    quotas: { maxRooms: 1, maxBlocksPerRoom: 1, maxTotalBytes: 400 },
  });
  qRoom.joinRoom({ p_code_hash: fpA });
  assert.throws(() => qRoom.joinRoom({ p_code_hash: fpB }), /room capacity reached/);
  qRoom.commitBlock({ p_code_hash: fpA, p_alias: "nd_1", p_ciphertext: "Y3Qx", p_iv: "aXYx" });
  assert.throws(
    () =>
      qRoom.commitBlock({ p_code_hash: fpA, p_alias: "nd_2", p_ciphertext: "Y3Qy", p_iv: "aXYy" }),
    /room block limit reached/,
  );

  const qBytes = createBlindRelay({
    dataFile: null,
    powDifficulty: 0,
    quotas: { maxRooms: 10, maxBlocksPerRoom: 100, maxTotalBlocks: 100, maxTotalBytes: 300 },
  });
  qBytes.joinRoom({ p_code_hash: fpA });
  qBytes.commitBlock({
    p_code_hash: fpA,
    p_alias: "nd_1",
    p_ciphertext: "A".repeat(40),
    p_iv: "aXYx",
  });
  assert.throws(
    () =>
      qBytes.commitBlock({
        p_code_hash: fpA,
        p_alias: "nd_2",
        p_ciphertext: "B".repeat(40),
        p_iv: "aXYy",
      }),
    /storage quota reached/,
  );

  // 4. Atomic persisted snapshot (no leftover tmp files, mode 0600 on POSIX, reloads cleanly)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-relay-persist-"));
  try {
    const snapPath = path.join(tmpDir, "relay.json");
    const rPersist = createBlindRelay({ dataFile: snapPath, powDifficulty: 0 });
    rPersist.joinRoom({ p_code_hash: fpA });
    rPersist.commitBlock({
      p_code_hash: fpA,
      p_alias: "nd_1",
      p_ciphertext: "Y3Qx",
      p_iv: "aXYx",
    });
    assert.equal(fs.existsSync(snapPath), true);
    const siblings = fs.readdirSync(tmpDir);
    assert.deepEqual(siblings, ["relay.json"]);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(snapPath).mode & 0o777, 0o600);
    }
    const rReload = createBlindRelay({ dataFile: snapPath, powDifficulty: 0 });
    assert.equal(rReload.getStats().totalBlocks, 1);

    // 5. --ephemeral CLI relay writes nothing to disk even if --data is passed
    const ephPath = path.join(tmpDir, "ephemeral-should-not-exist.json");
    const serverScript = path.resolve(process.cwd(), "relay/server.mjs");
    const ephProc = spawn(
      process.execPath,
      [serverScript, "--host", "127.0.0.1", "--port", "0", "--ephemeral", "--data", ephPath],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("ephemeral relay startup timeout")), 5000);
      ephProc.stdout.on("data", (d) => {
        if (d.toString("utf8").includes("listening on")) {
          clearTimeout(t);
          resolve();
        }
      });
      ephProc.on("error", reject);
    });
    ephProc.kill();
    await new Promise((resolve) => ephProc.once("exit", resolve));
    assert.equal(fs.existsSync(ephPath), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Item 10: table-driven negative tests for verifyPayloadEnvelope", async () => {
  const id = await createIdentity();
  const roomFp = "a".repeat(64);
  const metaOrig = { z: "café 🚀", a: { c: 3, b: 2 } };
  const canonical = canonicalEnvelopeV3({
    version: 3,
    kind: "msg",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq_neg_1",
    t: "hello table",
    meta: metaOrig,
    ttl: 300,
    epoch: 1,
    roomFp,
  });
  const sig = await signEnvelope(id.signKey, canonical);
  const validPayload = {
    v: 3,
    kind: "msg",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq_neg_1",
    t: "hello table",
    meta: metaOrig,
    ttl: 300,
    epoch: 1,
    pub: id.pub,
    sig,
  };

  // Baseline valid
  assert.equal((await verifyPayloadEnvelope(validPayload, { roomFp })).valid, true);
  // Key-order differences in meta preserve signature validity
  assert.equal(
    (
      await verifyPayloadEnvelope(
        { ...validPayload, meta: { a: { b: 2, c: 3 }, z: "café 🚀" } },
        { roomFp },
      )
    ).valid,
    true,
  );

  // Secp256k1 pubkey (valid 65-byte 0x04 key, but wrong curve) & key not starting with 0x04
  const nonP256Priv = Buffer.from("00".repeat(31) + "03", "hex");
  const secp256k1PubB64 = Buffer.from(secp256k1.getPublicKey(nonP256Priv, false)).toString(
    "base64",
  );
  const compressedPubB64 = Buffer.from(secp256k1.getPublicKey(nonP256Priv, true)).toString(
    "base64",
  );
  const rawPub = Buffer.from(id.pub, "base64");
  const rawSig = Buffer.from(sig, "base64");

  const negativeCases = [
    { name: "mutate kind", payload: { ...validPayload, kind: "pay" }, roomFp },
    { name: "mutate alias", payload: { ...validPayload, alias: "mallory" }, roomFp },
    { name: "mutate pubFp", payload: { ...validPayload, pubFp: "b".repeat(64) }, roomFp },
    { name: "mutate clientSeq", payload: { ...validPayload, clientSeq: "seq_other" }, roomFp },
    { name: "mutate t", payload: { ...validPayload, t: "tampered" }, roomFp },
    {
      name: "mutate meta value",
      payload: { ...validPayload, meta: { z: "café 🚀", a: { c: 9, b: 2 } } },
      roomFp,
    },
    {
      name: "mutate unicode NFC->NFD in meta",
      payload: { ...validPayload, meta: { z: "cafe\u0301 🚀", a: { c: 3, b: 2 } } },
      roomFp,
    },
    { name: "mutate ttl", payload: { ...validPayload, ttl: 301 }, roomFp },
    { name: "mutate epoch", payload: { ...validPayload, epoch: 2 }, roomFp },
    { name: "wrong roomFp", payload: validPayload, roomFp: "b".repeat(64) },
    { name: "missing roomFp for V3", payload: validPayload, roomFp: "" },
    {
      name: "truncated sig",
      payload: { ...validPayload, sig: rawSig.subarray(0, 63).toString("base64") },
      roomFp,
    },
    {
      name: "oversized sig",
      payload: {
        ...validPayload,
        sig: Buffer.concat([rawSig, Buffer.from([0])]).toString("base64"),
      },
      roomFp,
    },
    { name: "empty sig", payload: { ...validPayload, sig: "" }, roomFp },
    {
      name: "truncated key",
      payload: { ...validPayload, pub: rawPub.subarray(0, 64).toString("base64") },
      roomFp,
    },
    {
      name: "oversized key",
      payload: {
        ...validPayload,
        pub: Buffer.concat([rawPub, Buffer.from([0])]).toString("base64"),
      },
      roomFp,
    },
    { name: "empty key", payload: { ...validPayload, pub: "" }, roomFp },
    {
      name: "non-P-256 key (secp256k1)",
      payload: { ...validPayload, pub: secp256k1PubB64 },
      roomFp,
    },
    {
      name: "key not starting with 0x04",
      payload: { ...validPayload, pub: compressedPubB64 },
      roomFp,
    },
  ];

  for (const c of negativeCases) {
    const res = await verifyPayloadEnvelope(c.payload, { roomFp: c.roomFp });
    assert.equal(res.valid, false, `Expected failure for case: ${c.name}`);
  }
});

test("Task 1: alias race & unverified peer wallet pay blocked until /verifypeer or explicit override", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relay = createBlindRelay({ dataFile: null });
  const creds = await computeGateCredentials("apex comet halo galaxy", "INDD-4829");
  const bundle = creds.bundle;
  const claimPow = mineGatePow("claim_gate_and_join", creds.gateId);
  relay.claimGateAndJoin({
    p_gate_id: creds.gateId,
    p_verifier: creds.verifier,
    p_code_hash: bundle.fingerprint,
    p_label: "dial-4829",
    p_pow_ts: claimPow.ts,
    p_pow_nonce: claimPow.nonce,
  });

  // Attacker enters room first claiming alias "bob" and signs a malicious wallet address
  const attacker = await createIdentity();
  const attackerAddr = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
  const seqW = "seq_att_w1";
  const canW = canonicalEnvelopeV3({
    version: 3,
    kind: "wallet",
    alias: "bob",
    pubFp: attacker.pubFp,
    clientSeq: seqW,
    t: attackerAddr,
    meta: { address: attackerAddr, type: "P2WPKH" },
    ttl: null,
    epoch: 0,
    roomFp: bundle.fingerprint,
  });
  const sWallet = await seal(
    bundle.aesKey,
    {
      v: 3,
      kind: "wallet",
      alias: "bob",
      pubFp: attacker.pubFp,
      clientSeq: seqW,
      t: attackerAddr,
      meta: { address: attackerAddr, type: "P2WPKH" },
      ttl: null,
      epoch: 0,
      pub: attacker.pub,
      sig: await signEnvelope(attacker.signKey, canW),
    },
    epochAad(bundle),
  );
  relay.commitBlock({
    p_code_hash: bundle.fingerprint,
    p_alias: ephemeralBlockAlias(),
    p_ciphertext: sWallet.ciphertext,
    p_iv: sWallet.iv,
    p_kind: "msg",
  });

  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = server.address().port;
    const runCli = (cmds, extraArgs = []) =>
      withIsolatedCliEnv(
        (cliEnv) =>
          new Promise((resolve, reject) => {
            const child = spawn(
              process.execPath,
              [
                cliPath,
                "4829",
                "--relay",
                `http://127.0.0.1:${port}`,
                "--pass",
                "INDD-4829",
                "--nick",
                "alice",
                ...extraArgs,
              ],
              { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
            );
            let stdout = "";
            let stderr = "";
            child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
            child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
            child.on("error", reject);
            const t = setTimeout(() => child.kill("SIGTERM"), 15_000);
            child.on("exit", (code) => {
              clearTimeout(t);
              resolve({ status: code, stdout, stderr });
            });
            child.stdin.end(cmds.join("\n") + "\n/quit\n");
          }),
      );

    // 0. Unit check on peer verification & target key resolution
    const unitState = createTerminalLedgerState();
    assert.equal(isPeerVerified(unitState, attacker.pubFp), false);
    const badVerify = verifyPeerFingerprint(unitState, "not-64-hex");
    assert.equal(badVerify.ok, false);
    const payMetaBlock = {
      height: 2,
      kind: "pay",
      pubFp: "b".repeat(64),
      alias: "alice",
      meta: { sats: 15000, to: "@bob", toPubFp: attacker.pubFp, address: attackerAddr },
    };
    assert.equal(getBlockTargetKeyStatus(unitState, payMetaBlock, "b".repeat(64)).verified, false);
    assert.equal(
      getBlockWalletUri(unitState, payMetaBlock, {
        requireVerified: true,
        myPubFp: "b".repeat(64),
      }),
      null,
    );
    assert.equal(verifyPeerFingerprint(unitState, attacker.pubFp).ok, true);
    assert.equal(isPeerVerified(unitState, attacker.pubFp), true);
    assert.equal(getBlockTargetKeyStatus(unitState, payMetaBlock, "b".repeat(64)).verified, true);

    // 1. Paying unverified @bob must warn and block by default (neither commit pay nor emit QR)
    const blocked = await runCli(["/pay 15000 sats @bob", "/qr"]);
    assert.equal(blocked.status, 0, `stderr=${blocked.stderr} stdout=${blocked.stdout}`);
    assert.match(blocked.stdout, /UNVERIFIED KEY/);
    assert.match(
      blocked.stdout,
      /Blocked payment to unverified key|Verify peer first via \/verifypeer/i,
    );
    assert.doesNotMatch(blocked.stdout, new RegExp(`bitcoin:${attackerAddr}`));

    // 2. Real out-of-band /verifypeer #1 confirm marks the key verified and enables payment + QR
    const expectedSn = computePeerSafetyNumber(attacker.pubFp);
    assert.ok(expectedSn && /^\d{4}-\d{4}-\d{4}$/.test(expectedSn));
    const verifiedRun = await runCli([
      "/verifypeer",
      "/verifypeer #1 confirm",
      "/pay 15000 sats @bob",
      "/qr",
    ]);
    assert.equal(verifiedRun.status, 0, `stderr=${verifiedRun.stderr}`);
    assert.ok(verifiedRun.stdout.includes(expectedSn));
    assert.match(verifiedRun.stdout, /session-only/i);
    assert.match(verifiedRun.stdout, new RegExp(`bitcoin:${attackerAddr}`));

    // 3. Explicit --allow-unverified-pay override permits payment with loud warning
    const runCliAs = (nick, cmds, extraArgs = []) =>
      withIsolatedCliEnv(
        (cliEnv) =>
          new Promise((resolve, reject) => {
            const child = spawn(
              process.execPath,
              [
                cliPath,
                "4829",
                "--relay",
                `http://127.0.0.1:${port}`,
                "--pass",
                "INDD-4829",
                "--nick",
                nick,
                ...extraArgs,
              ],
              { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
            );
            let stdout = "";
            let stderr = "";
            child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
            child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
            child.on("error", reject);
            const t = setTimeout(() => child.kill("SIGTERM"), 15_000);
            child.on("exit", (code) => {
              clearTimeout(t);
              resolve({ status: code, stdout, stderr });
            });
            child.stdin.end(cmds.join("\n") + "\n/quit\n");
          }),
      );
    const overrideRun = await runCliAs(
      "carol",
      ["/pay 15000 sats @bob", "/qr"],
      ["--allow-unverified-pay"],
    );
    assert.equal(overrideRun.status, 0, `stderr=${overrideRun.stderr}`);
    assert.match(overrideRun.stdout, /UNVERIFIED KEY override active/);
    assert.match(overrideRun.stdout, new RegExp(`bitcoin:${attackerAddr}`));

    // 4. Durable verified peer persistence only happens with --durable-id, never ephemeral
    await withIsolatedCliEnv(async (cliEnv) => {
      const spawnWithEnv = (nick, cmds, extraArgs = []) =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              cliPath,
              "4829",
              "--relay",
              `http://127.0.0.1:${port}`,
              "--pass",
              "INDD-4829",
              "--nick",
              nick,
              ...extraArgs,
            ],
            { stdio: ["pipe", "pipe", "pipe"], env: cliEnv },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const t = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(t);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(cmds.join("\n") + "\n/quit\n");
        });

      const vpPath = path.join(cliEnv.OPENBIT_CONFIG_DIR, "verified_peers.json");

      // Ephemeral session must NOT write verified_peers.json
      const ephemRes = await spawnWithEnv("ephem1", ["/verifypeer #1 confirm"]);
      assert.equal(ephemRes.status, 0);
      assert.equal(fs.existsSync(vpPath), false);

      // Durable identity session persists verified_peers.json across restart, and /nuke deletes it
      const dur1 = await spawnWithEnv("durable1", ["/verifypeer @bob confirm"], ["--durable-id"]);
      assert.equal(dur1.status, 0);
      assert.equal(fs.existsSync(vpPath), true);

      const dur2 = await spawnWithEnv("durable1", ["/pay 12000 sats @bob"], ["--durable-id"]);
      assert.equal(dur2.status, 0);
      assert.doesNotMatch(dur2.stdout, /Blocked payment to unverified key/);

      const nukeRes = await spawnWithEnv("durable1", ["/nuke"], ["--durable-id"]);
      assert.equal(nukeRes.status, 0);
      assert.equal(fs.existsSync(vpPath), false);
    });
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test("Task 2: NWC vault requires strong passphrase by default, enforces atomic 0600, and migrates v1 device vaults", async () => {
  const { validateWalletPassphrase, migrateNwcVault } = await import("../bin/nwc.mjs");
  const privA = "0000000000000000000000000000000000000000000000000000000000000003";
  const pubB = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659";
  const parsed = parseNwcUri(
    `nostr+walletconnect://${pubB}?relay=wss%3A%2F%2Frelay.getalby.com%2Fv1&secret=${privA}`,
  );
  const tmpVault = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-task2-vault-"));
  try {
    // 1. Default saveNwcVault without passphrase or explicit allowDeviceKey must reject
    await assert.rejects(saveNwcVault(parsed, { vaultDir: tmpVault }), /passphrase/i);

    // 2. Weak passphrases must reject
    for (const weak of ["9876", "shortpin", "1234567890", "password123", "aaaaaaaaaa"]) {
      assert.equal(validateWalletPassphrase(weak).ok, false);
      await assert.rejects(saveNwcVault(parsed, { unlockPin: weak, vaultDir: tmpVault }));
    }
    const strongPass = "correct-horse-91!";
    assert.equal(validateWalletPassphrase(strongPass).ok, true);

    // 3. Legacy device mode works ONLY with explicit allowDeviceKey: true, and migrates cleanly to v2
    await saveNwcVault(parsed, { allowDeviceKey: true, vaultDir: tmpVault });
    assert.equal(fs.existsSync(path.join(tmpVault, "wallet.key")), true);
    if (process.platform !== "win32") {
      fs.chmodSync(path.join(tmpVault, "wallet.enc"), 0o644);
    }

    const mig = await migrateNwcVault({ unlockPin: strongPass, vaultDir: tmpVault });
    assert.equal(mig.migrated, true);
    assert.equal(fs.existsSync(path.join(tmpVault, "wallet.key")), false);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(path.join(tmpVault, "wallet.enc")).mode & 0o777, 0o600);
    }
    const leftoverTmp = fs.readdirSync(tmpVault).filter((f) => f.includes(".tmp-"));
    assert.equal(leftoverTmp.length, 0);

    const unlocked = await loadNwcVault({ unlockPin: strongPass, vaultDir: tmpVault });
    assert.equal(unlocked.locked, false);
    assert.equal(unlocked.config?.secret, privA);
  } finally {
    fs.rmSync(tmpVault, { recursive: true, force: true });
  }
});

test("Task 3: on-chain split front-running reproduction, non-authoritative 404 must not downgrade to REORGED, and blockHash wired end-to-end", async () => {
  // 1. Reproduce on-chain split txid attribution limitation (first settle claimant takes txIdFirstClaim)
  const alice = await createIdentity();
  const bob = await createIdentity();
  const mallory = await createIdentity();
  const splitAddr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const txid = "d".repeat(64);
  const st = createTerminalLedgerState();
  applyBlockToLedgerState(st, {
    height: 1,
    alias: "alice",
    pubFp: alice.pubFp,
    kind: "split",
    text: "dinner split",
    meta: {
      sats: 30_000,
      asset: "BTC",
      address: splitAddr,
      participants: [alice.pubFp, bob.pubFp, mallory.pubFp].sort(),
      participantCount: 3,
      perPeerSats: 10_000,
    },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  // Mallory sees txid from Bob in mempool and front-runs the settle event
  applyBlockToLedgerState(st, {
    height: 2,
    alias: "mallory",
    pubFp: mallory.pubFp,
    kind: "settle",
    text: "settled",
    meta: { target: 1, txid, paidSats: 10_000, confirmations: 1 },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  applyBlockToLedgerState(st, {
    height: 3,
    alias: "bob",
    pubFp: bob.pubFp,
    kind: "settle",
    text: "settled",
    meta: { target: 1, txid, paidSats: 10_000, confirmations: 1 },
    createdAt: new Date().toISOString(),
    sigValid: true,
    shredded: false,
  });
  assert.equal(Boolean(st.settlements.get(1)?.get(mallory.pubFp)?.replayBlocked), false);
  assert.equal(st.settlements.get(1)?.get(bob.pubFp)?.replayBlocked, true);
  assert.equal(st.txIdFirstClaim.get(txid)?.actor, mallory.pubFp);

  // 2. Non-authoritative mempool.space 404 with previouslyConfirmed must return UNVERIFIED, never REORGED
  const nonAuth404 = await verifyTxOnMempool(
    { txid, address: splitAddr, minSats: 10_000, previouslyConfirmed: true },
    async () => new Response("Not found", { status: 404 }),
  );
  assert.equal(nonAuth404.ok, false);
  assert.equal(nonAuth404.authoritative, false);
  assert.equal(nonAuth404.state, SETTLEMENT_STATES.UNVERIFIED);

  // 3. /verifytx parser forwards optional 64-hex blockHash, which verifyTxOnMempool sends as 3rd getrawtransaction arg
  const blockHash = "e".repeat(64);
  const parsedVerify = parseTerminalCryptoCommand(`/verifytx 5 ${txid} ${blockHash}`, st);
  assert.equal(parsedVerify?.type, "verifytx");
  assert.equal(parsedVerify?.height, 5);
  assert.equal(parsedVerify?.txid, txid);
  assert.equal(parsedVerify?.blockHash, blockHash);

  let seenRpcParams = null;
  const rpcWithBlockHash = await verifyTxOnMempool(
    {
      txid: parsedVerify.txid,
      address: splitAddr,
      minSats: 10_000,
      btcRpcUrl: "http://127.0.0.1:18443",
      blockHash: parsedVerify.blockHash,
    },
    async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "getrawtransaction") seenRpcParams = body.params;
      return new Response(
        JSON.stringify({
          result: {
            txid,
            confirmations: 1,
            vout: [{ value: 0.0001, scriptPubKey: { address: splitAddr } }],
          },
          error: null,
        }),
        { status: 200 },
      );
    },
  );
  assert.deepEqual(seenRpcParams, [txid, true, blockHash]);
  assert.equal(rpcWithBlockHash.state, SETTLEMENT_STATES.CONFIRMED);
  assert.equal(rpcWithBlockHash.claimantUnprovenOnChain, true);
});

async function startLocalNostrRelayCluster(count = 3) {
  const relays = [];
  for (let i = 0; i < count; i++) {
    const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise((resolve) => wss.once("listening", resolve));
    const addr = wss.address();
    const events = new Map();
    const sockets = new Set();
    let acceptEvents = true;
    wss.on("connection", (ws) => {
      sockets.add(ws);
      ws.on("close", () => sockets.delete(ws));
      ws.on("message", (raw) => {
        let msg;
        try {
          msg = JSON.parse(raw.toString("utf8"));
        } catch {
          return;
        }
        if (!Array.isArray(msg)) return;
        if (msg[0] === "EVENT" && msg[1]) {
          const ev = msg[1];
          if (acceptEvents) {
            events.set(ev.id, ev);
            ws.send(JSON.stringify(["OK", ev.id, true, ""]));
          } else {
            ws.send(JSON.stringify(["OK", ev.id, false, "blocked"]));
          }
        } else if (msg[0] === "REQ" && msg[1] && msg[2]) {
          const subId = msg[1];
          const filter = msg[2];
          const dTags = Array.isArray(filter["#d"]) ? new Set(filter["#d"]) : null;
          const since = Number.isInteger(filter.since) ? filter.since : 0;
          for (const ev of events.values()) {
            if (since > 0 && ev.created_at < since) continue;
            if (dTags) {
              const evD = ev.tags?.find((t) => Array.isArray(t) && t[0] === "d")?.[1];
              if (!dTags.has(evD)) continue;
            }
            ws.send(JSON.stringify(["EVENT", subId, ev]));
          }
          ws.send(JSON.stringify(["EOSE", subId]));
        }
      });
    });
    relays.push({
      url: `ws://127.0.0.1:${addr.port}`,
      port: addr.port,
      events,
      setAcceptEvents(v) {
        acceptEvents = v;
      },
      async close() {
        for (const ws of sockets) {
          try {
            ws.terminate();
          } catch {
            /* ignore */
          }
        }
        await new Promise((resolve) => wss.close(() => resolve()));
      },
    });
  }
  return relays;
}

test("Phase 1 Nostr Mesh: shared vectors, ephemeral keys, jitter, day-tag rotation, and fail-closed Tor", async () => {
  const vectors = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "tests/vectors/protocol-v4.json"), "utf8"),
  );
  const nv = vectors.nostrMesh;
  assert.equal(await deriveNostrBlindedTag(nv.tagKeyHex, nv.dayBucket), nv.blindedTag);
  assert.equal(await deriveNostrBlindedTag(nv.tagKeyHex, nv.dayBucketNext), nv.blindedTagNext);
  assert.equal(computeInnerPayloadHash(nv.sampleCiphertext, nv.sampleIv), nv.innerPayloadHash);

  const bundle = await deriveRoomBundle("nostr mesh privacy vector room", { version: "v4" });
  const nowMs = 1_767_225_600_000;
  const baseSec = Math.floor(nowMs / 1000);
  const pubkeys = [];
  for (let i = 0; i < 12; i++) {
    const sealed = await seal(bundle.aesKey, { v: 3, msg: i }, epochAad(bundle));
    const ev = await createEphemeralNostrEvent({
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      tagKey: bundle.tagKey,
      nowMs,
      jitterWindowSec: 300,
      powBits: 4,
    });
    const parsed = parseNostrWrappedBlock(ev);
    assert.ok(parsed);
    pubkeys.push(parsed.outerPubkey);
    assert.ok(parsed.createdAtSec >= baseSec - 300 && parsed.createdAtSec <= baseSec + 300);
    assert.ok(ev.tags.some((t) => t[0] === "nonce" && t[2] === "4"));
  }
  assert.equal(new Set(pubkeys).size, 12);

  // Forged event content rejected
  const validEv = await createEphemeralNostrEvent({
    ciphertext: "Y3Q=",
    iv: "aXY=",
    tagKey: bundle.tagKey,
    powBits: 0,
  });
  assert.equal(
    parseNostrWrappedBlock({
      ...validEv,
      content: JSON.stringify({ v: 1, ct: "FORGED", iv: "aXY=" }),
    }),
    null,
  );

  // UTC midnight tag subscription includes yesterday, today, and tomorrow within 15 min of midnight
  const beforeMidnight = 20445 * 86_400_000 + 86_000_000;
  const subTags = await getSubscriptionDayTags(bundle.tagKey, beforeMidnight);
  assert.equal(subTags.length, 3);
  assert.equal(new Set(subTags).size, 3);

  // Fail-closed Tor enforcement for Nostr Mesh
  assert.throws(
    () =>
      createNostrMeshTransport({
        relays: ["wss://relay.damus.io"],
        proxyUrl: "",
        allowDirect: false,
      }),
    /Fail-closed/i,
  );
  assert.throws(
    () =>
      createCliTransport({
        mode: "nostr-mesh",
        nostrRelays: ["wss://relay.damus.io"],
        proxyUrl: "",
        allowDirect: false,
      }),
    /Fail-closed/i,
  );
  assert.throws(
    () =>
      createNostrMeshTransport({
        relays: ["ws://gpatxsm6gqqehe4i7ibqihhtannmhzxrj3zcp7vxrresj4hpeypdrdyd.onion"],
        proxyUrl: "",
        allowDirect: true,
      }),
    /No usable Nostr relays|\.onion/i,
  );
});

test("Phase 1 Nostr Mesh: quorum broadcast survives dropping 2 of 3 relays, deduplicates, and routes .onion via SOCKS5h", async () => {
  const cluster = await startLocalNostrRelayCluster(3);
  const bundle = await deriveRoomBundle("quorum drop two relays secret", { version: "v4" });

  // Also wrap relay[0] behind a local SOCKS5h proxy pretending to be a .onion Nostr relay
  const socksTargets = [];
  const socksSrv = net.createServer((client) => {
    let stage = 0;
    let upstream = null;
    client.on("data", (chunk) => {
      if (stage === 0) {
        stage = 1;
        client.write(Buffer.from([0x05, 0x00]));
      } else if (stage === 1) {
        const atyp = chunk[3] ?? 0;
        let host = "";
        let port = 0;
        if (atyp === 0x03) {
          const len = chunk[4] ?? 0;
          host = chunk.subarray(5, 5 + len).toString("utf8");
          port = chunk.readUInt16BE(5 + len);
        }
        socksTargets.push({ atyp, host, port });
        stage = 2;
        upstream = net.connect(cluster[0].port, "127.0.0.1", () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        });
        upstream.on("data", (d) => client.write(d));
        upstream.on("end", () => client.end());
        upstream.on("error", () => client.destroy());
      } else if (upstream) {
        upstream.write(chunk);
      }
    });
    client.on("close", () => upstream?.destroy());
  });
  await new Promise((resolve) => socksSrv.listen(0, "127.0.0.1", resolve));

  let alice = null;
  let bob = null;
  let onionClient = null;
  try {
    const urls = cluster.map((r) => r.url);
    alice = createNostrMeshTransport({ relays: urls, minAcks: 2, fanout: 3, powBits: 4 });
    bob = createNostrMeshTransport({ relays: urls, minAcks: 2, fanout: 3, powBits: 4 });

    const s1 = await seal(bundle.aesKey, { v: 3, t: "hello-quorum-1" }, epochAad(bundle));
    const p1 = await alice.publishSealedBlock({
      ciphertext: s1.ciphertext,
      iv: s1.iv,
      tagKey: bundle.tagKey,
    });
    assert.ok(p1.ackedRelays.length >= 2);

    // Drop 2 of 3 relays mid-chat!
    await cluster[0].close();
    await cluster[1].close();

    // Bob still fetches message 1 from the single surviving relay (cluster[2]) with zero message loss
    const fetched = await bob.fetchSealedBlocks({ tagKey: bundle.tagKey });
    assert.equal(fetched.blocks.length, 1);
    assert.equal(fetched.blocks[0].innerHash, p1.innerHash);
    const opened = await open(
      bundle.aesKey,
      fetched.blocks[0].ciphertext,
      fetched.blocks[0].iv,
      epochAad(bundle),
    );
    assert.equal(opened?.t, "hello-quorum-1");

    // Verify SOCKS5h ATYP=0x03 remote DNS routing for .onion Nostr relay
    const socksPort = socksSrv.address().port;
    const cluster2 = await startLocalNostrRelayCluster(1);
    try {
      // Rewire proxy target via a fresh cluster relay for .onion test
      const onionSockSrv = net.createServer((client) => {
        let stage = 0;
        let upstream = null;
        client.on("data", (chunk) => {
          if (stage === 0) {
            stage = 1;
            client.write(Buffer.from([0x05, 0x00]));
          } else if (stage === 1) {
            const len = chunk[4] ?? 0;
            const host = chunk.subarray(5, 5 + len).toString("utf8");
            const port = chunk.readUInt16BE(5 + len);
            socksTargets.push({ atyp: chunk[3], host, port });
            stage = 2;
            upstream = net.connect(cluster2[0].port, "127.0.0.1", () => {
              client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            });
            upstream.on("data", (d) => client.write(d));
            upstream.on("end", () => client.end());
            upstream.on("error", () => client.destroy());
          } else if (upstream) {
            upstream.write(chunk);
          }
        });
        client.on("close", () => upstream?.destroy());
      });
      await new Promise((resolve) => onionSockSrv.listen(0, "127.0.0.1", resolve));
      try {
        onionClient = createCliTransport({
          mode: "nostr-mesh",
          nostrRelays: ["ws://openbit77nostr.onion:8080"],
          proxyUrl: `socks5h://127.0.0.1:${onionSockSrv.address().port}`,
          minAcks: 1,
          powBits: 0,
        });
        assert.equal(onionClient.mode, "nostr+tor");
        const sOnion = await seal(bundle.aesKey, { v: 3, t: "via-onion-ws" }, epochAad(bundle));
        await onionClient.publishSealedBlock({
          ciphertext: sOnion.ciphertext,
          iv: sOnion.iv,
          tagKey: bundle.tagKey,
        });
        assert.ok(
          socksTargets.some(
            (t) => t.atyp === 0x03 && t.host === "openbit77nostr.onion" && t.port === 8080,
          ),
        );
      } finally {
        onionClient?.close?.();
        await new Promise((resolve) => onionSockSrv.close(() => resolve()));
      }
    } finally {
      await Promise.all(cluster2.map((r) => r.close()));
    }
    void socksPort;
  } finally {
    alice?.close();
    bob?.close();
    await new Promise((resolve) => socksSrv.close(() => resolve()));
    await Promise.all(cluster.map((r) => r.close()));
  }
});

test("Phase 1 Nostr Mesh CLI end-to-end: two peers chat with zero Supabase or --relay", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const cluster = await startLocalNostrRelayCluster(3);
  const relayCsv = cluster.map((r) => r.url).join(",");
  const roomSecret = generateHighEntropyRoomSecret();

  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const envNostr = {
        ...cliEnv,
        OPENBIT_NOSTR_RELAYS: relayCsv,
        OPENBIT_NOSTR_POW_BITS: "4",
        OPENBIT_NOSTR_JITTER_SEC: "10",
        OPENBIT_NOSTR_MIN_ACKS: "2",
      };
      const runCli = (args, stdinText) =>
        new Promise((resolve, reject) => {
          const child = spawn(process.execPath, [cliPath, ...args], {
            stdio: ["pipe", "pipe", "pipe"],
            env: envNostr,
          });
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(stdinText);
        });

      const aliceRun = await runCli(
        [roomSecret, "--nick", "alice"],
        "hello-nostr-mesh\n/drop 30s burn-me-mesh\n/verify\n/quit\n",
      );
      assert.equal(aliceRun.status, 0, `Alice stderr: ${aliceRun.stderr}`);
      assert.match(aliceRun.stdout, /hello-nostr-mesh/);
      assert.match(aliceRun.stdout, /mesh verified/);

      const bobRun = await runCli([roomSecret, "--nick", "bob"], "/verify\n/quit\n");
      assert.equal(bobRun.status, 0, `Bob stderr: ${bobRun.stderr}`);
      assert.match(bobRun.stdout, /hello-nostr-mesh/);
      assert.match(bobRun.stdout, /burn-me-mesh/);
      assert.match(bobRun.stdout, /mesh verified/);

      // Relays must store only ciphertext/ephemeral pubkeys, never room secret or plaintext
      for (const r of cluster) {
        for (const ev of r.events.values()) {
          assert.equal(ev.content.includes("hello-nostr-mesh"), false);
          assert.equal(ev.content.includes(roomSecret), false);
        }
      }
    });
  } finally {
    await Promise.all(cluster.map((r) => r.close()));
  }
});

test("Phase 1 Nostr Mesh regressions: --direct strips default .onion, explicit .onion stays fail-closed, and CLOSED resolves immediately", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");

  // 1. Default fanout covers all default relays (including .onion)
  assert.ok(DEFAULT_NOSTR_FANOUT >= DEFAULT_NOSTR_RELAYS.length);
  const directDefaultPool = loadNostrRelayPool({ hasProxy: false });
  assert.equal(
    directDefaultPool.some((u) => u.endsWith(".onion")),
    false,
  );
  assert.ok(directDefaultPool.length >= 5);

  // 2. CLI `openbit --direct --help` prints help cleanly without failing on Tor
  const helpDirect = spawnSync(process.execPath, [cliPath, "--direct", "--help"], {
    encoding: "utf8",
  });
  assert.equal(helpDirect.status, 0);
  assert.match(helpDirect.stdout, /Nostr Mesh/i);

  // 3. CLI `openbit 4829 --direct` with default Nostr relay pool must NOT fail on default .onion
  await withIsolatedCliEnv(async (cliEnv) => {
    const cleanEnv = { ...cliEnv };
    delete cleanEnv.OPENBIT_NOSTR_RELAYS;
    delete cleanEnv.SUPABASE_URL;
    delete cleanEnv.VITE_SUPABASE_URL;

    const directRun = await new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [cliPath, "4829", "--direct", "--pin", "TESTPASS1", "--nick", "directuser"],
        { stdio: ["pipe", "pipe", "pipe"], env: cleanEnv },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
      child.on("error", reject);
      const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
      child.on("exit", (code) => {
        clearTimeout(timer);
        resolve({ status: code, stdout, stderr });
      });
      child.stdin.end("/quit\n");
    });
    assert.equal(directRun.status, 0, `Direct CLI stderr: ${directRun.stderr}`);
    assert.doesNotMatch(directRun.stderr, /requires Tor/i);
    assert.match(directRun.stdout, /DIRECT/i);

    // 4. Explicit .onion Nostr relay with --direct MUST still fail closed
    const explicitOnionFail = spawnSync(
      process.execPath,
      [
        cliPath,
        "4829",
        "--direct",
        "--nostr-relays",
        "ws://gpatxsm6gqqehe4i7ibqihhtannmhzxrj3zcp7vxrresj4hpeypdrdyd.onion",
        "--pin",
        "TESTPASS1",
      ],
      { encoding: "utf8", env: cleanEnv },
    );
    assert.notEqual(explicitOnionFail.status, 0);
    assert.match(explicitOnionFail.stderr, /requires Tor/i);
  });

  // 5. Relay sending NIP-01 CLOSED resolves fetchSealedBlocks immediately instead of waiting for opTimeoutMs
  const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  await new Promise((resolve) => wss.once("listening", resolve));
  const sockets = new Set();
  wss.on("connection", (ws) => {
    sockets.add(ws);
    ws.on("close", () => sockets.delete(ws));
    ws.on("message", (raw) => {
      const msg = JSON.parse(raw.toString("utf8"));
      if (msg[0] === "REQ") {
        ws.send(JSON.stringify(["CLOSED", msg[1], "rate-limited"]));
      }
    });
  });
  let mesh = null;
  try {
    const bundle = await deriveRoomBundle("closed sub fast return test", { version: "v4" });
    mesh = createNostrMeshTransport({
      relays: [`ws://127.0.0.1:${wss.address().port}`],
      opTimeoutMs: 6000,
    });
    const t0 = Date.now();
    const res = await mesh.fetchSealedBlocks({ tagKey: bundle.tagKey });
    const elapsed = Date.now() - t0;
    assert.equal(res.healthyRelays, 0);
    assert.equal(res.blocks.length, 0);
    assert.ok(elapsed < 1500, `Expected CLOSED to resolve promptly, took ${elapsed}ms`);
  } finally {
    mesh?.close();
    for (const s of sockets) s.terminate();
    await new Promise((resolve) => wss.close(() => resolve()));
  }
});

test("Phase 2: shared protocol-v4 vectors (v4-invite, PayloadV4, PCS ECIES wrap/ratchet, DAG sort)", async () => {
  const vectors = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "tests/vectors/protocol-v4.json"), "utf8"),
  );

  // 1. v4-invite vector
  const invVec = vectors.v4Invite;
  assert.equal(encodeV4Invite(invVec.secretHex, invVec.saltHex), invVec.inviteUri);
  const parsedInv = parseV4Invite(invVec.inviteUri);
  assert.equal(parsedInv?.secretHex, invVec.secretHex);
  assert.equal(parsedInv?.saltHex, invVec.saltHex);

  // 2. PayloadV4 canonicalization, blockId & signature verification
  const p4Vec = vectors.payloadV4;
  assert.equal(canonicalPayloadV4(p4Vec.payloadObj), p4Vec.canonicalPayloadV4);
  assert.equal(computeBlockIdV4(p4Vec.payloadObj), p4Vec.blockId);
  const v4Check = await verifyPayloadEnvelope(p4Vec.payloadObj, { roomFp: p4Vec.roomFp });
  assert.equal(v4Check.valid, true);
  assert.equal(v4Check.version, 4);
  assert.equal(v4Check.blockId, p4Vec.blockId);

  // 3. PCS ECIES wrap/unwrap & ratchetBundlePcs
  const pcsVec = vectors.pcsRekey;
  const wrapOut = await eciesWrapSeed(fromHex(pcsVec.epochSeedHex), pcsVec.recipientEncPub, {
    senderPubFp: pcsVec.senderPubFp,
    recipientPubFp: pcsVec.recipientPubFp,
    nextEpoch: pcsVec.nextEpoch,
    roomFp: pcsVec.roomFp,
    ephPrivOverride: fromHex(pcsVec.ephPrivHex),
    ivOverride: fromHex(pcsVec.ivHex),
  });
  assert.deepEqual(wrapOut, pcsVec.wrap);
  const unwrapped = await eciesUnwrapSeed(wrapOut, fromHex(pcsVec.recipientEncPrivHex), {
    senderPubFp: pcsVec.senderPubFp,
    recipientPubFp: pcsVec.recipientPubFp,
    nextEpoch: pcsVec.nextEpoch,
    roomFp: pcsVec.roomFp,
  });
  assert.ok(unwrapped);
  assert.equal(toHex(unwrapped), pcsVec.epochSeedHex);

  const baseBundle = await deriveRoomBundle(vectors.v4Kdf.phrase, {
    pin: vectors.v4Kdf.passcode,
    version: "v4",
    saltHex: vectors.v4Kdf.kdfSalt,
  });
  const e1 = await ratchetBundlePcs(baseBundle, 1, fromHex(pcsVec.epochSeedHex));
  assert.equal(toHex(e1.aesKeyBytes), pcsVec.pcsE1AesHex);
  assert.equal(toHex(e1.ratchetKeyBytes), pcsVec.pcsE1RatchetHex);

  // 4. DAG topological sort + PoW tie-breaker
  const dagVec = vectors.dagSort;
  const sorted = sortDagNodes(dagVec.inputNodes);
  assert.deepEqual(
    sorted.ordered.map((n) => n.blockId),
    dagVec.expectedOrder,
  );
  assert.deepEqual(sorted.tips, dagVec.expectedTips);
});

test("Phase 2: self-certifying v4-invite validation, PayloadV4 negative checks, and zeroizable buffers", async () => {
  const inv = createV4Invite();
  assert.match(inv.inviteUri, /^openbit:\/\/[A-Za-z0-9_-]{71}$/);
  const decoded = parseV4Invite(inv.inviteUri);
  assert.ok(decoded);
  assert.equal(decoded.secretHex, inv.secretHex);
  assert.equal(decoded.saltHex, inv.saltHex);

  // Tampering any character in invite URI must fail checksum
  const lastChar = inv.inviteUri.slice(-1);
  const flipped = inv.inviteUri.slice(0, -1) + (lastChar === "A" ? "B" : "A");
  assert.equal(parseV4Invite(flipped), null);
  await assert.rejects(() => resolveTarget(flipped), /Invalid or corrupted/i);

  const resolvedInv = await resolveTarget(inv.inviteUri);
  assert.equal(resolvedInv.phrase, inv.secretHex);
  assert.equal(resolvedInv.kdfSalt, inv.saltHex);
  assert.equal(resolvedInv.isV4Invite, true);

  // PayloadV4 rejects forged blockId, invalid/duplicate/self parentHashes, and mismatched expiresAtMs
  const id = await createIdentity();
  const roomFp = "c".repeat(64);
  const ts = 1_767_225_600_000;
  const meta = { ttl: 30 };
  const canonical = canonicalEnvelopeV4({
    version: 4,
    kind: "drop",
    alias: "alice",
    pubFp: id.pubFp,
    clientSeq: "seq_p4_neg",
    t: "secret",
    meta,
    ttl: 30,
    expiresAtMs: ts + 30_000,
    epoch: 0,
    parentHashes: [],
    ts,
    encPub: id.encPub,
    roomFp,
  });
  const sig = await signEnvelope(id.signKey, canonical);
  const validP4 = {
    v: 4,
    kind: "drop",
    t: "secret",
    alias: "alice",
    pub: id.pub,
    pubFp: id.pubFp,
    encPub: id.encPub,
    sig,
    clientSeq: "seq_p4_neg",
    clientNonce: 1,
    clientPow: "00" + "a".repeat(62),
    ts,
    parentHashes: [],
    ttl: 30,
    expiresAtMs: ts + 30_000,
    epoch: 0,
    meta,
  };
  validP4.blockId = computeBlockIdV4(validP4);
  assert.equal((await verifyPayloadEnvelope(validP4, { roomFp })).valid, true);
  assert.equal(
    (await verifyPayloadEnvelope({ ...validP4, blockId: "f".repeat(64) }, { roomFp })).valid,
    false,
  );
  assert.equal(
    (await verifyPayloadEnvelope({ ...validP4, parentHashes: [validP4.blockId] }, { roomFp }))
      .valid,
    false,
  );
  assert.equal(
    (await verifyPayloadEnvelope({ ...validP4, expiresAtMs: ts + 999_000 }, { roomFp })).valid,
    false,
  );
  assert.equal(
    (
      await verifyPayloadEnvelope(
        { ...validP4, parentHashes: Array(5).fill("a".repeat(64)) },
        { roomFp },
      )
    ).valid,
    false,
  );

  // Zeroizable byte buffers wipe raw key material on /lock and /nuke
  const bundle = await deriveRoomBundle(inv.secretHex, { version: "v4", saltHex: inv.saltHex });
  assert.ok(bundle.aesKeyBytes.some((b) => b !== 0));
  assert.ok(bundle.tagKeyBytes.some((b) => b !== 0));
  assert.ok(bundle.ratchetKeyBytes.some((b) => b !== 0));
  assert.ok(id.encPriv.some((b) => b !== 0));
  const nwcCfg = parseNwcUri(
    `nostr+walletconnect://${"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"}?relay=wss%3A%2F%2Frelay.getalby.com%2Fv1&secret=${"0000000000000000000000000000000000000000000000000000000000000003"}`,
  );
  assert.ok(nwcCfg.secretBytes.some((b) => b !== 0));
  wipeBundle(bundle);
  wipeIdentity(id);
  wipeNwcConfig(nwcCfg);
  assert.ok(bundle.aesKeyBytes.every((b) => b === 0));
  assert.ok(bundle.tagKeyBytes.every((b) => b === 0));
  assert.ok(bundle.ratchetKeyBytes.every((b) => b === 0));
  assert.ok(id.encPriv.every((b) => b === 0));
  assert.ok(nwcCfg.secretBytes.every((b) => b === 0));
});

test("Phase 2: offline partition & DAG fork merge + anti-/drop-resurrection across Nostr relays", async () => {
  const cluster = await startLocalNostrRelayCluster(2);
  const inv = createV4Invite();
  const bundle = await deriveRoomBundle(inv.secretHex, { version: "v4", saltHex: inv.saltHex });
  const aliceId = await createIdentity();
  const bobId = await createIdentity();
  const baseTs = 1_767_225_600_000;

  async function buildSignedV4({ id, alias, kind, text, parents, ts, powHash, ttl = null }) {
    const expiresAtMs = ttl ? ts + ttl * 1000 : null;
    const meta = ttl ? { ttl } : null;
    const clientSeq = toHex(randomBytes(12));
    const canonical = canonicalEnvelopeV4({
      version: 4,
      kind,
      alias,
      pubFp: id.pubFp,
      clientSeq,
      t: text,
      meta,
      ttl,
      expiresAtMs,
      epoch: bundle.epoch,
      parentHashes: parents,
      ts,
      encPub: id.encPub,
      roomFp: bundle.fingerprint,
    });
    const sig = await signEnvelope(id.signKey, canonical);
    const env = {
      v: 4,
      kind,
      t: text,
      alias,
      pub: id.pub,
      pubFp: id.pubFp,
      encPub: id.encPub,
      sig,
      clientSeq,
      clientNonce: 1,
      clientPow: powHash,
      ts,
      parentHashes: parents,
      ttl,
      expiresAtMs,
      epoch: bundle.epoch,
      meta,
    };
    env.blockId = computeBlockIdV4(env);
    return env;
  }

  let aliceMesh = null;
  let bobMesh = null;
  try {
    aliceMesh = createNostrMeshTransport({
      relays: [cluster[0].url],
      minAcks: 1,
      fanout: 1,
      powBits: 0,
    });
    bobMesh = createNostrMeshTransport({
      relays: [cluster[1].url],
      minAcks: 1,
      fanout: 1,
      powBits: 0,
    });

    const gEnv = await buildSignedV4({
      id: aliceId,
      alias: "alice",
      kind: "msg",
      text: "genesis",
      parents: [],
      ts: baseTs,
      powHash: "00" + "f".repeat(62),
    });
    const gSealed = await seal(bundle.aesKey, gEnv, epochAad(bundle));
    await aliceMesh.publishSealedBlock({
      ciphertext: gSealed.ciphertext,
      iv: gSealed.iv,
      tagKey: bundle.tagKey,
      nowMs: baseTs,
    });
    await bobMesh.publishSealedBlock({
      ciphertext: gSealed.ciphertext,
      iv: gSealed.iv,
      tagKey: bundle.tagKey,
      nowMs: baseTs,
    });

    const a1 = await buildSignedV4({
      id: aliceId,
      alias: "alice",
      kind: "msg",
      text: "alice-fork-1",
      parents: [gEnv.blockId],
      ts: baseTs + 1000,
      powHash: "00ff" + "a".repeat(60),
    });
    const a2 = await buildSignedV4({
      id: aliceId,
      alias: "alice",
      kind: "msg",
      text: "alice-fork-2",
      parents: [a1.blockId],
      ts: baseTs + 2000,
      powHash: "00" + "f".repeat(62),
    });
    const b1 = await buildSignedV4({
      id: bobId,
      alias: "bob",
      kind: "msg",
      text: "bob-fork-1",
      parents: [gEnv.blockId],
      ts: baseTs + 1000,
      powHash: "000f" + "a".repeat(60),
    });
    const expiredDrop = await buildSignedV4({
      id: bobId,
      alias: "bob",
      kind: "drop",
      text: "burned-secret-must-not-resurrect",
      parents: [b1.blockId],
      ts: baseTs + 1500,
      powHash: "00" + "f".repeat(62),
      ttl: 5,
    });

    for (const [mesh, env] of [
      [aliceMesh, a1],
      [aliceMesh, a2],
      [bobMesh, b1],
      [bobMesh, expiredDrop],
    ]) {
      const s = await seal(bundle.aesKey, env, epochAad(bundle));
      await mesh.publishSealedBlock({
        ciphertext: s.ciphertext,
        iv: s.iv,
        tagKey: bundle.tagKey,
        nowMs: baseTs + 100_000,
      });
    }

    aliceMesh.close();
    bobMesh.close();
    aliceMesh = createNostrMeshTransport({
      relays: cluster.map((r) => r.url),
      minAcks: 1,
      fanout: 2,
      powBits: 0,
    });
    bobMesh = createNostrMeshTransport({
      relays: cluster.map((r) => r.url).reverse(),
      minAcks: 1,
      fanout: 2,
      powBits: 0,
    });

    const mergeNow = baseTs + 10_000;
    const loadPeerDag = async (mesh) => {
      const fetched = await mesh.fetchSealedBlocks({ tagKey: bundle.tagKey, nowMs: mergeNow });
      const dag = createDagLedger();
      for (const blk of fetched.blocks) {
        const p = await open(bundle.aesKey, blk.ciphertext, blk.iv, epochAad(bundle));
        const chk = await verifyPayloadEnvelope(p, { roomFp: bundle.fingerprint });
        assert.equal(chk.valid, true);
        dag.addBlock(
          {
            blockId: chk.blockId,
            parentHashes: chk.parentHashes,
            ts: chk.ts,
            clientPow: p.clientPow,
            expiresAtMs: chk.expiresAtMs,
            sigValid: true,
            replayAttack: false,
          },
          { nowMs: mergeNow, sealed: { ciphertext: blk.ciphertext, iv: blk.iv } },
        );
      }
      return dag;
    };

    const aliceDag = await loadPeerDag(aliceMesh);
    const bobDag = await loadPeerDag(bobMesh);

    const aState = aliceDag.getOrderedState();
    const bState = bobDag.getOrderedState();
    assert.deepEqual(
      aState.ordered.map((n) => n.blockId),
      [gEnv.blockId, b1.blockId, a1.blockId, a2.blockId],
    );
    assert.deepEqual(
      aState.ordered.map((n) => n.blockId),
      bState.ordered.map((n) => n.blockId),
    );
    assert.deepEqual(aState.tips, bState.tips);
    assert.deepEqual(aliceDag.getParentHashes(4), [a2.blockId, b1.blockId].sort());

    assert.equal(aliceDag.nodes.has(expiredDrop.blockId), false);
    assert.equal(aliceDag.burnedHashes.has(expiredDrop.blockId), true);
    assert.equal(aliceDag.getSealedForGossip(expiredDrop.blockId, mergeNow), null);
  } finally {
    aliceMesh?.close();
    bobMesh?.close();
    await Promise.all(cluster.map((r) => r.close()));
  }
});

test("Phase 2: PCS /rekey & /revoke permanently lock out unverified/revoked peers end-to-end", async () => {
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const cluster = await startLocalNostrRelayCluster(2);
  const relayCsv = cluster.map((r) => r.url).join(",");
  const inv = createV4Invite();

  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const envNostr = {
        ...cliEnv,
        OPENBIT_NOSTR_RELAYS: relayCsv,
        OPENBIT_NOSTR_POW_BITS: "2",
        OPENBIT_NOSTR_JITTER_SEC: "0",
        OPENBIT_NOSTR_MIN_ACKS: "1",
      };

      const spawnInteractive = (args) => {
        const child = spawn(process.execPath, [cliPath, ...args], {
          stdio: ["pipe", "pipe", "pipe"],
          env: envNostr,
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
        child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
        const waitFor = (re, timeoutMs = 12_000) =>
          new Promise((resolve, reject) => {
            if (re.test(stdout)) return resolve();
            const timer = setTimeout(() => {
              cleanup();
              reject(
                new Error(`Timeout waiting for ${re} in stdout:\n${stdout}\nstderr:\n${stderr}`),
              );
            }, timeoutMs);
            const onData = () => {
              if (re.test(stdout)) {
                cleanup();
                resolve();
              }
            };
            const cleanup = () => {
              clearTimeout(timer);
              child.stdout.off("data", onData);
            };
            child.stdout.on("data", onData);
          });
        const finish = (timeoutMs = 10_000) =>
          new Promise((resolve) => {
            const t = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
            child.on("exit", (code) => {
              clearTimeout(t);
              resolve({ status: code, stdout, stderr });
            });
            child.stdin.end("/quit\n");
          });
        return { child, waitFor, finish };
      };

      const alice = spawnInteractive([inv.inviteUri, "--nick", "alice"]);
      const bob = spawnInteractive([inv.inviteUri, "--nick", "bob"]);
      const mallory = spawnInteractive([inv.inviteUri, "--nick", "mallory"]);

      await Promise.all([
        alice.waitFor(/openbit/),
        bob.waitFor(/openbit/),
        mallory.waitFor(/openbit/),
      ]);

      bob.child.stdin.write("hello-from-bob-e0\n");
      mallory.child.stdin.write("hello-from-mallory-e0\n");
      await alice.waitFor(/hello-from-bob-e0/);
      await alice.waitFor(/hello-from-mallory-e0/);

      alice.child.stdin.write("/verifypeer @bob confirm\n");
      await alice.waitFor(/Verified @bob/);
      alice.child.stdin.write("/rekey pcs\n");
      await alice.waitFor(/Epoch key rotated \(e1, PCS/);
      await bob.waitFor(/Epoch key rotated \(e1, PCS/);
      await mallory.waitFor(/Excluded from PCS epoch e1/);

      alice.child.stdin.write("secret-e1-for-bob-only\n");
      await bob.waitFor(/secret-e1-for-bob-only/);

      alice.child.stdin.write("/revoke @bob\n");
      await alice.waitFor(/Epoch key rotated \(e2, PCS/);
      await bob.waitFor(/Excluded from PCS epoch e2/);
      alice.child.stdin.write("secret-e2-alice-only\n");
      await new Promise((r) => setTimeout(r, 1800));

      const [aliceRes, bobRes, malloryRes] = await Promise.all([
        alice.finish(),
        bob.finish(),
        mallory.finish(),
      ]);
      assert.equal(aliceRes.status, 0);
      assert.equal(bobRes.status, 0);
      assert.equal(malloryRes.status, 0);

      assert.doesNotMatch(malloryRes.stdout, /secret-e1-for-bob-only/);
      assert.doesNotMatch(malloryRes.stdout, /secret-e2-alice-only/);
      assert.match(bobRes.stdout, /secret-e1-for-bob-only/);
      assert.doesNotMatch(bobRes.stdout, /secret-e2-alice-only/);
    });
  } finally {
    await Promise.all(cluster.map((r) => r.close()));
  }
});

test("Phase 2 regressions: wipeBundle after ratchet preserves tagKeyBytes, relay v4-invite keeps kdfSalt, and dag_sync backfills missing parent", async () => {
  // 1. wipeBundle(prevBundle) after ratchetBundle & ratchetBundlePcs must NOT zero tagKeyBytes of the new bundle
  const inv = createV4Invite();
  const base = await deriveRoomBundle(inv.secretHex, { version: "v4", saltHex: inv.saltHex });
  const expectedTagHex = toHex(base.tagKeyBytes);
  const e1Psk = await ratchetBundle(base, 1, "psk-seed-12345678");
  wipeBundle(base);
  assert.equal(toHex(e1Psk.tagKeyBytes), expectedTagHex);
  const e2Pcs = await ratchetBundlePcs(e1Psk, 2, randomBytes(32));
  wipeBundle(e1Psk);
  assert.equal(toHex(e2Pcs.tagKeyBytes), expectedTagHex);
  assert.ok(e2Pcs.aesKeyBytes.some((b) => b !== 0));
  wipeBundle(e2Pcs);

  // 2. CLI v4-invite over --relay preserves kdfSalt on gate claim so peer can join via invite URI
  const cliPath = path.resolve(process.cwd(), "bin/openbit.mjs");
  const relayDir = fs.mkdtempSync(path.join(os.tmpdir(), "openbit-v4-relay-"));
  const relayFile = path.join(relayDir, "relay.json");
  const relay = createBlindRelay({ dataFile: relayFile });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const relayUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    await withIsolatedCliEnv(async (cliEnv) => {
      const runCli = (args, stdinText) =>
        new Promise((resolve, reject) => {
          const child = spawn(process.execPath, [cliPath, ...args], {
            stdio: ["pipe", "pipe", "pipe"],
            env: { ...cliEnv, OPENBIT_RELAY: relayUrl },
          });
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
          child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
          child.on("error", reject);
          const timer = setTimeout(() => child.kill("SIGTERM"), 15_000);
          child.on("exit", (code) => {
            clearTimeout(timer);
            resolve({ status: code, stdout, stderr });
          });
          child.stdin.end(stdinText);
        });

      const creator = await runCli(
        ["--relay", relayUrl, "--pin", "PASS-9999", "--nick", "alice"],
        "relay-v4-msg\n/quit\n",
      );
      assert.equal(creator.status, 0, `Creator stderr: ${creator.stderr}`);
      const cleanOut = sanitizeTerminalText(creator.stdout, { allowNewlines: true });
      const m = cleanOut.match(/(openbit:\/\/[A-Za-z0-9_-]{71})/);
      assert.ok(m, `Expected v4-invite URI in output:\n${cleanOut}`);
      const parsedInv = parseV4Invite(m[1]);
      assert.ok(parsedInv);

      const snap = JSON.parse(fs.readFileSync(relayFile, "utf8"));
      const gateSalts = snap.gates.map((g) => g.kdfSalt);
      assert.ok(
        gateSalts.includes(parsedInv.saltHex),
        "Relay gate kdfSalt must match v4-invite salt",
      );

      const peer = await runCli(
        [parsedInv.inviteUri, "--relay", relayUrl, "--pin", "PASS-9999", "--nick", "bob"],
        "/verify\n/quit\n",
      );
      assert.equal(peer.status, 0, `Peer stderr: ${peer.stderr}`);
      assert.match(peer.stdout, /relay-v4-msg/);
      assert.match(peer.stdout, /chain intact/);
    });
  } finally {
    await new Promise((resolve) => server.close(() => resolve()));
    fs.rmSync(relayDir, { recursive: true, force: true });
  }

  // 3. dag_sync gossip backfill across Nostr relays delivers missing parent without resurrecting expired drop
  const cluster = await startLocalNostrRelayCluster(2);
  const bBundle = await deriveRoomBundle(inv.secretHex, { version: "v4", saltHex: inv.saltHex });
  const aliceId = await createIdentity();
  const baseTs = 1_767_225_600_000;
  let m0 = null;
  let m1 = null;
  try {
    m0 = createNostrMeshTransport({
      relays: [cluster[0].url],
      minAcks: 1,
      fanout: 1,
      powBits: 0,
    });
    m1 = createNostrMeshTransport({
      relays: [cluster[1].url],
      minAcks: 1,
      fanout: 1,
      powBits: 0,
    });
    const makeEnv = async (kind, text, parents, ts, ttl = null) => {
      const seq = toHex(randomBytes(12));
      const exp = ttl ? ts + ttl * 1000 : null;
      const meta = ttl ? { ttl } : null;
      const can = canonicalEnvelopeV4({
        version: 4,
        kind,
        alias: "alice",
        pubFp: aliceId.pubFp,
        clientSeq: seq,
        t: text,
        meta,
        ttl,
        expiresAtMs: exp,
        epoch: 0,
        parentHashes: parents,
        ts,
        encPub: aliceId.encPub,
        roomFp: bBundle.fingerprint,
      });
      const sig = await signEnvelope(aliceId.signKey, can);
      const env = {
        v: 4,
        kind,
        t: text,
        alias: "alice",
        pub: aliceId.pub,
        pubFp: aliceId.pubFp,
        encPub: aliceId.encPub,
        sig,
        clientSeq: seq,
        clientNonce: 1,
        clientPow: "00" + "f".repeat(62),
        ts,
        parentHashes: parents,
        ttl,
        expiresAtMs: exp,
        epoch: 0,
        meta,
      };
      env.blockId = computeBlockIdV4(env);
      return env;
    };

    const g = await makeEnv("msg", "root-msg", [], baseTs);
    const child = await makeEnv("msg", "child-msg", [g.blockId], baseTs + 1000);
    const gSealed = await seal(bBundle.aesKey, g, epochAad(bBundle));
    const cSealed = await seal(bBundle.aesKey, child, epochAad(bBundle));
    // Relay 0 has g; Relay 1 only has child
    await m0.publishSealedBlock({
      ciphertext: gSealed.ciphertext,
      iv: gSealed.iv,
      tagKey: bBundle.tagKey,
      nowMs: baseTs,
    });
    await m1.publishSealedBlock({
      ciphertext: cSealed.ciphertext,
      iv: cSealed.iv,
      tagKey: bBundle.tagKey,
      nowMs: baseTs + 1000,
    });

    const aliceDag = createDagLedger();
    aliceDag.addBlock(
      {
        blockId: g.blockId,
        parentHashes: [],
        ts: baseTs,
        clientPow: g.clientPow,
        expiresAtMs: null,
        sigValid: true,
        replayAttack: false,
      },
      { nowMs: baseTs, sealed: gSealed },
    );
    const dropEnv = await makeEnv("drop", "ephemeral-secret", [g.blockId], baseTs + 500, 1);
    const dropSealed = await seal(bBundle.aesKey, dropEnv, epochAad(bBundle));
    aliceDag.addBlock(
      {
        blockId: dropEnv.blockId,
        parentHashes: [g.blockId],
        ts: baseTs + 500,
        clientPow: dropEnv.clientPow,
        expiresAtMs: dropEnv.expiresAtMs,
        sigValid: true,
        replayAttack: false,
      },
      { nowMs: baseTs + 500, sealed: dropSealed },
    );

    const bobFetched1 = await m1.fetchSealedBlocks({
      tagKey: bBundle.tagKey,
      nowMs: baseTs + 2000,
    });
    assert.equal(bobFetched1.blocks.length, 1);
    const bobDag = createDagLedger();
    for (const blk of bobFetched1.blocks) {
      const p = await open(bBundle.aesKey, blk.ciphertext, blk.iv, epochAad(bBundle));
      const chk = await verifyPayloadEnvelope(p, { roomFp: bBundle.fingerprint });
      bobDag.addBlock(
        {
          blockId: chk.blockId,
          parentHashes: chk.parentHashes,
          ts: chk.ts,
          clientPow: p.clientPow,
          expiresAtMs: chk.expiresAtMs,
          sigValid: true,
          replayAttack: false,
        },
        { nowMs: baseTs + 2000, sealed: { ciphertext: blk.ciphertext, iv: blk.iv } },
      );
    }
    const missingBefore = bobDag.getOrderedState().missingParents;
    assert.deepEqual(missingBefore, [g.blockId]);

    // Expired /drop must NEVER be returned by getSealedForGossip
    assert.equal(aliceDag.getSealedForGossip(dropEnv.blockId, baseTs + 3000), null);

    // Alice responds to want=[g.blockId] by gossiping sealed g to Relay 1
    for (const wantId of missingBefore) {
      const gossip = aliceDag.getSealedForGossip(wantId, baseTs + 3000);
      assert.ok(gossip);
      await m1.publishSealedBlock({
        ciphertext: gossip.ciphertext,
        iv: gossip.iv,
        tagKey: bBundle.tagKey,
        nowMs: baseTs + 3000,
      });
    }
    const bobFetched2 = await m1.fetchSealedBlocks({
      tagKey: bBundle.tagKey,
      nowMs: baseTs + 3000,
    });
    for (const blk of bobFetched2.blocks) {
      const p = await open(bBundle.aesKey, blk.ciphertext, blk.iv, epochAad(bBundle));
      const chk = await verifyPayloadEnvelope(p, { roomFp: bBundle.fingerprint });
      bobDag.addBlock(
        {
          blockId: chk.blockId,
          parentHashes: chk.parentHashes,
          ts: chk.ts,
          clientPow: p.clientPow,
          expiresAtMs: chk.expiresAtMs,
          sigValid: true,
          replayAttack: false,
        },
        { nowMs: baseTs + 3000, sealed: { ciphertext: blk.ciphertext, iv: blk.iv } },
      );
    }
    const afterState = bobDag.getOrderedState();
    assert.deepEqual(afterState.missingParents, []);
    assert.deepEqual(
      afterState.ordered.map((n) => n.blockId),
      [g.blockId, child.blockId],
    );
  } finally {
    m0?.close();
    m1?.close();
    wipeBundle(bBundle);
    wipeIdentity(aliceId);
    await Promise.all(cluster.map((r) => r.close()));
  }
});

test("Phase 3: shared protocol-v4 BLE mesh & Electrum scripthash vectors + multi-hop gossip & anti-/drop-resurrection", () => {
  const vectorsPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "vectors/protocol-v4.json",
  );
  const vec = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
  const bleVec = vec.bleMesh;
  assert.equal(deriveBleServiceUuid(bleVec.tagKeyHex, bleVec.dayBucket), bleVec.serviceUuid);
  assert.equal(
    deriveBleServiceUuid(bleVec.tagKeyHex, bleVec.dayBucket + 1),
    bleVec.serviceUuidNext,
  );

  const single = chunkBlePacket({
    ciphertext: bleVec.sampleCiphertext,
    iv: bleVec.sampleIv,
    tagKey: bleVec.tagKeyHex,
    expiresAtMs: bleVec.expiresAtMs,
    maxHops: BLE_DEFAULT_MAX_HOPS,
    maxFrameBytes: BLE_MAX_FRAME_BYTES,
  });
  assert.equal(single.length, 1);
  assert.equal(single[0].toString("hex"), bleVec.singleChunkHex);

  const hop1 = prepareBleRelayFrame(single[0], { nowMs: bleVec.expiresAtMs - 10_000 });
  assert.ok(hop1);
  assert.equal(hop1.toString("hex"), bleVec.relayedHop1Hex);
  const decodedHop1 = decodeBleChunk(hop1, bleVec.tagKeyHex, {
    nowMs: bleVec.expiresAtMs - 10_000,
  });
  assert.equal(decodedHop1.valid, true);
  assert.equal(decodedHop1.hopCount, 1);

  const multi = chunkBlePacket({
    ciphertext: bleVec.multiCiphertext,
    iv: bleVec.sampleIv,
    tagKey: bleVec.tagKeyHex,
  });
  assert.equal(multi.length, bleVec.multiChunksHex.length);
  assert.ok(multi.every((c) => c.length <= BLE_MAX_FRAME_BYTES));
  assert.deepEqual(
    multi.map((c) => c.toString("hex")),
    bleVec.multiChunksHex,
  );

  // Out-of-order reassembly + duplicate suppression + hop limit = 5
  const mesh = createBleGossipMesh({ tagKey: bleVec.tagKeyHex });
  const r1 = mesh.ingestChunk(multi[1], { fromPeer: "AA:BB:CC:DD:EE:01", nowMs: 1000 });
  assert.equal(r1.accepted, true);
  assert.equal(r1.reason, "buffered");
  assert.ok(r1.relayFrame);
  assert.equal(r1.relayFrame[2], 1);

  // Duplicate chunk rejected via Bloom + LRU
  const dup = mesh.ingestChunk(multi[1], { fromPeer: "AA:BB:CC:DD:EE:02", nowMs: 1000 });
  assert.equal(dup.accepted, false);
  assert.equal(dup.reason, "duplicate_chunk");

  const r0 = mesh.ingestChunk(multi[0], { fromPeer: "AA:BB:CC:DD:EE:01", nowMs: 1000 });
  assert.equal(r0.accepted, true);
  assert.equal(r0.reason, "assembled");
  assert.equal(r0.assembled.ciphertext, bleVec.multiCiphertext);
  assert.equal(r0.assembled.iv, bleVec.sampleIv);

  // Max hops = 5 stops further relay
  let frame = Buffer.from(single[0]);
  for (let h = 0; h < BLE_DEFAULT_MAX_HOPS; h++) {
    frame = prepareBleRelayFrame(frame, { nowMs: bleVec.expiresAtMs - 10_000 });
    assert.ok(frame);
    assert.equal(frame[2], h + 1);
  }
  assert.equal(prepareBleRelayFrame(frame, { nowMs: bleVec.expiresAtMs - 10_000 }), null);

  // Tampered payload or wrong key rejected by HMAC-SHA256
  const tampered = Buffer.from(single[0]);
  tampered[35] ^= 0xff;
  assert.equal(
    decodeBleChunk(tampered, bleVec.tagKeyHex, { nowMs: bleVec.expiresAtMs - 10_000 }).valid,
    false,
  );
  assert.equal(
    decodeBleChunk(single[0], "f".repeat(64), { nowMs: bleVec.expiresAtMs - 10_000 }).valid,
    false,
  );

  // Expired /drop chunk rejected and tombstoned (anti-resurrection)
  const expIngest = mesh.ingestChunk(single[0], { nowMs: bleVec.expiresAtMs + 1 });
  assert.equal(expIngest.accepted, false);
  assert.equal(expIngest.reason, "expired");
  assert.equal(prepareBleRelayFrame(single[0], { nowMs: bleVec.expiresAtMs + 1 }), null);
  mesh.wipe();

  // Electrum scripthash vectors
  const elecVec = vec.electrumScripthash;
  assert.equal(addressToElectrumScripthash(elecVec.p2wpkhAddr), elecVec.p2wpkhScripthash);
  assert.equal(addressToElectrumScripthash(elecVec.p2trAddr), elecVec.p2trScripthash);
});

test("Phase 3: Tor bridges (obfs4/Snowflake/injection block) & Tor v3 .onion rendezvous control protocol", async () => {
  // CRLF / option injection blocked
  assert.throws(() => validateTorBridgeLine("obfs4 1.2.3.4:443 ABC\nSocksPort 0.0.0.0:9050"));
  assert.throws(() => validateTorBridgeLine("--SocksPort 9050"));

  const fakePt = process.execPath; // exists on disk
  const obfs4Args = buildTorBridgeArgs({
    bridgeMode: "obfs4",
    bridgeLines: [
      "Bridge obfs4 198.51.100.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=xyz iat-mode=0",
    ],
    transportPluginPath: fakePt,
    findPtBinary: () => fakePt,
  });
  assert.ok(obfs4Args.includes("--UseBridges"));
  assert.ok(obfs4Args.includes("--ClientTransportPlugin"));
  assert.ok(obfs4Args.some((a) => a.startsWith("obfs4 exec ")));
  assert.ok(obfs4Args.some((a) => a.startsWith("obfs4 198.51.100.1:443")));

  const snowArgs = buildTorBridgeArgs({
    bridgeMode: "snowflake",
    bridgeLines: [],
    findPtBinary: () => fakePt,
  });
  assert.ok(snowArgs.includes("--UseBridges"));
  assert.ok(snowArgs.some((a) => a.startsWith("snowflake exec ")));
  assert.ok(snowArgs.some((a) => a.startsWith("snowflake 192.0.2.")));

  // Missing PT binary fails closed for obfs4/snowflake
  assert.throws(
    () =>
      buildTorBridgeArgs({
        bridgeMode: "snowflake",
        bridgeLines: [],
        findPtBinary: () => null,
      }),
    /pluggable transport/i,
  );

  // Vanilla custom bridge works without PT binary
  const vanillaArgs = buildTorBridgeArgs({
    bridgeMode: "custom",
    bridgeLines: ["198.51.100.2:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],
    findPtBinary: () => null,
  });
  assert.deepEqual(vanillaArgs, [
    "--UseBridges",
    "1",
    "--Bridge",
    "198.51.100.2:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
  ]);

  // Tor ControlPort ADD_ONION & DEL_ONION v3 rendezvous round-trip
  const fakeServiceId = "a".repeat(56);
  const commandsSeen = [];
  const ctrlSrv = net.createServer((sock) => {
    let buf = "";
    sock.on("data", (d) => {
      buf += d.toString("utf8");
      while (buf.includes("\r\n")) {
        const idx = buf.indexOf("\r\n");
        const cmd = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        commandsSeen.push(cmd);
        if (cmd.startsWith("AUTHENTICATE")) {
          sock.write("250 OK\r\n");
        } else if (cmd.startsWith("ADD_ONION NEW:ED25519-V3")) {
          sock.write(`250-ServiceID=${fakeServiceId}\r\n250 OK\r\n`);
        } else if (cmd.startsWith("DEL_ONION ")) {
          sock.write("250 OK\r\n");
        } else if (cmd === "QUIT") {
          sock.write("250 closing connection\r\n");
          sock.end();
        } else {
          sock.write("510 Unrecognized command\r\n");
        }
      }
    });
  });
  await new Promise((resolve) => ctrlSrv.listen(0, "127.0.0.1", resolve));
  const ctrlPort = ctrlSrv.address().port;
  try {
    const added = await torControlAddOnion({
      controlPort: ctrlPort,
      targetPort: 18787,
      virtualPort: 8787,
    });
    assert.equal(added.serviceId, fakeServiceId);
    assert.equal(added.onionUrl, `http://${fakeServiceId}.onion:8787`);
    const deleted = await torControlDelOnion({
      controlPort: ctrlPort,
      serviceId: fakeServiceId,
    });
    assert.equal(deleted, true);
    assert.ok(
      commandsSeen.some((c) =>
        c.includes("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=8787,127.0.0.1:18787"),
      ),
    );
    assert.ok(commandsSeen.some((c) => c === `DEL_ONION ${fakeServiceId}`));
  } finally {
    ctrlSrv.close();
  }
});

test("Phase 3: decentralized Esplora quorum + block-hash sanity check, Electrum over SOCKS5h, price median & Tor fail-closed", async () => {
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const txid = "d".repeat(64);
  const realBlkHash = "1".repeat(64);
  const rogueBlkHash = "9".repeat(64);

  // 1. Default mirror pool includes clearnet + .onion; without proxy .onion filtered out
  assert.ok(DEFAULT_ESPLORA_MIRRORS.some((m) => m.includes(".onion")));
  const noProxyMirrors = selectRandomizedMirrors(DEFAULT_ESPLORA_MIRRORS, { hasProxy: false });
  assert.ok(noProxyMirrors.length >= 4);
  assert.ok(noProxyMirrors.every((m) => !m.includes(".onion")));
  const withProxyMirrors = selectRandomizedMirrors(DEFAULT_ESPLORA_MIRRORS, { hasProxy: true });
  assert.equal(withProxyMirrors.length, DEFAULT_ESPLORA_MIRRORS.length);
  assert.throws(() => validateEsploraUrl("http://insecure.example/api", { hasProxy: false }));
  assert.throws(() => validateEsploraUrl("http://abc.onion/api", { hasProxy: false }));

  // 2. Fail-closed Tor check blocks clearnet Esplora when requireTor=true & hasProxy=false & allowDirect=false
  const failClosedRes = await verifyTxOnMempool({
    txid,
    address: addr1,
    minSats: 10_000,
    hasProxy: false,
    allowDirect: false,
    requireTor: true,
  });
  assert.equal(failClosedRes.ok, false);
  assert.equal(failClosedRes.state, SETTLEMENT_STATES.UNVERIFIED);
  assert.match(failClosedRes.error, /fail-closed/i);

  // 3. Multi-source Esplora quorum: 2 agreeing mirrors confirm, rogue 3rd mirror with different block_hash is outvoted
  const mA = "https://mirror-a.example/api";
  const mB = "https://mirror-b.example/api";
  const mRogue = "https://mirror-rogue.example/api";
  const quorumFetch = async (input) => {
    const u = String(input);
    const isRogue = u.startsWith(mRogue);
    const bh = isRogue ? rogueBlkHash : realBlkHash;
    if (u.endsWith(`/tx/${txid}`)) {
      return new Response(
        JSON.stringify({
          txid,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: true, block_height: 880_000, block_hash: bh },
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/block-height/880000")) {
      return new Response(bh, { status: 200 });
    }
    if (u.endsWith(`/block/${bh}`)) {
      return new Response(JSON.stringify({ id: bh, height: 880_000 }), { status: 200 });
    }
    if (u.endsWith("/blocks/tip/height")) {
      return new Response(isRogue ? "880099" : "880002", { status: 200 });
    }
    return new Response("Not found", { status: 404 });
  };
  const qOk = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      esploraMirrors: [mA, mB, mRogue],
      minSources: 2,
      hasProxy: false,
    },
    quorumFetch,
  );
  assert.equal(qOk.ok, true);
  assert.equal(qOk.confirmed, true);
  assert.equal(qOk.confirmations, 3); // rogue 880099 ignored!
  assert.equal(qOk.blockHash, realBlkHash);
  assert.equal(qOk.state, SETTLEMENT_STATES.CONFIRMED);

  // 4. Split-brain: 2 mirrors disagree on block_hash -> must NOT mark CONFIRMED -> UNVERIFIED
  const splitRes = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      esploraMirrors: [mA, mRogue],
      minSources: 2,
      hasProxy: false,
    },
    quorumFetch,
  );
  assert.equal(splitRes.ok, false);
  assert.equal(splitRes.state, SETTLEMENT_STATES.UNVERIFIED);

  // 5. Mirror whose /block-height/H disagrees with tx.status.block_hash fails header sanity check
  const badHeaderFetch = async (input) => {
    const u = String(input);
    if (u.endsWith(`/tx/${txid}`)) {
      return new Response(
        JSON.stringify({
          txid,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: true, block_height: 880_000, block_hash: realBlkHash },
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/block-height/880000")) {
      return new Response(rogueBlkHash, { status: 200 });
    }
    return new Response("880002", { status: 200 });
  };
  const badHdrRes = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      esploraMirrors: [mA, mB],
      minSources: 2,
      hasProxy: false,
    },
    badHeaderFetch,
  );
  assert.equal(badHdrRes.ok, false);
  assert.equal(badHdrRes.state, SETTLEMENT_STATES.UNVERIFIED);

  // 6. Electrum JSON-RPC over Tor SOCKS5h + 80-byte header double-SHA256 verification
  assert.equal(parseElectrumUrl("electrum.example:50002")?.useTls, true);
  const header80 = Buffer.alloc(80, 0x22);
  const expectedBlkHash = Buffer.from(
    createHash("sha256").update(createHash("sha256").update(header80).digest()).digest(),
  )
    .reverse()
    .toString("hex");
  const elecSrv = net.createServer((sock) => {
    let buf = "";
    sock.on("data", (d) => {
      buf += d.toString("utf8");
      while (buf.includes("\n")) {
        const nl = buf.indexOf("\n");
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const req = JSON.parse(line);
        let result = null;
        if (req.method === "blockchain.headers.subscribe") {
          result = { height: 880_005, hex: header80.toString("hex") };
        } else if (req.method === "blockchain.scripthash.get_history") {
          result = [{ tx_hash: txid, height: 880_000 }];
        } else if (req.method === "blockchain.transaction.get") {
          result = {
            txid,
            blockhash: expectedBlkHash,
            vout: [{ value: 0.00025, scriptPubKey: { address: addr1 } }],
          };
        } else if (req.method === "blockchain.block.header") {
          result = header80.toString("hex");
        }
        sock.write(`${JSON.stringify({ jsonrpc: "2.0", id: req.id, result })}\n`);
      }
    });
  });
  await new Promise((resolve) => elecSrv.listen(0, "127.0.0.1", resolve));
  const elecPort = elecSrv.address().port;

  // Minimal SOCKS5h proxy forwarding ATYP=0x03 "*.onion" to our local Electrum TCP server
  let socksObservedOnion = false;
  const socksSrv = net.createServer((client) => {
    let stage = 0;
    let upstream = null;
    client.on("data", (chunk) => {
      if (stage === 0) {
        client.write(Buffer.from([0x05, 0x00]));
        stage = 1;
      } else if (stage === 1) {
        const atyp = chunk[3];
        if (atyp === 0x03) {
          const len = chunk[4];
          const host = chunk.subarray(5, 5 + len).toString("utf8");
          if (host.endsWith(".onion")) socksObservedOnion = true;
        }
        upstream = net.connect(elecPort, "127.0.0.1", () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
          stage = 2;
        });
        upstream.on("data", (uData) => client.write(uData));
        upstream.on("close", () => client.end());
        upstream.on("error", () => client.destroy());
      } else if (stage === 2 && upstream) {
        upstream.write(chunk);
      }
    });
    client.on("close", () => upstream?.destroy());
  });
  await new Promise((resolve) => socksSrv.listen(0, "127.0.0.1", resolve));
  const socksPort = socksSrv.address().port;

  try {
    const elecRes = await verifyTxOnMempool({
      txid,
      address: addr1,
      minSats: 25_000,
      electrumUrl: "tcp://electrumtestaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50001",
      esploraMirrors: [],
      proxyUrl: `socks5h://127.0.0.1:${socksPort}`,
      hasProxy: true,
    });
    assert.equal(socksObservedOnion, true);
    assert.equal(elecRes.ok, true);
    assert.equal(elecRes.confirmed, true);
    assert.equal(elecRes.confirmations, 6);
    assert.equal(elecRes.state, SETTLEMENT_STATES.FINAL);
    assert.equal(elecRes.blockHash, expectedBlkHash);
  } finally {
    elecSrv.close();
    socksSrv.close();
  }

  // 7. Decentralized BTC price feeds: median filters outlier & fail-closed without Tor
  resetBtcPriceCache();
  assert.equal(
    await fetchBtcPriceUsd(fetch, { requireTor: true, hasProxy: false, allowDirect: false }),
    null,
  );
  const priceFeeds = [
    { name: "f1", url: "https://f1.example/p", parse: (d) => d.USD },
    { name: "f2", url: "https://f2.example/p", parse: (d) => d.USD },
    { name: "f3", url: "https://f3.example/p", parse: (d) => d.USD },
  ];
  const priceFetch = async (u) => {
    if (String(u).includes("f1"))
      return new Response(JSON.stringify({ USD: 95000 }), { status: 200 });
    if (String(u).includes("f2"))
      return new Response(JSON.stringify({ USD: 95500 }), { status: 200 });
    return new Response(JSON.stringify({ USD: 999999 }), { status: 200 }); // rogue outlier
  };
  const usd = await fetchBtcPriceUsd(priceFetch, {
    feeds: priceFeeds,
    hasProxy: true,
    requireTor: true,
  });
  assert.ok(usd === 95000 || usd === 95500);
  assert.ok(DEFAULT_PRICE_FEEDS.length >= 4);
  resetBtcPriceCache();
});

test("Phase 3 regressions: Esplora fallback beyond 3 mirrors, Electrum found=false disagreement, and --onion-rendezvous vs --proxy conflict", async () => {
  const addr1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const txid = "e".repeat(64);
  const blkHash = "2".repeat(64);

  // 1. Esplora pool falls back past first 3 mirrors if 2 of 4 fail with 503
  const okM1 = "https://ok-1.example/api";
  const okM2 = "https://ok-2.example/api";
  const badM1 = "https://down-1.example/api";
  const badM2 = "https://down-2.example/api";
  const fallbackFetch = async (input) => {
    const u = String(input);
    if (u.startsWith(badM1) || u.startsWith(badM2)) {
      return new Response("down", { status: 503 });
    }
    if (u.endsWith(`/tx/${txid}`)) {
      return new Response(
        JSON.stringify({
          txid,
          vout: [{ scriptpubkey_address: addr1, value: 25_000 }],
          status: { confirmed: true, block_height: 880_000, block_hash: blkHash },
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/block-height/880000")) return new Response(blkHash, { status: 200 });
    if (u.endsWith(`/block/${blkHash}`)) {
      return new Response(JSON.stringify({ id: blkHash, height: 880_000 }), { status: 200 });
    }
    if (u.endsWith("/blocks/tip/height")) return new Response("880001", { status: 200 });
    return new Response("Not found", { status: 404 });
  };
  const fbRes = await verifyTxOnMempool(
    {
      txid,
      address: addr1,
      minSats: 25_000,
      esploraMirrors: [badM1, badM2, okM1, okM2],
      minSources: 2,
      hasProxy: false,
    },
    fallbackFetch,
  );
  assert.equal(fbRes.ok, true);
  assert.equal(fbRes.state, SETTLEMENT_STATES.CONFIRMED);

  // 2. Electrum explicitly reporting tx NOT in scripthash history prevents Esplora-only CONFIRMED
  const emptyElecSrv = net.createServer((sock) => {
    let buf = "";
    sock.on("data", (d) => {
      buf += d.toString("utf8");
      while (buf.includes("\n")) {
        const nl = buf.indexOf("\n");
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const req = JSON.parse(line);
        const result =
          req.method === "blockchain.headers.subscribe"
            ? { height: 880_001 }
            : req.method === "blockchain.scripthash.get_history"
              ? []
              : null;
        sock.write(`${JSON.stringify({ jsonrpc: "2.0", id: req.id, result })}\n`);
      }
    });
  });
  await new Promise((resolve) => emptyElecSrv.listen(0, "127.0.0.1", resolve));
  try {
    const disagreeRes = await verifyTxOnMempool(
      {
        txid,
        address: addr1,
        minSats: 25_000,
        electrumUrl: `tcp://127.0.0.1:${emptyElecSrv.address().port}`,
        esploraMirrors: [okM1, okM2],
        minSources: 2,
        hasProxy: false,
      },
      fallbackFetch,
    );
    assert.equal(disagreeRes.ok, false);
    assert.equal(disagreeRes.state, SETTLEMENT_STATES.UNVERIFIED);
    assert.match(disagreeRes.verificationSource, /disagreement/i);
  } finally {
    emptyElecSrv.close();
  }

  // 3. resolveTorTransport rejects conflicting --proxy + enableControlPort (--onion-rendezvous)
  await assert.rejects(
    () =>
      resolveTorTransport({
        proxyUrl: "socks5h://127.0.0.1:9050",
        enableControlPort: true,
        probePort: async () => true,
      }),
    /ControlPort/i,
  );
});

test("Media chunk encryption, AAD binding, tamper rejection, and protocol-v4 vector parity", async () => {
  const vecPath = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    "vectors",
    "protocol-v4.json",
  );
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8")).mediaChunk;
  const key = fromHex(vec.fileKeyHex);
  const plain = unb64(vec.plainB64);

  const encRes = await encryptMediaChunk(key, plain, {
    roomFp: vec.roomFp,
    mediaId: vec.mediaId,
    chunkIndex: vec.chunkIndex,
    totalChunks: vec.totalChunks,
    ivOverride: fromHex(vec.ivHex),
  });
  assert.equal(encRes.iv, vec.iv);
  assert.equal(encRes.ct, vec.ct);
  assert.equal(encRes.cipherSha256, vec.cipherSha256);

  const decOk = await decryptMediaChunk(key, {
    ct: vec.ct,
    iv: vec.iv,
    roomFp: vec.roomFp,
    mediaId: vec.mediaId,
    chunkIndex: vec.chunkIndex,
    totalChunks: vec.totalChunks,
    expectedCipherSha256: vec.cipherSha256,
  });
  assert.deepEqual(decOk, plain);

  // Wrong AAD components or corrupt sha256 or wrong key rejected
  assert.equal(
    await decryptMediaChunk(key, {
      ct: vec.ct,
      iv: vec.iv,
      roomFp: "0".repeat(64),
      mediaId: vec.mediaId,
      chunkIndex: vec.chunkIndex,
      totalChunks: vec.totalChunks,
    }),
    null,
  );
  assert.equal(
    await decryptMediaChunk(key, {
      ct: vec.ct,
      iv: vec.iv,
      roomFp: vec.roomFp,
      mediaId: "0".repeat(32),
      chunkIndex: vec.chunkIndex,
      totalChunks: vec.totalChunks,
    }),
    null,
  );
  assert.equal(
    await decryptMediaChunk(key, {
      ct: vec.ct,
      iv: vec.iv,
      roomFp: vec.roomFp,
      mediaId: vec.mediaId,
      chunkIndex: 1,
      totalChunks: vec.totalChunks,
    }),
    null,
  );
  assert.equal(
    await decryptMediaChunk(key, {
      ct: vec.ct,
      iv: vec.iv,
      roomFp: vec.roomFp,
      mediaId: vec.mediaId,
      chunkIndex: vec.chunkIndex,
      totalChunks: vec.totalChunks,
      expectedCipherSha256: "f".repeat(64),
    }),
    null,
  );
  assert.equal(
    await decryptMediaChunk(new Uint8Array(32), {
      ct: vec.ct,
      iv: vec.iv,
      roomFp: vec.roomFp,
      mediaId: vec.mediaId,
      chunkIndex: vec.chunkIndex,
      totalChunks: vec.totalChunks,
    }),
    null,
  );
});
