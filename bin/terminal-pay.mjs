import { createHash, randomInt } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bech32 } from "@scure/base";
import { decode as decodeBolt11 } from "light-bolt11-decoder";
import {
  isLoopbackEndpoint,
  isOnionEndpoint,
  openSocks5Socket,
  parseProxyUrl,
} from "./transport.mjs";

export const SATS_PER_BTC = 100_000_000;
export const MAX_BTC_SATS = 2_100_000_000_000_000;
export const HIGH_VALUE_THRESHOLD_SATS = 100_000;
export const DEFAULT_MIN_CONFIRMATIONS = 1;
export const FINAL_CONFIRMATIONS = 6;

export const SETTLEMENT_STATES = Object.freeze({
  REQUESTED: "REQUESTED",
  MEMPOOL_SEEN: "MEMPOOL_SEEN",
  CONFIRMING: "CONFIRMING",
  CONFIRMED: "CONFIRMED",
  FINAL: "FINAL",
  REORGED: "REORGED",
  INVALID: "INVALID",
  UNVERIFIED: "UNVERIFIED",
  CLAIMED_UNVERIFIED: "CLAIMED_UNVERIFIED",
  REPLAY_BLOCKED: "REPLAY_BLOCKED",
});

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk;
}

function hrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;

  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    return null;
  }

  return ret;
}

/**
 * Validate a Bitcoin mainnet Bech32 (BIP-173) or Bech32m (BIP-350) address.
 * Rejects testnet (`tb1`), regtest (`bcrt1`), legacy (`1...`/`3...`), mixed case,
 * and any checksum or witness-program length error.
 */
export function validateBtcAddress(raw, { allowRegtest = false } = {}) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    return { valid: false, reason: "Bitcoin address is required" };
  }
  if (trimmed.length < 14 || trimmed.length > 90) {
    return { valid: false, reason: "Invalid Bitcoin address length" };
  }

  const hasLower = /[a-z]/.test(trimmed);
  const hasUpper = /[A-Z]/.test(trimmed);
  if (hasLower && hasUpper) {
    return { valid: false, reason: "Mixed case is invalid in Bech32 addresses" };
  }

  const lower = trimmed.toLowerCase();

  if (lower.startsWith("tb1") || (!allowRegtest && lower.startsWith("bcrt1"))) {
    return {
      valid: false,
      reason: "Testnet/regtest addresses are blocked — mainnet bc1 addresses only",
    };
  }
  if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(trimmed)) {
    return {
      valid: false,
      reason: "Legacy 1.../3... addresses are not supported — use bc1q (SegWit) or bc1p (Taproot)",
    };
  }

  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) {
    return { valid: false, reason: "Malformed Bech32 address (missing separator or checksum)" };
  }

  const hrp = lower.slice(0, pos);
  if (hrp !== "bc" && !(allowRegtest && hrp === "bcrt")) {
    return { valid: false, reason: "Only Bitcoin mainnet (bc1...) addresses are accepted" };
  }

  const dataPart = lower.slice(pos + 1);
  const data = [];
  for (let i = 0; i < dataPart.length; i++) {
    const idx = BECH32_CHARSET.indexOf(dataPart[i]);
    if (idx === -1) {
      return { valid: false, reason: `Invalid Bech32 character '${dataPart[i]}'` };
    }
    data.push(idx);
  }

  const mod = bech32Polymod([...hrpExpand(hrp), ...data]);
  if (mod !== BECH32_CONST && mod !== BECH32M_CONST) {
    return { valid: false, reason: "Invalid Bech32/Bech32m checksum — check for typos" };
  }

  const payloadWords = data.slice(0, -6);
  if (payloadWords.length === 0) {
    return { valid: false, reason: "Empty witness program" };
  }

  const version = payloadWords[0];
  if (version === 0 && mod !== BECH32_CONST) {
    return { valid: false, reason: "Witness v0 (bc1q) must use Bech32 checksum" };
  }
  if (version >= 1 && mod !== BECH32M_CONST) {
    return { valid: false, reason: "Witness v1+ (bc1p) must use Bech32m checksum" };
  }
  if (version !== 0 && version !== 1) {
    return { valid: false, reason: `Unsupported witness version v${version}` };
  }

  const program = convertBits(payloadWords.slice(1), 5, 8, false);
  if (!program || program.length < 2 || program.length > 40) {
    return { valid: false, reason: "Invalid witness program encoding" };
  }

  if (version === 0) {
    if (program.length === 20) {
      return { valid: true, address: lower, hrp: "bc", version: 0, type: "P2WPKH" };
    }
    if (program.length === 32) {
      return { valid: true, address: lower, hrp: "bc", version: 0, type: "P2WSH" };
    }
    return { valid: false, reason: "Invalid witness v0 program length" };
  }

  if (program.length !== 32) {
    return { valid: false, reason: "Taproot (bc1p) witness program must be 32 bytes" };
  }
  return { valid: true, address: lower, hrp: "bc", version: 1, type: "P2TR" };
}

function expandScientificDecimal(raw) {
  const m = /^(\d*)(?:\.(\d+))?[eE]([+-]?\d+)$/.exec(raw.trim());
  if (!m) return null;
  const intPart = m[1] || "0";
  const fracPart = m[2] ?? "";
  if (!m[1] && !m[2]) return null;
  const exp = Number(m[3]);
  if (!Number.isInteger(exp) || exp < -20 || exp > 20) return null;

  const digits = intPart + fracPart;
  const decimalPos = intPart.length + exp;

  if (decimalPos <= 0) {
    return `0.${"0".repeat(-decimalPos)}${digits}`;
  }
  if (decimalPos >= digits.length) {
    return `${digits}${"0".repeat(decimalPos - digits.length)}`;
  }
  return `${digits.slice(0, decimalPos)}.${digits.slice(decimalPos)}`;
}

export function btcToSats(input) {
  let str;
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input <= 0) return null;
    const rawStr = input.toString();
    str = /[eE]/.test(rawStr) ? (expandScientificDecimal(rawStr) ?? "") : rawStr;
  } else {
    str = String(input ?? "").trim();
    if (/[eE]/.test(str)) {
      str = expandScientificDecimal(str) ?? "";
    }
  }

  const m = /^(\d*)(?:\.(\d+))?$/.exec(str);
  if (!m) return null;

  const whole = m[1] || "0";
  const frac = m[2] ?? "";
  if (!m[1] && !m[2]) return null;
  if (frac.length > 8) return null;

  const fracPadded = frac.padEnd(8, "0");
  const total = BigInt(whole) * BigInt(SATS_PER_BTC) + BigInt(fracPadded);
  if (total <= 0n || total > BigInt(MAX_BTC_SATS)) return null;

  return Number(total);
}

export function parseSatsInput(input) {
  if (typeof input === "number") {
    if (!Number.isSafeInteger(input) || input <= 0 || input > MAX_BTC_SATS) return null;
    return input;
  }
  const trimmed = String(input ?? "")
    .trim()
    .replace(/,/g, "");
  if (!/^\d+$/.test(trimmed)) return null;
  const bi = BigInt(trimmed);
  if (bi <= 0n || bi > BigInt(MAX_BTC_SATS)) return null;
  return Number(bi);
}

export function satsToBtc(sats, trimTrailingZeros = true) {
  if (!Number.isSafeInteger(sats) || sats < 0 || sats > MAX_BTC_SATS) {
    throw new Error("Invalid satoshi amount");
  }
  const whole = Math.floor(sats / SATS_PER_BTC);
  const rem = sats % SATS_PER_BTC;
  const frac = String(rem).padStart(8, "0");
  if (!trimTrailingZeros) {
    return `${whole}.${frac}`;
  }
  const trimmedFrac = frac.replace(/0+$/, "");
  return trimmedFrac.length > 0 ? `${whole}.${trimmedFrac}` : String(whole);
}

export function formatSats(sats) {
  if (!Number.isFinite(sats)) return "0 sats";
  return `${new Intl.NumberFormat("en-US").format(Math.round(sats))} sats`;
}

export function formatBtc(sats) {
  return `${satsToBtc(sats)} BTC`;
}

export function formatFiatEstimate(sats, btcUsd) {
  if (typeof btcUsd !== "number" || !Number.isFinite(btcUsd) || btcUsd <= 0) return null;
  const usd = (sats / SATS_PER_BTC) * btcUsd;
  if (usd < 0.01 && usd > 0) return "≈ <$0.01";
  return `≈ ${new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(usd)}`;
}

export function splitAddressEdges(address) {
  const clean = String(address ?? "").trim();
  if (clean.length <= 16) {
    return { prefix: clean, middle: "", suffix: "" };
  }
  return {
    prefix: clean.slice(0, 8),
    middle: clean.slice(8, -6),
    suffix: clean.slice(-6),
  };
}

export function shortBtcAddress(address) {
  const { prefix, middle, suffix } = splitAddressEdges(address);
  return middle ? `${prefix}…${suffix}` : prefix;
}

export function formatAddressEdgesAnsi(address, colors) {
  const { prefix, middle, suffix } = splitAddressEdges(address);
  if (!middle) return `${colors.green}${colors.bold}${prefix}${colors.reset}`;
  return `${colors.green}${colors.bold}${prefix}${colors.reset}${colors.dim}${middle}${colors.reset}${colors.green}${colors.bold}${suffix}${colors.reset}`;
}

export function buildBip21Uri({ address, sats, label, message }) {
  const check = validateBtcAddress(address);
  if (!check.valid) {
    throw new Error(check.reason);
  }
  const query = new URLSearchParams();
  if (sats !== undefined) {
    if (!Number.isSafeInteger(sats) || sats <= 0 || sats > MAX_BTC_SATS) {
      throw new Error("Invalid satoshi amount for BIP-21 URI");
    }
    query.set("amount", satsToBtc(sats));
  }
  if (label?.trim()) {
    query.set("label", label.trim().slice(0, 64));
  }
  if (message?.trim()) {
    query.set("message", message.trim().slice(0, 120));
  }
  const qs = query.toString().replace(/\+/g, "%20");
  return qs ? `bitcoin:${check.address}?${qs}` : `bitcoin:${check.address}`;
}

export function parseLightningInvoice(raw, { nowSec = Math.floor(Date.now() / 1000) } = {}) {
  let trimmed = String(raw ?? "").trim();
  if (/^lightning:/i.test(trimmed)) {
    trimmed = trimmed.slice("lightning:".length).trim();
  }
  if (!trimmed) {
    return { valid: false, reason: "Lightning invoice is required" };
  }

  const hasLower = /[a-z]/.test(trimmed);
  const hasUpper = /[A-Z]/.test(trimmed);
  if (hasLower && hasUpper) {
    return { valid: false, reason: "Mixed case is invalid in BOLT-11 Lightning invoices" };
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith("lntb") || lower.startsWith("lnbcrt") || lower.startsWith("lnsb")) {
    return {
      valid: false,
      reason: "Testnet/regtest Lightning invoices are blocked — mainnet lnbc only",
    };
  }
  if (!lower.startsWith("lnbc")) {
    return { valid: false, reason: "Lightning invoice must start with lnbc (mainnet)" };
  }

  let decoded;
  try {
    decoded = decodeBolt11(lower);
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Malformed BOLT-11 invoice",
    };
  }

  const pos = lower.lastIndexOf("1");
  if (pos < 4 || pos + 7 > lower.length) {
    return { valid: false, reason: "Malformed BOLT-11 invoice" };
  }
  const hrp = lower.slice(0, pos);
  const sections = Array.isArray(decoded?.sections) ? decoded.sections : [];

  const tsSec = sections.find((s) => s.name === "timestamp")?.value;
  if (!Number.isInteger(tsSec) || tsSec <= 0) {
    return { valid: false, reason: "BOLT-11 invoice missing valid timestamp" };
  }

  const expirySecRaw = sections.find((s) => s.name === "expiry")?.value;
  const expirySec =
    expirySecRaw === undefined ? 3600 : Number.isInteger(expirySecRaw) ? expirySecRaw : -1;
  if (expirySec <= 0) {
    return { valid: false, reason: "Invalid BOLT-11 expiry" };
  }
  if (Number.isFinite(nowSec) && nowSec > tsSec + expirySec) {
    return { valid: false, reason: "Lightning invoice has expired" };
  }

  const paymentHash = String(sections.find((s) => s.name === "payment_hash")?.value ?? "")
    .trim()
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(paymentHash)) {
    return { valid: false, reason: "BOLT-11 invoice missing valid 32-byte payment_hash" };
  }

  const sigHex = String(sections.find((s) => s.name === "signature")?.value ?? "")
    .trim()
    .toLowerCase();
  if (!/^[0-9a-f]{130}$/.test(sigHex)) {
    return { valid: false, reason: "BOLT-11 invoice missing 65-byte secp256k1 signature" };
  }

  // Verify BOLT-11 signature over sha256(hrp || pad5to8(words_before_signature))
  try {
    const bech = bech32.decode(lower, 2048);
    if (bech.words.length <= 104) {
      return { valid: false, reason: "BOLT-11 invoice payload too short for signature" };
    }
    const bodyWords = bech.words.slice(0, -104);
    const padBytes = [];
    let acc = 0;
    let bits = 0;
    for (const w of bodyWords) {
      acc = (acc << 5) | w;
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        padBytes.push((acc >>> bits) & 0xff);
      }
    }
    if (bits > 0) padBytes.push((acc << (8 - bits)) & 0xff);
    const preimage = Buffer.concat([Buffer.from(hrp, "ascii"), Buffer.from(padBytes)]);
    const sighash = createHash("sha256").update(preimage).digest();

    const sigBytes = Buffer.from(sigHex, "hex");
    const recId = sigBytes[64];
    if (recId > 3) {
      return { valid: false, reason: "Invalid BOLT-11 signature recovery ID" };
    }
    const recoveredSig = new Uint8Array(65);
    recoveredSig[0] = recId;
    recoveredSig.set(sigBytes.subarray(0, 64), 1);
    const recoveredPub = secp256k1.recoverPublicKey(recoveredSig, sighash, { prehash: false });
    const sigOk = secp256k1.verify(sigBytes.subarray(0, 64), sighash, recoveredPub, {
      prehash: false,
    });
    if (!sigOk) {
      return { valid: false, reason: "Invalid BOLT-11 secp256k1 signature" };
    }

    const payeeNodeKey = sections
      .find((s) => s.name === "payee" || s.name === "payee_node_key" || s.tag === "n")
      ?.value?.toString()
      ?.toLowerCase();
    if (payeeNodeKey && payeeNodeKey !== Buffer.from(recoveredPub).toString("hex").toLowerCase()) {
      return { valid: false, reason: "BOLT-11 signature does not match payee_node_key" };
    }
  } catch {
    return { valid: false, reason: "Invalid BOLT-11 secp256k1 signature" };
  }

  const amtStr = hrp.slice(4);
  if (!amtStr) {
    return {
      valid: true,
      invoice: lower,
      network: "mainnet",
      sats: null,
      paymentHash,
      timestamp: tsSec,
      expiry: expirySec,
    };
  }

  const amtMatch = /^(\d+)([munp])?$/.exec(amtStr);
  if (!amtMatch) {
    return { valid: false, reason: "Invalid BOLT-11 amount specification" };
  }

  const num = BigInt(amtMatch[1]);
  if (num <= 0n) {
    return { valid: false, reason: "Invalid zero BOLT-11 amount" };
  }

  const mult = amtMatch[2];
  let satsBig;
  if (!mult) {
    satsBig = num * 100_000_000n;
  } else if (mult === "m") {
    satsBig = num * 100_000n;
  } else if (mult === "u") {
    satsBig = num * 100n;
  } else if (mult === "n") {
    if (num % 10n !== 0n) {
      return { valid: false, reason: "Sub-satoshi Lightning invoice amount is not supported" };
    }
    satsBig = num / 10n;
  } else {
    if (num % 10_000n !== 0n) {
      return { valid: false, reason: "Sub-satoshi Lightning invoice amount is not supported" };
    }
    satsBig = num / 10_000n;
  }

  if (satsBig <= 0n || satsBig > BigInt(MAX_BTC_SATS)) {
    return { valid: false, reason: "Lightning invoice amount exceeds Bitcoin supply" };
  }

  return {
    valid: true,
    invoice: lower,
    network: "mainnet",
    sats: Number(satsBig),
    paymentHash,
    timestamp: tsSec,
    expiry: expirySec,
  };
}

export function buildLightningUri(invoice) {
  const check = parseLightningInvoice(invoice);
  if (!check.valid) {
    throw new Error(check.reason);
  }
  return `lightning:${check.invoice}`;
}

export function isValidTxId(txid) {
  return /^[0-9a-f]{64}$/i.test(String(txid ?? "").trim());
}

export function parseBtcUnitAmount(rawAmount, rawUnit) {
  const unit = String(rawUnit ?? "").toUpperCase();
  if (unit !== "BTC" && unit !== "SATS" && unit !== "SAT") {
    return { error: "BTC only — enter amount in sats or BTC" };
  }
  const sats = unit === "BTC" ? btcToSats(rawAmount) : parseSatsInput(rawAmount);
  if (sats === null) {
    return {
      error:
        unit === "BTC"
          ? "Invalid BTC amount (max 8 decimals, up to 21M BTC)"
          : "Invalid satoshi amount (whole positive integers only)",
    };
  }
  return { sats };
}

/**
 * Parse flexible interactive amount inputs:
 * - "10000" -> 10,000 sats
 * - "10k" -> 10,000 sats
 * - "10000 sats" / "10000 sat" -> 10,000 sats
 * - "0.0001" or "0.0001 btc" -> 10,000 sats
 * Rejects non-BTC tickers (ETH, SOL, USD, etc.).
 */
export function parseInteractiveAmount(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return { error: "Amount is required" };

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (tokens.length === 2) {
    const unitLower = tokens[1].toLowerCase();
    const kUnitMatch = /^(\d[\d,]*)k$/i.exec(tokens[0]);
    if (kUnitMatch && (unitLower === "sats" || unitLower === "sat")) {
      const digits = kUnitMatch[1].replace(/,/g, "");
      if (!/^\d+$/.test(digits)) {
        return { error: "Invalid satoshi amount (whole positive integers only)" };
      }
      const sats = parseSatsInput(String(BigInt(digits) * 1000n));
      return sats !== null
        ? { sats }
        : { error: "Invalid satoshi amount (exceeds 21M BTC supply)" };
    }
    return parseBtcUnitAmount(tokens[0], tokens[1]);
  }
  if (tokens.length > 2) {
    return { error: "Enter amount like 10000 sats, 0.0001 btc, or 10k" };
  }

  const single = tokens[0];
  const kMatch = /^(\d[\d,]*)k$/i.exec(single);
  if (kMatch) {
    const digits = kMatch[1].replace(/,/g, "");
    if (!/^\d+$/.test(digits)) {
      return { error: "Invalid satoshi amount (whole positive integers only)" };
    }
    const sats = parseSatsInput(String(BigInt(digits) * 1000n));
    return sats !== null ? { sats } : { error: "Invalid satoshi amount (exceeds 21M BTC supply)" };
  }

  const inlineUnit = /^([0-9,]+(?:\.[0-9]+)?|\.[0-9]+)(sats?|btc)$/i.exec(single);
  if (inlineUnit) {
    return parseBtcUnitAmount(inlineUnit[1], inlineUnit[2]);
  }

  if (/[a-zA-Z]/.test(single) && !/^[0-9.]+[eE][+-]?\d+$/.test(single)) {
    return { error: "BTC only — enter amount in sats or BTC" };
  }

  if (single.includes(".") || /[eE]/.test(single)) {
    const sats = btcToSats(single);
    return sats !== null
      ? { sats }
      : { error: "Invalid BTC amount (max 8 decimals, up to 21M BTC)" };
  }

  const sats = parseSatsInput(single);
  return sats !== null
    ? { sats }
    : { error: "Invalid satoshi amount (whole positive integers only)" };
}

function looksLikeAddressOrInvoice(token) {
  const lower = String(token ?? "").toLowerCase();
  return (
    lower.startsWith("bc1") ||
    lower.startsWith("tb1") ||
    lower.startsWith("bcrt1") ||
    lower.startsWith("lnbc") ||
    lower.startsWith("lntb") ||
    lower.startsWith("lnsb") ||
    lower.startsWith("lightning:") ||
    /^[13][a-km-zA-HJ-NP-Z1-9]{20,}$/.test(token)
  );
}

export function createTerminalLedgerState() {
  return {
    aliasOwner: new Map(),
    peers: new Map(),
    encPubs: new Map(),
    verifiedPeers: new Set(),
    wallets: new Map(),
    payBlocks: new Map(),
    payOrder: [],
    settlements: new Map(),
    localVerifications: new Map(),
    usedTxIds: new Set(),
    txIdFirstClaim: new Map(),
    conflictHeights: new Set(),
  };
}

export function computePeerSafetyNumber(pubFp) {
  const norm = String(pubFp ?? "")
    .trim()
    .toLowerCase();
  if (!norm) return "";
  const digest = createHash("sha256").update(`openbit:safety:v1|${norm}`).digest();
  const a = ((digest[0] << 16) | (digest[1] << 8) | digest[2]) % 10000;
  const b = ((digest[3] << 16) | (digest[4] << 8) | digest[5]) % 10000;
  const c = ((digest[6] << 16) | (digest[7] << 8) | digest[8]) % 10000;
  return [a, b, c].map((n) => String(n).padStart(4, "0")).join("-");
}

export function isPeerVerified(state, pubFp) {
  if (!state?.verifiedPeers || !(state.verifiedPeers instanceof Set)) return false;
  const norm = String(pubFp ?? "")
    .trim()
    .toLowerCase();
  if (!norm) return false;
  return state.verifiedPeers.has(norm);
}

export function verifyPeerFingerprint(state, pubFp) {
  const norm = String(pubFp ?? "")
    .trim()
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(norm)) {
    return { ok: false, error: "Invalid 256-bit peer fingerprint (expected 64 hex chars)" };
  }
  if (!state.verifiedPeers) state.verifiedPeers = new Set();
  state.verifiedPeers.add(norm);
  return {
    ok: true,
    pubFp: norm,
    safetyNumber: computePeerSafetyNumber(norm),
  };
}

export function revokePeerFingerprint(state, pubFp) {
  const norm = String(pubFp ?? "")
    .trim()
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(norm)) {
    return { ok: false, error: "Invalid 256-bit peer fingerprint (expected 64 hex chars)" };
  }
  const existed = state?.verifiedPeers?.delete(norm) ?? false;
  return { ok: true, pubFp: norm, existed };
}

export function getBlockTargetKeyStatus(state, block, myPubFp = "") {
  if (!block) {
    return { required: false, verified: true, pubFp: null, alias: null, safetyNumber: null };
  }
  const selfFp = String(myPubFp ?? "")
    .trim()
    .toLowerCase();
  let targetFp =
    typeof block.meta?.toPubFp === "string" ? block.meta.toPubFp.trim().toLowerCase() : "";
  let targetAlias =
    typeof block.meta?.to === "string" && block.meta.to.startsWith("@")
      ? block.meta.to.slice(1)
      : null;

  if (!targetFp && targetAlias && state) {
    const matched =
      resolveWalletForAlias(state, `@${targetAlias}`) ??
      resolvePeerByAlias(state, `@${targetAlias}`);
    if (matched?.pubFp) targetFp = matched.pubFp.toLowerCase();
  }
  if (!targetFp) {
    const blockFp = typeof block.pubFp === "string" ? block.pubFp.trim().toLowerCase() : "";
    if (
      blockFp &&
      blockFp !== selfFp &&
      (block.kind === "split" || block.kind === "pay" || block.kind === "wallet")
    ) {
      targetFp = blockFp;
      targetAlias = targetAlias || block.alias || null;
    }
  }
  if (!targetFp || (selfFp && targetFp === selfFp)) {
    return {
      required: false,
      verified: true,
      pubFp: targetFp || null,
      alias: targetAlias,
      safetyNumber: targetFp ? computePeerSafetyNumber(targetFp) : null,
    };
  }
  if (!targetAlias && state?.peers) {
    const peer = state.peers.get(targetFp);
    if (peer?.alias) targetAlias = peer.alias;
  }
  return {
    required: true,
    verified: isPeerVerified(state, targetFp),
    pubFp: targetFp,
    alias: targetAlias,
    safetyNumber: computePeerSafetyNumber(targetFp),
  };
}

export function resolveWalletForAlias(state, rawTo) {
  if (!rawTo || !rawTo.startsWith("@")) return undefined;
  const target = rawTo.slice(1).toLowerCase();
  const matches = [];
  for (const [pubFp, w] of state.wallets.entries()) {
    if (w.alias.toLowerCase() === target) matches.push({ pubFp, ...w });
  }
  return matches.length === 1 ? matches[0] : undefined;
}

export function hasAliasConflict(state, alias) {
  const lower = String(alias ?? "").toLowerCase();
  const fps = new Set();
  for (const peer of state.peers.values()) {
    if (peer.alias.toLowerCase() === lower) fps.add(peer.pubFp);
  }
  return fps.size > 1;
}

export function resolveTargetAddressForBlock(state, block) {
  const rawAddress = typeof block.meta?.address === "string" ? block.meta.address : "";
  if (rawAddress) {
    const check = validateBtcAddress(rawAddress);
    return check.valid
      ? { address: check.address, type: check.type, rawAddressInvalid: false, invalidReason: null }
      : { address: undefined, type: null, rawAddressInvalid: true, invalidReason: check.reason };
  }
  if (block.kind === "split") {
    const w = block.pubFp ? state.wallets.get(block.pubFp) : undefined;
    return {
      address: w?.address,
      type: w?.type ?? null,
      rawAddressInvalid: false,
      invalidReason: null,
    };
  }
  const toPubFp = typeof block.meta?.toPubFp === "string" ? block.meta.toPubFp : "";
  if (toPubFp) {
    const w = state.wallets.get(toPubFp);
    return {
      address: w?.address,
      type: w?.type ?? null,
      rawAddressInvalid: false,
      invalidReason: null,
    };
  }
  const toLabel = String(block.meta?.to ?? "");
  const w = resolveWalletForAlias(state, toLabel);
  return {
    address: w?.address,
    type: w?.type ?? null,
    rawAddressInvalid: false,
    invalidReason: null,
  };
}

export function validateLightningBlockAmount(block, { nowSec } = {}) {
  if (!block || block.meta?.rail !== "lightning") {
    return { valid: true, invoice: null, invoiceSats: null, paymentHash: null };
  }
  const rawInvoice = typeof block.meta?.invoice === "string" ? block.meta.invoice : "";
  if (!rawInvoice) {
    return {
      valid: false,
      reason: "Missing BOLT-11 invoice",
      invoice: null,
      invoiceSats: null,
      paymentHash: null,
    };
  }
  const ln = parseLightningInvoice(rawInvoice, { nowSec });
  if (!ln.valid) {
    return {
      valid: false,
      reason: ln.reason,
      invoice: null,
      invoiceSats: null,
      paymentHash: null,
    };
  }
  const rawSats = block.meta?.sats;
  if (
    ln.sats !== null &&
    typeof rawSats === "number" &&
    Number.isSafeInteger(rawSats) &&
    ln.sats !== rawSats
  ) {
    return {
      valid: false,
      reason: `Invoice amount (${formatSats(ln.sats)}) mismatches block amount (${formatSats(rawSats)})`,
      invoice: ln.invoice,
      invoiceSats: ln.sats,
      paymentHash: ln.paymentHash,
    };
  }
  return {
    valid: true,
    invoice: ln.invoice,
    invoiceSats: ln.sats,
    paymentHash: ln.paymentHash,
  };
}

export function createSplitSnapshot(state, totalSats, myPubFp = "") {
  const fpSet = new Set();
  if (state?.peers) {
    for (const fp of state.peers.keys()) {
      if (fp) fpSet.add(fp);
    }
  }
  if (myPubFp) fpSet.add(myPubFp);
  const participants = Array.from(fpSet).sort();
  const participantCount = Math.max(participants.length, 2);
  const perPeerSats = Math.ceil(totalSats / participantCount);
  return { participants, participantCount, perPeerSats };
}

export function getBlockExpectedSats(state, block) {
  const rawSats = block.meta?.sats;
  if (
    typeof rawSats !== "number" ||
    !Number.isSafeInteger(rawSats) ||
    rawSats <= 0 ||
    rawSats > MAX_BTC_SATS
  ) {
    return null;
  }
  if (block.meta?.rail === "lightning") {
    const lnCheck = validateLightningBlockAmount(block);
    if (!lnCheck.valid) return null;
  }
  if (block.kind === "split") {
    const snapParticipants = Array.isArray(block.meta?.participants)
      ? block.meta.participants.filter((p) => typeof p === "string" && p.length > 0)
      : null;
    const snapCount =
      typeof block.meta?.participantCount === "number" &&
      Number.isInteger(block.meta.participantCount) &&
      block.meta.participantCount >= 2
        ? block.meta.participantCount
        : snapParticipants && snapParticipants.length >= 2
          ? snapParticipants.length
          : null;
    const splitAmong = snapCount ?? Math.max(state.peers.size, 2);
    return Math.ceil(rawSats / splitAmong);
  }
  return rawSats;
}

export function getBlockWalletUri(state, block, opts = {}) {
  if (!block || block.keyCompromised) return null;
  if (opts?.requireVerified && !opts?.allowUnverified) {
    const keyStatus = getBlockTargetKeyStatus(state, block, opts.myPubFp ?? "");
    if (keyStatus.required && !keyStatus.verified) return null;
  }
  const sats = getBlockExpectedSats(state, block);
  if (sats === null) return null;
  const rail = block.meta?.rail === "lightning" ? "lightning" : "onchain";
  const invoice = typeof block.meta?.invoice === "string" ? block.meta.invoice : "";
  try {
    if (rail === "lightning" && invoice) {
      return buildLightningUri(invoice);
    }
    const { address } = resolveTargetAddressForBlock(state, block);
    if (address) {
      const msg =
        block.kind === "split"
          ? block.text
          : typeof block.meta?.note === "string"
            ? block.meta.note
            : undefined;
      return buildBip21Uri({
        address,
        sats,
        ...(msg ? { message: msg } : {}),
      });
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Update terminal ledger state with a decoded block (anti-address-swap, wallet binding,
 * pay/split indexing, and txid replay protection matching src/lib/aggregator.ts).
 */
export function resolvePeerByAlias(state, rawTo) {
  if (!state || !rawTo) return undefined;
  const target = (rawTo.startsWith("@") ? rawTo.slice(1) : rawTo).trim().toLowerCase();
  if (!target) return undefined;
  const matches = [];
  for (const peer of state.peers.values()) {
    if (peer.alias.toLowerCase() === target) matches.push(peer);
  }
  return matches.length === 1 ? matches[0] : undefined;
}

export function applyBlockToLedgerState(state, block) {
  if (block.sigValid === false || block.replayAttack === true) {
    return {
      aliasConflict: false,
      keyCompromised: true,
      ignoredForged: true,
      ignoredReplay: block.replayAttack === true,
    };
  }
  if (block.height > 0 && block.pubFp && !block.shredded) {
    const normFp = block.pubFp.toLowerCase();
    state.peers.set(block.pubFp, {
      alias: block.alias,
      pubFp: block.pubFp,
      at: block.createdAt,
    });
    if (typeof block.encPub === "string" && block.encPub.length > 0) {
      if (!state.encPubs) state.encPubs = new Map();
      state.encPubs.set(normFp, block.encPub);
    }
    const aliasKey = block.alias.toLowerCase();
    const prevOwner = state.aliasOwner.get(aliasKey);
    if (!prevOwner) {
      state.aliasOwner.set(aliasKey, block.pubFp);
    } else if (prevOwner !== block.pubFp) {
      state.conflictHeights.add(block.height);
    }
  }

  const aliasConflict = state.conflictHeights.has(block.height);
  const keyCompromised = block.sigValid === false || aliasConflict || block.replayAttack === true;
  const actor = block.pubFp ?? block.alias;

  if (block.kind === "wallet" && !block.shredded) {
    const rawAddr = typeof block.meta?.address === "string" ? block.meta.address : block.text;
    const addrCheck = validateBtcAddress(rawAddr);
    if (addrCheck.valid && !keyCompromised && block.pubFp) {
      state.wallets.set(block.pubFp, {
        alias: block.alias,
        address: addrCheck.address,
        type: addrCheck.type,
        at: block.createdAt,
      });
    }
    return { aliasConflict, keyCompromised, addrCheck };
  }

  if ((block.kind === "pay" || block.kind === "split") && !block.shredded) {
    const entry = {
      ...block,
      aliasConflict,
      keyCompromised,
    };
    state.payBlocks.set(block.height, entry);
    if (!state.payOrder.includes(block.height)) {
      state.payOrder.push(block.height);
    }
    return { aliasConflict, keyCompromised };
  }

  if (block.kind === "settle" && !block.shredded) {
    if (block.sigValid === false || block.replayAttack === true) {
      return { aliasConflict, keyCompromised, ignoredForged: true };
    }
    const target = typeof block.meta?.target === "number" ? block.meta.target : null;
    if (target === null) {
      return { aliasConflict, keyCompromised };
    }
    const map = state.settlements.get(target) ?? new Map();
    const rawTxId = typeof block.meta?.txid === "string" ? block.meta.txid.trim() : "";
    const txid = isValidTxId(rawTxId) ? rawTxId.toLowerCase() : undefined;

    let replayBlocked = false;
    if (txid) {
      const firstClaim = state.txIdFirstClaim.get(txid);
      if (firstClaim && (firstClaim.target !== target || firstClaim.actor !== actor)) {
        replayBlocked = true;
      } else if (!firstClaim) {
        state.txIdFirstClaim.set(txid, { target, actor });
      }
      state.usedTxIds.add(txid);
    }

    // NEVER trust peer-asserted verifiedOnChain: true without local verification.
    const peerClaimedVerified = Boolean(block.meta?.verifiedOnChain);
    const localMatch =
      !replayBlocked && txid ? state.localVerifications?.get(`${target}:${txid}`) : undefined;
    const verifiedOnChain = Boolean(localMatch?.verifiedOnChain);
    const paidSats =
      localMatch?.paidSats ??
      (typeof block.meta?.paidSats === "number" ? block.meta.paidSats : undefined);
    const confirmations =
      localMatch?.confirmations ??
      (typeof block.meta?.confirmations === "number" ? block.meta.confirmations : undefined);
    const settledVia =
      typeof block.meta?.settledVia === "string" ? block.meta.settledVia : undefined;
    const preimageHash =
      typeof block.meta?.preimageHash === "string" && isValidTxId(block.meta.preimageHash)
        ? block.meta.preimageHash.toLowerCase()
        : undefined;

    const settlementState = replayBlocked
      ? SETTLEMENT_STATES.REPLAY_BLOCKED
      : localMatch
        ? localMatch.state
        : txid || peerClaimedVerified
          ? SETTLEMENT_STATES.CLAIMED_UNVERIFIED
          : SETTLEMENT_STATES.REQUESTED;

    const settlement = {
      alias: block.alias,
      at: block.createdAt,
      state: settlementState,
      verifiedOnChain,
      ...(peerClaimedVerified ? { peerClaimedVerified } : {}),
      ...(txid ? { txid } : {}),
      ...(paidSats !== undefined ? { paidSats } : {}),
      ...(confirmations !== undefined ? { confirmations } : {}),
      ...(settledVia ? { settledVia } : {}),
      ...(preimageHash ? { preimageHash } : {}),
      ...(localMatch?.verificationSource
        ? { verificationSource: localMatch.verificationSource }
        : {}),
      ...(replayBlocked ? { replayBlocked } : {}),
    };
    map.set(actor, settlement);
    state.settlements.set(target, map);
    return { aliasConflict, keyCompromised, target, settlement };
  }

  return { aliasConflict, keyCompromised };
}

/**
 * Parse terminal BTC slash commands: /pay, /split, /wallet, /qr, /verifytx, /settle.
 * Returns null if the input is not one of these commands.
 */
export function parseTerminalCryptoCommand(rawLine, state) {
  const input = String(rawLine ?? "").trim();
  if (!input.startsWith("/")) return null;

  const spaceIdx = input.search(/\s/);
  const head = (spaceIdx === -1 ? input : input.slice(0, spaceIdx)).toLowerCase();
  const rest = spaceIdx === -1 ? "" : input.slice(spaceIdx + 1).trim();

  if (head === "/pay") {
    if (!rest) {
      return { type: "open_pay_ui", initialTab: "send" };
    }
    if (/^#\d+$/.test(rest)) {
      return { type: "pay_nwc", height: Number(rest.slice(1)) };
    }
    const tokens = rest.split(/\s+/).filter(Boolean);
    const firstLower = tokens[0].toLowerCase();

    if (
      firstLower.startsWith("lnbc") ||
      firstLower.startsWith("lntb") ||
      firstLower.startsWith("lnsb") ||
      firstLower.startsWith("lightning:")
    ) {
      const ln = parseLightningInvoice(tokens[0]);
      if (!ln.valid) return { type: "error", message: ln.reason };
      if (ln.sats === null) {
        return {
          type: "error",
          message:
            "Zero-amount Lightning invoice — use /pay <amt> sats <lnbc...> or run /pay for interactive mode",
        };
      }
      const note = tokens.slice(1).join(" ");
      const btc = satsToBtc(ln.sats);
      return {
        type: "commit",
        kind: "pay",
        text: `${formatSats(ln.sats)} (${btc} BTC) → lightning`,
        meta: {
          sats: ln.sats,
          btc,
          asset: "BTC",
          rail: "lightning",
          invoice: ln.invoice,
          to: "lightning",
          ...(note ? { note } : {}),
        },
      };
    }

    if (tokens.length < 3) {
      if (tokens.length >= 2) {
        const unitCheck = parseBtcUnitAmount(tokens[0], tokens[1]);
        if ("error" in unitCheck) {
          return { type: "error", message: unitCheck.error };
        }
      }
      return {
        type: "error",
        message: "usage: /pay <amount> <sats|btc> <bc1...|lnbc...|@alias> [note] (or just /pay)",
      };
    }

    const amtParsed = parseBtcUnitAmount(tokens[0], tokens[1]);
    if ("error" in amtParsed) return { type: "error", message: amtParsed.error };
    const { sats } = amtParsed;
    const target = tokens[2];
    const note = tokens.slice(3).join(" ");
    const btc = satsToBtc(sats);

    if (target.startsWith("@")) {
      const aliasTarget = target.slice(1).trim();
      if (!aliasTarget) return { type: "error", message: "Specify a valid @alias" };
      if (state && hasAliasConflict(state, aliasTarget)) {
        return {
          type: "error",
          message: `Alias @${aliasTarget} has multiple keys in this room — run /pay to pick the verified key`,
        };
      }
      const matchedWallet = state ? resolveWalletForAlias(state, `@${aliasTarget}`) : undefined;
      const matchedPeer =
        !matchedWallet && state ? resolvePeerByAlias(state, `@${aliasTarget}`) : undefined;
      const resolvedPubFp = matchedWallet?.pubFp ?? matchedPeer?.pubFp;
      return {
        type: "commit",
        kind: "pay",
        text: `${formatSats(sats)} (${btc} BTC) → @${aliasTarget}`,
        meta: {
          sats,
          btc,
          asset: "BTC",
          rail: "onchain",
          to: `@${aliasTarget}`,
          ...(resolvedPubFp ? { toPubFp: resolvedPubFp } : {}),
          ...(matchedWallet
            ? {
                address: matchedWallet.address,
                addressType: matchedWallet.type,
              }
            : {}),
          ...(note ? { note } : {}),
        },
      };
    }

    const targetLower = target.toLowerCase();
    if (
      targetLower.startsWith("lnbc") ||
      targetLower.startsWith("lntb") ||
      targetLower.startsWith("lnsb") ||
      targetLower.startsWith("lightning:")
    ) {
      const ln = parseLightningInvoice(target);
      if (!ln.valid) return { type: "error", message: ln.reason };
      if (ln.sats !== null && ln.sats !== sats) {
        return {
          type: "error",
          message: `Invoice amount (${formatSats(ln.sats)}) does not match ${formatSats(sats)}`,
        };
      }
      return {
        type: "commit",
        kind: "pay",
        text: `${formatSats(sats)} (${btc} BTC) → lightning`,
        meta: {
          sats,
          btc,
          asset: "BTC",
          rail: "lightning",
          invoice: ln.invoice,
          to: "lightning",
          ...(note ? { note } : {}),
        },
      };
    }

    const addrCheck = validateBtcAddress(target);
    if (!addrCheck.valid) {
      return {
        type: "error",
        message: looksLikeAddressOrInvoice(target)
          ? addrCheck.reason
          : "Target must be @alias, mainnet bc1... address, or lnbc... invoice",
      };
    }

    return {
      type: "commit",
      kind: "pay",
      text: `${formatSats(sats)} (${btc} BTC) → ${shortBtcAddress(addrCheck.address)}`,
      meta: {
        sats,
        btc,
        asset: "BTC",
        rail: "onchain",
        address: addrCheck.address,
        addressType: addrCheck.type,
        to: shortBtcAddress(addrCheck.address),
        ...(note ? { note } : {}),
      },
    };
  }

  if (head === "/split") {
    if (!rest) {
      return { type: "open_pay_ui", initialTab: "split" };
    }
    const tokens = rest.split(/\s+/).filter(Boolean);
    if (tokens.length < 2) {
      return { type: "error", message: "usage: /split <amount> <sats|btc> [bc1...] <note>" };
    }
    const amtParsed = parseBtcUnitAmount(tokens[0], tokens[1]);
    if ("error" in amtParsed) return { type: "error", message: amtParsed.error };
    const { sats } = amtParsed;

    let address;
    let noteStart = 2;
    if (tokens[2] && looksLikeAddressOrInvoice(tokens[2])) {
      const addrCheck = validateBtcAddress(tokens[2]);
      if (!addrCheck.valid) return { type: "error", message: addrCheck.reason };
      address = addrCheck.address;
      noteStart = 3;
    }

    const note = tokens.slice(noteStart).join(" ") || "Bitcoin group split";
    const snap = createSplitSnapshot(state, sats);
    return {
      type: "commit",
      kind: "split",
      text: note,
      meta: {
        sats,
        btc: satsToBtc(sats),
        asset: "BTC",
        participants: snap.participants,
        participantCount: snap.participantCount,
        perPeerSats: snap.perPeerSats,
        ...(address ? { address } : {}),
      },
    };
  }

  if (head === "/wallet") {
    if (!rest) {
      return { type: "open_pay_ui", initialTab: "wallet" };
    }
    const tokens = rest.split(/\s+/).filter(Boolean);
    const sub = tokens[0]?.toLowerCase() ?? "";
    if (sub === "connect") {
      const uri = tokens.slice(1).join(" ").trim();
      if (!uri) {
        return { type: "error", message: "usage: /wallet connect <nostr+walletconnect://...>" };
      }
      return { type: "nwc_connect", uri };
    }
    if (sub === "balance") {
      return { type: "nwc_balance" };
    }
    if (sub === "disconnect") {
      return { type: "nwc_disconnect" };
    }
    if (sub === "migrate") {
      return { type: "nwc_migrate" };
    }
    const addrCheck = validateBtcAddress(rest);
    if (!addrCheck.valid) {
      return {
        type: "error",
        message: `Invalid Bitcoin mainnet address: ${addrCheck.reason}`,
      };
    }
    return {
      type: "commit",
      kind: "wallet",
      text: addrCheck.address,
      meta: {
        address: addrCheck.address,
        type: addrCheck.type,
      },
    };
  }

  if (head === "/paynwc") {
    if (!rest) return { type: "pay_nwc", height: null };
    const cleaned = rest.replace(/^#/, "");
    if (!/^\d+$/.test(cleaned)) {
      return { type: "error", message: "usage: /paynwc [block#] (e.g. /paynwc 5)" };
    }
    return { type: "pay_nwc", height: Number(cleaned) };
  }

  if (head === "/open") {
    if (!rest) return { type: "open_uri", height: null };
    const cleaned = rest.replace(/^#/, "");
    if (!/^\d+$/.test(cleaned)) {
      return { type: "error", message: "usage: /open [block#] (e.g. /open 5)" };
    }
    return { type: "open_uri", height: Number(cleaned) };
  }

  if (head === "/qr") {
    if (!rest) return { type: "qr", height: null };
    const cleaned = rest.replace(/^#/, "");
    if (!/^\d+$/.test(cleaned)) {
      return { type: "error", message: "usage: /qr [block#] (e.g. /qr 5)" };
    }
    return { type: "qr", height: Number(cleaned) };
  }

  if (head === "/verifytx") {
    const tokens = rest.split(/\s+/).filter(Boolean);
    if (tokens.length === 1 && isValidTxId(tokens[0])) {
      return { type: "verifytx", height: null, txid: tokens[0].toLowerCase() };
    }
    if (tokens.length === 2) {
      if (isValidTxId(tokens[0]) && isValidTxId(tokens[1])) {
        return {
          type: "verifytx",
          height: null,
          txid: tokens[0].toLowerCase(),
          blockHash: tokens[1].toLowerCase(),
        };
      }
      const hStr = tokens[0].replace(/^#/, "");
      if (!/^\d+$/.test(hStr)) {
        return {
          type: "error",
          message: "usage: /verifytx [block#] <64-char-txid> [64-char-blockHash]",
        };
      }
      if (!isValidTxId(tokens[1])) {
        return { type: "error", message: "Invalid txid — expected 64-character hex Bitcoin txid" };
      }
      return {
        type: "verifytx",
        height: Number(hStr),
        txid: tokens[1].toLowerCase(),
      };
    }
    if (tokens.length === 3) {
      const hStr = tokens[0].replace(/^#/, "");
      if (!/^\d+$/.test(hStr) || !isValidTxId(tokens[1]) || !isValidTxId(tokens[2])) {
        return {
          type: "error",
          message: "usage: /verifytx [block#] <64-char-txid> [64-char-blockHash]",
        };
      }
      return {
        type: "verifytx",
        height: Number(hStr),
        txid: tokens[1].toLowerCase(),
        blockHash: tokens[2].toLowerCase(),
      };
    }
    return {
      type: "error",
      message: "usage: /verifytx [block#] <64-char-txid> [64-char-blockHash]",
    };
  }

  if (head === "/settle") {
    if (!rest) return { type: "settle", height: null };
    const cleaned = rest.replace(/^#/, "");
    if (!/^\d+$/.test(cleaned)) {
      return { type: "error", message: "usage: /settle [block#] (e.g. /settle 5)" };
    }
    return { type: "settle", height: Number(cleaned) };
  }

  return null;
}

export const DEFAULT_ESPLORA_MIRRORS = Object.freeze([
  "https://mempool.space/api",
  "https://blockstream.info/api",
  "https://mempool.emzy.de/api",
  "https://mempool.bisq.services/api",
  "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api",
  "http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion/api",
]);

export const DEFAULT_PRICE_FEEDS = Object.freeze([
  { name: "mempool.space", url: "https://mempool.space/api/v1/prices", parse: (d) => d?.USD },
  { name: "mempool.emzy.de", url: "https://mempool.emzy.de/api/v1/prices", parse: (d) => d?.USD },
  {
    name: "coinbase",
    url: "https://api.coinbase.com/v2/prices/BTC-USD/spot",
    parse: (d) => Number(d?.data?.amount),
  },
  {
    name: "kraken",
    url: "https://api.kraken.com/0/public/Ticker?pair=XBTUSD",
    parse: (d) => Number(d?.result?.XXBTZUSD?.c?.[0]),
  },
  {
    name: "bitstamp",
    url: "https://www.bitstamp.net/api/v2/ticker/btcusd/",
    parse: (d) => Number(d?.last),
  },
]);

export function validateEsploraUrl(rawUrl, { hasProxy = false } = {}) {
  const clean = String(rawUrl ?? "")
    .trim()
    .replace(/\/+$/, "");
  if (!clean) return "";
  let u;
  try {
    u = new URL(clean);
  } catch {
    throw new Error(`Invalid Esplora URL: "${rawUrl}"`);
  }
  const proto = u.protocol.toLowerCase();
  if (proto === "https:") {
    if (isOnionEndpoint(clean) && !hasProxy) {
      throw new Error("Refusing .onion Esplora mirror without active Tor proxy (fail-closed)");
    }
    return clean;
  }
  if (proto === "http:") {
    if (isLoopbackEndpoint(clean)) return clean;
    if (isOnionEndpoint(clean)) {
      if (!hasProxy) {
        throw new Error("Refusing .onion Esplora mirror without active Tor proxy (fail-closed)");
      }
      return clean;
    }
    throw new Error(
      `Refusing cleartext http:// Esplora mirror "${clean}" — HTTPS or .onion required`,
    );
  }
  throw new Error(`Unsupported Esplora scheme "${u.protocol}"`);
}

export function selectRandomizedMirrors(
  mirrors = DEFAULT_ESPLORA_MIRRORS,
  { hasProxy = false, count = mirrors.length } = {},
) {
  const list = Array.isArray(mirrors) ? mirrors : DEFAULT_ESPLORA_MIRRORS;
  const eligible = [];
  const seen = new Set();
  for (const raw of list) {
    const trimmed = String(raw ?? "").trim();
    if (!trimmed) continue;
    if (isOnionEndpoint(trimmed) && !hasProxy) continue;
    const clean = validateEsploraUrl(trimmed, { hasProxy });
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      eligible.push(clean);
    }
  }
  // CSPRNG Fisher-Yates shuffle
  for (let i = eligible.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    const tmp = eligible[i];
    eligible[i] = eligible[j];
    eligible[j] = tmp;
  }
  return eligible.slice(0, Math.max(0, count));
}

export function addressToElectrumScripthash(address, { allowRegtest = false } = {}) {
  const check = validateBtcAddress(address, { allowRegtest });
  if (!check.valid) {
    throw new Error(check.reason);
  }
  const pos = check.address.lastIndexOf("1");
  const dataPart = check.address.slice(pos + 1);
  const words = [];
  for (let i = 0; i < dataPart.length; i++) {
    words.push(BECH32_CHARSET.indexOf(dataPart[i]));
  }
  const payloadWords = words.slice(0, -6);
  const version = payloadWords[0];
  const program = convertBits(payloadWords.slice(1), 5, 8, false);
  if (!program) throw new Error("Invalid witness program");
  const opVersion = version === 0 ? 0x00 : 0x50 + version;
  const scriptPubKey = Buffer.from([opVersion, program.length, ...program]);
  const hash = createHash("sha256").update(scriptPubKey).digest();
  return Buffer.from(hash).reverse().toString("hex");
}

export function parseElectrumUrl(raw) {
  const clean = String(raw ?? "").trim();
  if (!clean) return null;
  const normalized = clean.includes("://") ? clean : `ssl://${clean}`;
  const u = new URL(normalized);
  const scheme = u.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "ssl" && scheme !== "tls" && scheme !== "tcp") {
    throw new Error(`Unsupported Electrum scheme "${scheme}" — expected ssl:// or tcp://`);
  }
  const host = u.hostname;
  if (!host) throw new Error("Electrum host is required");
  const useTls = scheme === "ssl" || scheme === "tls";
  const port = Number(u.port || (useTls ? 50002 : 50001));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid Electrum port: ${port}`);
  }
  return { host, port, useTls, url: `${useTls ? "ssl" : "tcp"}://${host}:${port}` };
}

function doubleSha256ReverseHex(buf) {
  const h1 = createHash("sha256").update(buf).digest();
  const h2 = createHash("sha256").update(h1).digest();
  return Buffer.from(h2).reverse().toString("hex");
}

async function openElectrumSocket(
  parsed,
  { proxyUrl = "", allowDirect = false, timeoutMs = 10_000 } = {},
) {
  const isLocal = isLoopbackEndpoint(`http://${parsed.host}:${parsed.port}`);
  const isOnion = parsed.host.toLowerCase().endsWith(".onion");
  if (isOnion && !proxyUrl) {
    throw new Error("Refusing .onion Electrum server without active Tor proxy (fail-closed)");
  }
  if (!isLocal && !proxyUrl && !allowDirect) {
    throw new Error("Refusing clearnet Electrum connection without active Tor proxy (fail-closed)");
  }
  if (!parsed.useTls && !isLocal && !isOnion) {
    throw new Error("Refusing unencrypted tcp:// remote Electrum server — use ssl:// or .onion");
  }
  if (proxyUrl && !isLocal) {
    const proxy = parseProxyUrl(proxyUrl);
    return openSocks5Socket(proxy, parsed.host, parsed.port, parsed.useTls, {
      ioTimeoutMs: timeoutMs,
    });
  }
  if (!parsed.useTls) {
    const sock = net.connect(parsed.port, parsed.host);
    sock.setTimeout(timeoutMs, () => sock.destroy(new Error("Electrum socket timeout")));
    await new Promise((resolve, reject) => {
      sock.once("connect", resolve);
      sock.once("error", reject);
    });
    return sock;
  }
  return new Promise((resolve, reject) => {
    const sock = tls.connect(
      { host: parsed.host, port: parsed.port, servername: parsed.host },
      () => resolve(sock),
    );
    sock.setTimeout(timeoutMs, () => sock.destroy(new Error("Electrum TLS timeout")));
    sock.once("error", reject);
  });
}

async function electrumJsonRpcCall(sock, id, method, params = [], timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Electrum ${method} timed out`));
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("error", onErr);
      sock.off("close", onClose);
    }
    function onData(chunk) {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg && msg.id === id) {
            cleanup();
            if (buf.length > 0 && typeof sock.unshift === "function") {
              sock.unshift(Buffer.from(buf, "utf8"));
            }
            if (msg.error) {
              reject(new Error(msg.error.message || JSON.stringify(msg.error)));
            } else {
              resolve(msg.result);
            }
            return;
          }
        } catch {
          /* ignore non-JSON line */
        }
      }
    }
    function onErr(err) {
      cleanup();
      reject(err);
    }
    function onClose() {
      cleanup();
      reject(new Error("Electrum socket closed"));
    }
    sock.on("data", onData);
    sock.on("error", onErr);
    sock.on("close", onClose);
    sock.resume();
    sock.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
}

export async function verifyTxViaElectrum({
  electrumUrl,
  txid,
  address,
  minSats,
  minConfirmations = DEFAULT_MIN_CONFIRMATIONS,
  previouslyConfirmed = false,
  proxyUrl = "",
  allowDirect = false,
  blockHash = "",
} = {}) {
  const parsed = parseElectrumUrl(electrumUrl);
  if (!parsed) throw new Error("Electrum URL is required");
  const normTxId = txid.toLowerCase();
  const addrCheck = validateBtcAddress(address);
  if (!addrCheck.valid) {
    return {
      ok: false,
      found: false,
      txid: normTxId,
      state: SETTLEMENT_STATES.INVALID,
      verificationSource: `electrum (${parsed.host})`,
      authoritative: false,
      error: addrCheck.reason,
    };
  }
  const scripthash = addressToElectrumScripthash(addrCheck.address);
  const reqConf =
    Number.isInteger(minConfirmations) && minConfirmations >= 1
      ? minConfirmations
      : DEFAULT_MIN_CONFIRMATIONS;

  let sock = null;
  try {
    sock = await openElectrumSocket(parsed, { proxyUrl, allowDirect });
    const tip = await electrumJsonRpcCall(sock, 1, "blockchain.headers.subscribe", []);
    const tipHeight = Number(tip?.height ?? 0);
    const history = await electrumJsonRpcCall(sock, 2, "blockchain.scripthash.get_history", [
      scripthash,
    ]);
    const histEntry = Array.isArray(history)
      ? history.find((h) => String(h?.tx_hash ?? "").toLowerCase() === normTxId)
      : null;
    if (!histEntry) {
      return {
        ok: false,
        found: false,
        txid: normTxId,
        state: previouslyConfirmed ? SETTLEMENT_STATES.UNVERIFIED : SETTLEMENT_STATES.INVALID,
        verificationSource: `electrum (${parsed.host})`,
        authoritative: false,
        error: "Transaction not found in Electrum scripthash history",
      };
    }

    const txVerbose = await electrumJsonRpcCall(sock, 3, "blockchain.transaction.get", [
      normTxId,
      true,
    ]);
    if (!txVerbose || String(txVerbose.txid ?? "").toLowerCase() !== normTxId) {
      return {
        ok: false,
        found: false,
        txid: normTxId,
        state: SETTLEMENT_STATES.INVALID,
        verificationSource: `electrum (${parsed.host})`,
        authoritative: false,
        error: "Electrum returned mismatched txid",
      };
    }
    const vout = Array.isArray(txVerbose.vout) ? txVerbose.vout : [];
    let paidSats = 0;
    for (const out of vout) {
      const spk = out?.scriptPubKey ?? {};
      const addrs = Array.isArray(spk.addresses)
        ? spk.addresses
        : typeof spk.address === "string"
          ? [spk.address]
          : [];
      const matches = addrs.some((a) => String(a).toLowerCase() === addrCheck.address);
      const valBtc = Number(out?.value ?? 0);
      if (matches && Number.isFinite(valBtc) && valBtc > 0 && valBtc <= 21_000_000) {
        paidSats += Math.round(valBtc * SATS_PER_BTC);
      }
    }

    const txHeight = Number(histEntry.height ?? 0);
    let txBlockHash =
      typeof txVerbose.blockhash === "string" && /^[0-9a-f]{64}$/i.test(txVerbose.blockhash)
        ? txVerbose.blockhash.toLowerCase()
        : null;
    if (txHeight > 0) {
      const headerHex = await electrumJsonRpcCall(sock, 4, "blockchain.block.header", [txHeight]);
      if (typeof headerHex !== "string" || !/^[0-9a-f]{160}$/i.test(headerHex)) {
        return {
          ok: false,
          found: null,
          txid: normTxId,
          state: SETTLEMENT_STATES.UNVERIFIED,
          verificationSource: `electrum (${parsed.host})`,
          authoritative: false,
          error: "Electrum returned invalid 80-byte block header",
        };
      }
      const computedBlockHash = doubleSha256ReverseHex(Buffer.from(headerHex, "hex"));
      if (txBlockHash && txBlockHash !== computedBlockHash) {
        return {
          ok: false,
          found: null,
          txid: normTxId,
          state: SETTLEMENT_STATES.UNVERIFIED,
          verificationSource: `electrum (${parsed.host})`,
          authoritative: false,
          error: "Electrum block header hash mismatch",
        };
      }
      txBlockHash = computedBlockHash;
      if (blockHash && txBlockHash !== blockHash.toLowerCase()) {
        return {
          ok: false,
          found: null,
          txid: normTxId,
          state: SETTLEMENT_STATES.UNVERIFIED,
          verificationSource: `electrum (${parsed.host})`,
          authoritative: false,
          error: "Electrum block hash does not match expected blockHash",
        };
      }
    }

    const confirmations =
      txHeight > 0 && tipHeight >= txHeight
        ? tipHeight - txHeight + 1
        : typeof txVerbose.confirmations === "number" && txVerbose.confirmations >= 0
          ? txVerbose.confirmations
          : txHeight > 0
            ? 1
            : 0;
    const exactMatch = paidSats >= minSats;
    const confirmed = confirmations >= reqConf;
    const confirmedMatch = exactMatch && confirmed;
    const state = classifySettlementState({
      found: true,
      exactMatch,
      confirmations,
      minConfirmations: reqConf,
      previouslyConfirmed,
    });
    return {
      ok: true,
      found: true,
      txid: normTxId,
      address: addrCheck.address,
      paidSats,
      minSats,
      exactMatch,
      confirmed,
      confirmedMatch,
      confirmations,
      minConfirmations: reqConf,
      state,
      verificationSource: `electrum (${parsed.host})`,
      authoritative: false,
      claimantUnprovenOnChain: true,
      blockHeight: txHeight > 0 ? txHeight : null,
      blockHash: txBlockHash,
    };
  } catch (err) {
    return {
      ok: false,
      found: null,
      txid: normTxId,
      state: SETTLEMENT_STATES.UNVERIFIED,
      verificationSource: `electrum (${parsed.host})`,
      authoritative: false,
      error: err instanceof Error ? err.message : "Could not reach Electrum server",
    };
  } finally {
    try {
      sock?.destroy();
    } catch {
      /* ignore */
    }
  }
}

let priceCache = null;
const PRICE_TTL_MS = 60_000;

export function resetBtcPriceCache() {
  priceCache = null;
}

export async function fetchBtcPriceUsd(
  fetcher = fetch,
  { feeds = DEFAULT_PRICE_FEEDS, hasProxy = true, allowDirect = false, requireTor = false } = {},
) {
  if (requireTor && !hasProxy && !allowDirect) {
    return null;
  }
  const now = Date.now();
  if (priceCache && now - priceCache.updatedAt < PRICE_TTL_MS) {
    return priceCache.usd;
  }
  const candidates = [...(Array.isArray(feeds) && feeds.length > 0 ? feeds : DEFAULT_PRICE_FEEDS)];
  for (let i = candidates.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    const tmp = candidates[i];
    candidates[i] = candidates[j];
    candidates[j] = tmp;
  }
  const selected = candidates.slice(0, Math.min(3, candidates.length));
  const results = await Promise.allSettled(
    selected.map(async (feed) => {
      const url = typeof feed === "string" ? feed : feed.url;
      const parse = typeof feed === "function" ? feed : (feed?.parse ?? ((d) => d?.USD));
      const res = await fetcher(url, { signal: AbortSignal.timeout(4500) });
      if (!res.ok) return null;
      const data = await res.json();
      const usd = parse(data);
      return typeof usd === "number" && Number.isFinite(usd) && usd > 0 ? usd : null;
    }),
  );
  const prices = results
    .filter((r) => r.status === "fulfilled" && typeof r.value === "number" && r.value > 0)
    .map((r) => r.value)
    .sort((a, b) => a - b);

  if (prices.length === 0) return priceCache?.usd ?? null;
  const median = prices[Math.floor(prices.length / 2)];
  const consistent = prices.filter((p) => Math.abs(p - median) / median <= 0.15);
  const finalPrices = consistent.length > 0 ? consistent : [median];
  const chosen = finalPrices[Math.floor(finalPrices.length / 2)];
  priceCache = { usd: chosen, updatedAt: now };
  return chosen;
}

export function classifySettlementState({
  found,
  exactMatch,
  confirmations = 0,
  minConfirmations = DEFAULT_MIN_CONFIRMATIONS,
  previouslyConfirmed = false,
}) {
  if (!found) {
    return previouslyConfirmed ? SETTLEMENT_STATES.REORGED : SETTLEMENT_STATES.INVALID;
  }
  if (!exactMatch) {
    return SETTLEMENT_STATES.INVALID;
  }
  if (confirmations <= 0) {
    return previouslyConfirmed ? SETTLEMENT_STATES.REORGED : SETTLEMENT_STATES.MEMPOOL_SEEN;
  }
  if (confirmations < minConfirmations) {
    return SETTLEMENT_STATES.CONFIRMING;
  }
  if (confirmations >= FINAL_CONFIRMATIONS) {
    return SETTLEMENT_STATES.FINAL;
  }
  return SETTLEMENT_STATES.CONFIRMED;
}

export function recordLocalSettlementVerification(state, { target, actor, verification }) {
  if (!state || typeof target !== "number" || !actor || !verification) return null;
  const map = state.settlements.get(target) ?? new Map();
  const prev = map.get(actor);
  if (
    verification.state === SETTLEMENT_STATES.UNVERIFIED &&
    prev &&
    (prev.verifiedOnChain ||
      prev.state === SETTLEMENT_STATES.CONFIRMED ||
      prev.state === SETTLEMENT_STATES.FINAL)
  ) {
    return prev;
  }
  const next = {
    ...(prev ?? { alias: actor, at: new Date().toISOString() }),
    txid: verification.txid,
    paidSats: verification.paidSats,
    confirmations: verification.confirmations,
    verifiedOnChain: Boolean(verification.confirmedMatch),
    state: verification.state,
    verificationSource: verification.verificationSource,
    authoritative: Boolean(verification.authoritative),
  };
  map.set(actor, next);
  state.settlements.set(target, map);
  if (verification.txid && state.localVerifications) {
    state.localVerifications.set(`${target}:${verification.txid}`, {
      verifiedOnChain: Boolean(verification.confirmedMatch),
      state: verification.state,
      paidSats: verification.paidSats,
      confirmations: verification.confirmations,
      verificationSource: verification.verificationSource,
    });
  }
  return next;
}

async function querySingleEsploraMirror(
  mirrorBase,
  { normTxId, targetAddress, normBlockHash },
  fetcher,
) {
  const base = mirrorBase.replace(/\/+$/, "");
  const [txRes, tipRes] = await Promise.all([
    fetcher(`${base}/tx/${normTxId}`, { signal: AbortSignal.timeout(7000) }),
    fetcher(`${base}/blocks/tip/height`, { signal: AbortSignal.timeout(7000) }).catch(() => null),
  ]);
  if (txRes.status === 404) {
    return { status: "not_found", mirror: base };
  }
  if (!txRes.ok) {
    return { status: "error", mirror: base, error: `HTTP ${txRes.status}` };
  }
  const txData = await txRes.json();
  if (typeof txData?.txid === "string" && txData.txid.toLowerCase() !== normTxId) {
    return { status: "mismatch", mirror: base, error: "Mismatched txid" };
  }
  const vout = Array.isArray(txData?.vout) ? txData.vout : [];
  let paidSats = 0;
  for (const output of vout) {
    if (
      typeof output?.scriptpubkey_address === "string" &&
      output.scriptpubkey_address.toLowerCase() === targetAddress &&
      typeof output?.value === "number" &&
      Number.isSafeInteger(output.value) &&
      output.value > 0 &&
      output.value <= MAX_BTC_SATS
    ) {
      paidSats += output.value;
    }
  }
  const rawConfirmed = Boolean(txData?.status?.confirmed);
  const blockHeight =
    typeof txData?.status?.block_height === "number" ? txData.status.block_height : null;
  const reportedBlockHash =
    typeof txData?.status?.block_hash === "string" &&
    /^[0-9a-f]{64}$/i.test(txData.status.block_hash)
      ? txData.status.block_hash.toLowerCase()
      : null;

  if (rawConfirmed && normBlockHash && reportedBlockHash && reportedBlockHash !== normBlockHash) {
    return { status: "error", mirror: base, error: "Block hash does not match expected blockHash" };
  }

  let verifiedBlockHash = reportedBlockHash;
  if (rawConfirmed && blockHeight !== null) {
    const heightHashRes = await fetcher(`${base}/block-height/${blockHeight}`, {
      signal: AbortSignal.timeout(6000),
    }).catch(() => null);
    if (heightHashRes && heightHashRes.ok) {
      const hTxt = (await heightHashRes.text()).trim().toLowerCase();
      if (/^[0-9a-f]{64}$/.test(hTxt)) {
        if (reportedBlockHash && hTxt !== reportedBlockHash) {
          return {
            status: "error",
            mirror: base,
            error: "Block height hash disagrees with tx block_hash",
          };
        }
        verifiedBlockHash = hTxt;
      }
    } else if (reportedBlockHash && heightHashRes && heightHashRes.status === 404) {
      return {
        status: "error",
        mirror: base,
        error: "Mirror failed block-height header sanity check",
      };
    }

    if (verifiedBlockHash) {
      const blkRes = await fetcher(`${base}/block/${verifiedBlockHash}`, {
        signal: AbortSignal.timeout(6000),
      }).catch(() => null);
      if (blkRes && blkRes.ok) {
        try {
          const blkJson = await blkRes.json();
          const blkId =
            typeof blkJson?.id === "string" ? blkJson.id.toLowerCase() : verifiedBlockHash;
          const blkH = typeof blkJson?.height === "number" ? blkJson.height : blockHeight;
          if (blkId !== verifiedBlockHash || blkH !== blockHeight) {
            return {
              status: "error",
              mirror: base,
              error: "Block header metadata mismatch",
            };
          }
        } catch {
          /* ignore non-JSON block summary */
        }
      }
    }
  }

  let tipHeight = null;
  if (tipRes && tipRes.ok) {
    const tipNum = Number((await tipRes.text()).trim());
    if (Number.isInteger(tipNum) && tipNum > 0) tipHeight = tipNum;
  }
  const confirmations =
    rawConfirmed && blockHeight !== null && tipHeight !== null && tipHeight >= blockHeight
      ? tipHeight - blockHeight + 1
      : rawConfirmed
        ? 1
        : 0;

  return {
    status: "found",
    mirror: base,
    paidSats,
    rawConfirmed,
    blockHeight,
    blockHash: verifiedBlockHash,
    confirmations,
  };
}

export async function verifyTxOnMempool(
  {
    txid,
    address,
    minSats,
    minConfirmations = DEFAULT_MIN_CONFIRMATIONS,
    previouslyConfirmed = false,
    btcRpcUrl = "",
    btcRpcAuth = "",
    electrumUrl = "",
    esploraMirrors = null,
    minSources = 2,
    hasProxy = true,
    allowDirect = false,
    requireTor = false,
    proxyUrl = "",
    blockHash = "",
    allowRegtestAddress = false,
  },
  fetcher = fetch,
) {
  if (!isValidTxId(txid)) {
    return {
      ok: false,
      state: SETTLEMENT_STATES.INVALID,
      error: "Invalid txid — expected 64-character hex transaction ID",
    };
  }
  let canRegtest = false;
  if (allowRegtestAddress && btcRpcUrl) {
    try {
      const u = new URL(btcRpcUrl);
      canRegtest = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname);
    } catch {
      canRegtest = false;
    }
  }
  const addrCheck = validateBtcAddress(address, { allowRegtest: canRegtest });
  if (!addrCheck.valid) {
    return {
      ok: false,
      state: SETTLEMENT_STATES.INVALID,
      error: `Invalid address: ${addrCheck.reason}`,
    };
  }
  if (!Number.isSafeInteger(minSats) || minSats < 1 || minSats > MAX_BTC_SATS) {
    return {
      ok: false,
      state: SETTLEMENT_STATES.INVALID,
      error: "Invalid expected satoshi amount",
    };
  }
  const reqConf =
    Number.isInteger(minConfirmations) && minConfirmations >= 1
      ? minConfirmations
      : DEFAULT_MIN_CONFIRMATIONS;

  const normTxId = txid.toLowerCase();
  const normBlockHash =
    typeof blockHash === "string" && /^[0-9a-f]{64}$/i.test(blockHash.trim())
      ? blockHash.trim().toLowerCase()
      : "";

  // Optional independent Bitcoin Core JSON-RPC verification when configured.
  // Note: querying confirmed transactions without blockHash requires bitcoind -txindex=1.
  if (btcRpcUrl) {
    if (requireTor && !hasProxy && !allowDirect && !isLoopbackEndpoint(btcRpcUrl)) {
      return {
        ok: false,
        found: null,
        txid: normTxId,
        state: SETTLEMENT_STATES.UNVERIFIED,
        verificationSource: "bitcoin-core-rpc",
        authoritative: false,
        error: "Refusing remote Bitcoin Core RPC without Tor proxy (fail-closed)",
      };
    }
    const rpcUnverified = (error) => ({
      ok: false,
      found: null,
      txid: normTxId,
      state: SETTLEMENT_STATES.UNVERIFIED,
      verificationSource: "bitcoin-core-rpc",
      authoritative: false,
      error,
    });
    try {
      const headers = { "content-type": "application/json" };
      if (btcRpcAuth) {
        headers.authorization = `Basic ${Buffer.from(btcRpcAuth, "utf8").toString("base64")}`;
      }
      const rpcParams = normBlockHash ? [normTxId, true, normBlockHash] : [normTxId, true];
      const res = await fetcher(btcRpcUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "openbit",
          method: "getrawtransaction",
          params: rpcParams,
        }),
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) {
        return rpcUnverified(
          res.status === 401 || res.status === 403
            ? `Bitcoin Core RPC authentication failed (HTTP ${res.status})`
            : `Bitcoin Core RPC returned HTTP ${res.status}`,
        );
      }
      const rpcJson = await res.json();
      if (rpcJson?.error) {
        const rpcCode = rpcJson.error.code;
        const rpcMsg = String(rpcJson.error.message || "");
        if (rpcCode === -5) {
          // Error -5 without -txindex returns "No such mempool transaction. Use -txindex or provide a block hash..."
          if (!normBlockHash && /txindex/i.test(rpcMsg)) {
            return rpcUnverified(
              "Bitcoin Core node lacks -txindex=1 for confirmed tx lookup (or supply blockHash)",
            );
          }
          // When message does not explicitly mention "mempool or blockchain", check getindexinfo if available
          let hasSyncedTxIndex = Boolean(normBlockHash) || /blockchain transaction/i.test(rpcMsg);
          if (!hasSyncedTxIndex) {
            try {
              const idxRes = await fetcher(btcRpcUrl, {
                method: "POST",
                headers,
                body: JSON.stringify({
                  jsonrpc: "2.0",
                  id: "openbit-idx",
                  method: "getindexinfo",
                  params: [],
                }),
                signal: AbortSignal.timeout(4000),
              });
              if (idxRes.ok) {
                const idxJson = await idxRes.json();
                hasSyncedTxIndex = Boolean(idxJson?.result?.txindex?.synced);
              }
            } catch {
              hasSyncedTxIndex = false;
            }
          }
          if (!hasSyncedTxIndex) {
            return rpcUnverified(
              "Bitcoin Core node does not have a synced -txindex=1 to verify confirmed transactions",
            );
          }
          return {
            ok: false,
            found: false,
            txid: normTxId,
            state: previouslyConfirmed ? SETTLEMENT_STATES.REORGED : SETTLEMENT_STATES.INVALID,
            verificationSource: "bitcoin-core-rpc",
            authoritative: true,
            error: previouslyConfirmed
              ? "Previously confirmed transaction missing on Bitcoin Core node (possible reorg)"
              : rpcMsg || "Transaction not found on Bitcoin Core node",
          };
        }
        return rpcUnverified(
          `Bitcoin Core RPC error (${rpcCode ?? "unknown"}): ${rpcMsg || "verification failed"}`,
        );
      }
      const txResult = rpcJson?.result;
      if (
        !txResult ||
        typeof txResult.txid !== "string" ||
        txResult.txid.toLowerCase() !== normTxId
      ) {
        return {
          ok: false,
          found: false,
          txid: normTxId,
          state: SETTLEMENT_STATES.INVALID,
          verificationSource: "bitcoin-core-rpc",
          authoritative: true,
          error: "Bitcoin Core RPC returned mismatched or missing transaction ID",
        };
      }
      const vout = Array.isArray(txResult?.vout) ? txResult.vout : [];
      let paidSats = 0;
      for (const output of vout) {
        const outAddr = output?.scriptPubKey?.address;
        const valBtc = output?.value;
        if (
          typeof outAddr === "string" &&
          outAddr.toLowerCase() === addrCheck.address &&
          typeof valBtc === "number" &&
          Number.isFinite(valBtc) &&
          valBtc > 0 &&
          valBtc <= 21_000_000
        ) {
          const outSats = Math.round(valBtc * SATS_PER_BTC);
          if (Number.isSafeInteger(outSats) && outSats > 0 && outSats <= MAX_BTC_SATS) {
            paidSats += outSats;
          }
        }
      }
      const confirmations =
        typeof txResult?.confirmations === "number" && txResult.confirmations >= 0
          ? txResult.confirmations
          : 0;
      const confirmed = confirmations >= reqConf;
      const exactMatch = paidSats >= minSats;
      const confirmedMatch = exactMatch && confirmed;
      const state = classifySettlementState({
        found: true,
        exactMatch,
        confirmations,
        minConfirmations: reqConf,
        previouslyConfirmed,
      });
      return {
        ok: true,
        found: true,
        txid: normTxId,
        address: addrCheck.address,
        paidSats,
        minSats,
        exactMatch,
        confirmed,
        confirmedMatch,
        confirmations,
        minConfirmations: reqConf,
        state,
        verificationSource: "bitcoin-core-rpc",
        authoritative: true,
        claimantUnprovenOnChain: true,
        blockHeight: null,
      };
    } catch {
      return rpcUnverified("Could not reach configured Bitcoin Core RPC node");
    }
  }

  let electrumResult = null;
  if (electrumUrl) {
    electrumResult = await verifyTxViaElectrum({
      electrumUrl,
      txid: normTxId,
      address: addrCheck.address,
      minSats,
      minConfirmations: reqConf,
      previouslyConfirmed,
      proxyUrl,
      allowDirect,
      blockHash: normBlockHash,
    });
    if (esploraMirrors && Array.isArray(esploraMirrors) && esploraMirrors.length === 0) {
      return electrumResult;
    }
  }

  const rawPool =
    Array.isArray(esploraMirrors) && esploraMirrors.length > 0
      ? esploraMirrors
      : DEFAULT_ESPLORA_MIRRORS;
  let mirrors;
  try {
    mirrors = selectRandomizedMirrors(rawPool, { hasProxy });
  } catch (err) {
    return {
      ok: false,
      found: null,
      txid: normTxId,
      state: SETTLEMENT_STATES.UNVERIFIED,
      verificationSource: "esplora-pool (provider-reported)",
      authoritative: false,
      error: err instanceof Error ? err.message : "Invalid Esplora mirror pool",
    };
  }
  if (mirrors.length === 0) {
    return (
      electrumResult ?? {
        ok: false,
        found: null,
        txid: normTxId,
        state: SETTLEMENT_STATES.UNVERIFIED,
        verificationSource: "esplora-pool (provider-reported)",
        authoritative: false,
        error: "No eligible Esplora mirrors available",
      }
    );
  }
  if (requireTor && !hasProxy && !allowDirect && !mirrors.every((m) => isLoopbackEndpoint(m))) {
    return {
      ok: false,
      found: null,
      txid: normTxId,
      state: SETTLEMENT_STATES.UNVERIFIED,
      verificationSource: "esplora-pool (fail-closed)",
      authoritative: false,
      error: "Refusing clearnet Esplora check without active Tor proxy (fail-closed)",
    };
  }

  const requiredSources = Math.min(Math.max(1, minSources), mirrors.length);
  const initialCount = Math.min(mirrors.length, Math.max(requiredSources, 3));
  const initialMirrors = mirrors.slice(0, initialCount);

  try {
    const queryBatch = async (batch) => {
      const settled = await Promise.allSettled(
        batch.map((m) =>
          querySingleEsploraMirror(
            m,
            { normTxId, targetAddress: addrCheck.address, normBlockHash },
            fetcher,
          ),
        ),
      );
      return settled.map((s) =>
        s.status === "fulfilled" ? s.value : { status: "error", error: "network error" },
      );
    };

    const responses = await queryBatch(initialMirrors);
    const validSoFar = responses.filter(
      (r) => r.status === "found" || r.status === "not_found",
    ).length;
    if (validSoFar < requiredSources && initialCount < mirrors.length) {
      const extra = await queryBatch(mirrors.slice(initialCount));
      responses.push(...extra);
    }

    const mismatches = responses.filter((r) => r.status === "mismatch");
    if (mismatches.length > 0 && responses.filter((r) => r.status === "found").length === 0) {
      return {
        ok: false,
        found: false,
        txid: normTxId,
        state: SETTLEMENT_STATES.INVALID,
        verificationSource: "esplora-quorum (provider-reported)",
        authoritative: false,
        error: "Esplora API returned mismatched transaction ID",
      };
    }

    const foundList = responses.filter((r) => r.status === "found");
    const notFoundList = responses.filter((r) => r.status === "not_found");

    if (foundList.length === 0 && notFoundList.length >= requiredSources) {
      return {
        ok: false,
        found: false,
        txid: normTxId,
        state: previouslyConfirmed ? SETTLEMENT_STATES.UNVERIFIED : SETTLEMENT_STATES.INVALID,
        verificationSource: `esplora-quorum (${notFoundList.length} mirrors)`,
        authoritative: false,
        error: previouslyConfirmed
          ? "Transaction missing on third-party providers (kept UNVERIFIED; configure Bitcoin Core RPC for authoritative reorg check)"
          : "Transaction not found on Bitcoin mempool or chain",
      };
    }

    if (foundList.length === 0) {
      return (
        electrumResult ?? {
          ok: false,
          found: null,
          txid: normTxId,
          state: SETTLEMENT_STATES.UNVERIFIED,
          verificationSource: "esplora-quorum (provider-reported)",
          authoritative: false,
          error: "Could not reach enough Bitcoin Esplora mirrors",
        }
      );
    }

    // Group found results by consensus tuple (paidSats|rawConfirmed|blockHeight|blockHash)
    const buckets = new Map();
    for (const r of foundList) {
      const key = `${r.paidSats}|${r.rawConfirmed ? 1 : 0}|${r.blockHeight ?? ""}|${r.blockHash ?? ""}`;
      const list = buckets.get(key) ?? [];
      list.push(r);
      buckets.set(key, list);
    }
    let bestBucket = [];
    for (const list of buckets.values()) {
      if (list.length > bestBucket.length) bestBucket = list;
    }

    // If Electrum was also queried, require agreement with Esplora consensus
    let electrumAgreed = false;
    if (electrumResult && bestBucket.length > 0) {
      if (electrumResult.ok && electrumResult.found) {
        const rep = bestBucket[0];
        const hashAgree =
          !rep.blockHash || !electrumResult.blockHash || rep.blockHash === electrumResult.blockHash;
        const heightAgree =
          rep.blockHeight === null ||
          electrumResult.blockHeight === null ||
          rep.blockHeight === electrumResult.blockHeight;
        if (rep.paidSats !== electrumResult.paidSats || !hashAgree || !heightAgree) {
          return {
            ok: false,
            found: null,
            txid: normTxId,
            state: SETTLEMENT_STATES.UNVERIFIED,
            verificationSource: "esplora+electrum (disagreement)",
            authoritative: false,
            error: "Electrum and Esplora mirrors disagreed on tx amount or block header",
          };
        }
        electrumAgreed = true;
      } else if (electrumResult.found === false) {
        return {
          ok: false,
          found: null,
          txid: normTxId,
          state: SETTLEMENT_STATES.UNVERIFIED,
          verificationSource: "esplora+electrum (disagreement)",
          authoritative: false,
          error: electrumResult.error || "Configured Electrum server did not find tx for address",
        };
      }
    }

    const totalAgreeing = bestBucket.length + (electrumAgreed ? 1 : 0);
    if (totalAgreeing < requiredSources) {
      return {
        ok: false,
        found: null,
        txid: normTxId,
        state: SETTLEMENT_STATES.UNVERIFIED,
        verificationSource: "esplora-quorum (uncorroborated)",
        authoritative: false,
        error: `Multi-source sanity check failed (${totalAgreeing}/${requiredSources} agreeing sources)`,
      };
    }

    const rep = bestBucket[0];
    const minConfirmationsObserved = Math.min(
      ...bestBucket.map((r) => r.confirmations),
      ...(electrumAgreed ? [electrumResult.confirmations] : []),
    );
    const exactMatch = rep.paidSats >= minSats;
    const confirmed = minConfirmationsObserved >= reqConf;
    const confirmedMatch = exactMatch && confirmed;
    const state = classifySettlementState({
      found: true,
      exactMatch,
      confirmations: minConfirmationsObserved,
      minConfirmations: reqConf,
      previouslyConfirmed,
    });
    const hostTags = bestBucket.map((r) => {
      try {
        return new URL(r.mirror).hostname;
      } catch {
        return r.mirror;
      }
    });
    if (electrumAgreed && electrumUrl) hostTags.push("electrum");

    return {
      ok: true,
      found: true,
      txid: normTxId,
      address: addrCheck.address,
      paidSats: rep.paidSats,
      minSats,
      exactMatch,
      confirmed,
      confirmedMatch,
      confirmations: minConfirmationsObserved,
      minConfirmations: reqConf,
      state,
      verificationSource: `${hostTags.join("+")} (${totalAgreeing}-source sanity checked)`,
      authoritative: false,
      claimantUnprovenOnChain: true,
      blockHeight: rep.blockHeight,
      blockHash: rep.blockHash,
    };
  } catch {
    return (
      electrumResult ?? {
        ok: false,
        found: null,
        txid: normTxId,
        state: SETTLEMENT_STATES.UNVERIFIED,
        verificationSource: "esplora-quorum (provider-reported)",
        authoritative: false,
        error: "Could not reach Bitcoin mempool verification service",
      }
    );
  }
}
