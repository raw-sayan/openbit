#!/usr/bin/env node
/**
 * openbit — Zero-Website Terminal & Tor E2EE Sidegroup Chat
 *
 * Usage:
 *   openbit                  Interactive launcher (Enter = random room)
 *   openbit 4829             Join encrypted room #4829 straight in terminal
 *   openbit 4829 --tor       Route all traffic via Tor SOCKS5h
 *   openbit 4829 --relay url Connect through a self-hosted blind relay
 */

import { webcrypto } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import QRCode from "qrcode";
import { createBlindRelay } from "../relay/server.mjs";
import {
  MAX_TTL_SEC,
  canonicalEnvelopeV4,
  computeBlockIdV4,
  computeGateCredentials,
  computeGateId,
  createIdentity,
  decryptLocalSecret,
  deriveRoomBundle,
  eciesUnwrapSeed,
  eciesWrapSeed,
  encryptLocalSecret,
  ephemeralBlockAlias,
  epochAad,
  exportDurableIdentity,
  importDurableIdentity,
  makeAlias,
  mineGatePow,
  minePow,
  open,
  ratchetBundle,
  ratchetBundlePcs,
  resolveTarget,
  sanitizeTerminalText,
  seal,
  signEnvelope,
  toHex,
  validateRoomPasscode,
  verifyBlockHashV2,
  verifyPayloadEnvelope,
  wipeBundle,
  wipeIdentity,
} from "./crypto.mjs";
import { createDagLedger, sortDagNodes } from "./dag.mjs";
import {
  clearNwcVault,
  getNwcBalance,
  loadNwcVault,
  migrateNwcVault,
  openDesktopWalletUri,
  parseNwcUri,
  payNwcInvoice,
  saveNwcVault,
  validateWalletPassphrase,
  wipeNwcConfig,
} from "./nwc.mjs";
import { loadNostrRelayPool } from "./nostr-transport.mjs";
import {
  createCliTransport,
  detectTorProxy,
  findLocalTorBinary,
  isLoopbackEndpoint,
  isOnionEndpoint,
  parseProxyUrl,
  resetTorData,
  resolveTorTransport,
  validateRelayEndpointUrl,
} from "./transport.mjs";
import {
  DEFAULT_MIN_CONFIRMATIONS,
  HIGH_VALUE_THRESHOLD_SATS,
  SETTLEMENT_STATES,
  applyBlockToLedgerState,
  buildBip21Uri,
  buildLightningUri,
  computePeerSafetyNumber,
  createSplitSnapshot,
  createTerminalLedgerState,
  fetchBtcPriceUsd,
  formatAddressEdgesAnsi,
  formatBtc,
  formatFiatEstimate,
  formatSats,
  getBlockExpectedSats,
  getBlockTargetKeyStatus,
  getBlockWalletUri,
  hasAliasConflict,
  isPeerVerified,
  parseInteractiveAmount,
  parseLightningInvoice,
  parseTerminalCryptoCommand,
  recordLocalSettlementVerification,
  resolvePeerByAlias,
  resolveTargetAddressForBlock,
  revokePeerFingerprint,
  satsToBtc,
  shortBtcAddress,
  validateBtcAddress,
  validateLightningBlockAmount,
  verifyPeerFingerprint,
  verifyTxOnMempool,
} from "./terminal-pay.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_SUPABASE_URL = "https://ysibtufnczfizyxwdkzt.supabase.co";
const DEFAULT_SUPABASE_KEY = "sb_publishable_KHycO2YnnoskJZbYdGP_8A_d3A4OO-7";
const DEFAULT_MESSAGE_TTL_SEC = 300;
const DEFAULT_AUTO_REKEY_INTERVAL = 20;
const PERSISTENT_KINDS = new Set([
  "rekey",
  "wallet",
  "pay",
  "split",
  "settle",
  "vote",
  "rsvp",
  "ack",
  "dag_sync",
]);

function wipeTerminalScreenAndScrollback() {
  process.stdout.write("\x1b[2J\x1b[3J\x1b[H");
}

function parseTtlInput(raw) {
  const clean = String(raw ?? "")
    .trim()
    .toLowerCase();
  if (!clean) return { invalid: true };
  if (clean === "off" || clean === "none" || clean === "0" || clean === "disable") {
    return { ttl: null };
  }
  const m = /^(\d+)(s|m|h)?$/.exec(clean);
  if (!m) return { invalid: true };
  const n = Number(m[1]);
  const unit = m[2] ?? "s";
  if (!Number.isFinite(n) || n <= 0) return { invalid: true };
  const secs = unit === "m" ? n * 60 : unit === "h" ? n * 3600 : n;
  return { ttl: Math.min(Math.max(Math.round(secs), 5), MAX_TTL_SEC) };
}

const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  white: "\x1b[38;2;245;245;245m",
  silver: "\x1b[38;2;165;165;165m",
  green: "\x1b[38;2;30;215;96m",
  greenPill: "\x1b[48;2;30;215;96m\x1b[38;2;0;0;0m\x1b[1m",
  amber: "\x1b[38;2;255;164;43m",
  btcOrange: "\x1b[38;2;247;147;26m",
  btcPill: "\x1b[48;2;247;147;26m\x1b[38;2;18;18;18m\x1b[1m",
  cyan: "\x1b[38;2;83;157;245m",
  alert: "\x1b[38;2;243;114;127m",
};

function startSpinner(text) {
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  let idx = 0;
  let current = text;
  if (!process.stdout.isTTY) {
    process.stdout.write(`${C.dim}${text}${C.reset}\n`);
    return {
      update(next) {
        current = next;
      },
      stop() {},
    };
  }
  const timer = setInterval(() => {
    const f = frames[idx++ % frames.length];
    process.stdout.write(`\r\x1b[2K${C.green}${f}${C.reset} ${C.dim}${current}${C.reset}`);
  }, 80);
  return {
    update(next) {
      current = next;
    },
    stop() {
      clearInterval(timer);
      process.stdout.write("\r\x1b[2K");
    },
  };
}

function renderBrandHeader({ roomLabel, alias, pubFp, height, extraLine } = {}) {
  const G = C.green;
  const B = `${C.green}${C.bold}`;
  const R = C.reset;

  const logo = [
    `  ${G}▄█████▄${R}   `,
    `${G}▄█▀${R} ${B}▄▄▄${R} ${G}▀█▄${R} `,
    `${G}██${R}  ${B}█◉█${R}  ${G}██${R} `,
    `${G}▀█▄${R} ${B}▀▀▀${R} ${G}▄█▀${R} `,
    `  ${G}▀█████▀${R}   `,
  ];

  const ruleWidth = Math.min(Math.max((process.stdout.columns || 80) - 18, 36), 62);
  const hairline = `${G}${"─".repeat(ruleWidth)}${R}`;

  const info = [
    `${B}openbit${R}  ${C.greenPill} v2.0 ${R}  ${G}private end-to-end encrypted chat${R}`,
    roomLabel
      ? `${G}room${R}   ${B}#${roomLabel}${R}${
          typeof height === "number" ? `  ${G}·  ${height} msg(s)${R}` : ""
        }`
      : `${G}mode${R}   ${B}instant private chat${R}  ${G}·  no accounts needed${R}`,
    alias
      ? `${G}you${R}    ${B}@${alias}${R} ${G}#${pubFp ?? "0000"}  ·  end-to-end encrypted${R}`
      : `${G}lock${R}   ${B}end-to-end encrypted${R}  ${G}·  passcode protected${R}`,
    extraLine ?? `${G}cmds${R}   ${B}/pay  /ttl  /rekey  /verify  /lock  /nuke  /help  /quit${R}`,
    hairline,
  ];

  const out = [""];
  for (let i = 0; i < logo.length; i++) {
    out.push(` ${logo[i]}  ${info[i] ?? ""}`);
  }
  out.push("");
  return out.join("\n");
}

function loadEnv() {
  const envPath = path.join(ROOT, ".env");
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim();
    let v = trimmed.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (!process.env[k]) process.env[k] = v;
  }
}

function renderAnsiQr(value) {
  const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
  const n = qr.modules.size;
  const pad = 2;
  const total = n + pad * 2;
  const at = (x, y) => {
    const mx = x - pad;
    const my = y - pad;
    if (mx < 0 || my < 0 || mx >= n || my >= n) return 0;
    return qr.modules.get(my, mx) ? 1 : 0;
  };
  const lines = [];
  for (let y = 0; y < total; y += 2) {
    let row = "\x1b[47;30m";
    for (let x = 0; x < total; x++) {
      const top = at(x, y);
      const bot = y + 1 < total ? at(x, y + 1) : 0;
      if (top && bot) row += "█";
      else if (top && !bot) row += "▀";
      else if (!top && bot) row += "▄";
      else row += " ";
    }
    row += "\x1b[0m";
    lines.push(row);
  }
  return lines.join("\n");
}

async function readPipedLine() {
  if (process.stdin.readableEnded) return null;
  return new Promise((resolve) => {
    const chunks = [];
    let sawAny = false;
    let done = false;

    const finish = (val) => {
      if (done) return;
      done = true;
      process.stdin.off("readable", onReadable);
      process.stdin.off("end", onEnd);
      resolve(val);
    };

    const tryRead = () => {
      let chunk;
      while ((chunk = process.stdin.read(1)) !== null) {
        sawAny = true;
        if (chunk[0] === 0x0a) {
          finish(Buffer.concat(chunks).toString("utf8").replace(/\r$/, ""));
          return;
        }
        chunks.push(chunk);
      }
      if (process.stdin.readableEnded) {
        finish(sawAny ? Buffer.concat(chunks).toString("utf8").replace(/\r$/, "") : null);
      }
    };

    const onReadable = () => tryRead();
    const onEnd = () => {
      finish(sawAny ? Buffer.concat(chunks).toString("utf8").replace(/\r$/, "") : null);
    };

    process.stdin.on("readable", onReadable);
    process.stdin.on("end", onEnd);
    tryRead();
  });
}

async function askSecret(promptText) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    process.stdout.write(promptText);
    return readPipedLine();
  }

  return new Promise((resolve) => {
    process.stdout.write(promptText);
    const wasRaw = Boolean(process.stdin.isRaw);
    process.stdin.setRawMode(true);
    process.stdin.resume();

    const chars = [];
    const cleanup = () => {
      process.stdin.off("data", onData);
      try {
        process.stdin.setRawMode(wasRaw);
      } catch {
        /* ignore */
      }
      process.stdin.pause();
    };
    const finishChars = () => {
      const val = chars.join("");
      chars.fill("");
      return val;
    };

    let escState = 0;
    const onData = (buf) => {
      const str = buf.toString("utf8");
      for (const ch of str) {
        if (escState === 1) {
          escState = ch === "[" || ch === "O" ? 2 : 0;
          continue;
        }
        if (escState === 2) {
          if (ch >= "@" && ch <= "~") escState = 0;
          continue;
        }
        if (ch === "\x1b") {
          escState = 1;
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stdout.write("\n");
          resolve(finishChars());
          return;
        }
        if (ch === "\u0003") {
          chars.fill("");
          cleanup();
          process.stdout.write("\n");
          process.exit(130);
        }
        if (ch === "\u0004") {
          cleanup();
          process.stdout.write("\n");
          resolve(chars.length > 0 ? finishChars() : null);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (chars.length > 0) {
            chars.pop();
            process.stdout.write("\b \b");
          }
          continue;
        }
        if (ch.codePointAt(0) >= 0x20) {
          chars.push(ch);
          process.stdout.write("*");
        }
      }
    };

    process.stdin.on("data", onData);
  });
}

async function seedDecoyRoom(transport, decoyBundle) {
  const decoyId = await createIdentity();
  const decoyAlias = makeAlias();
  const samples = [
    "hey, running ~10m late for coffee",
    "no worries, grabbing a table by the window",
  ];
  for (const text of samples) {
    const clientSeq = toHex(webcrypto.getRandomValues(new Uint8Array(12)));
    const ts = Date.now();
    const canonical = canonicalEnvelopeV4({
      version: 4,
      kind: "msg",
      alias: decoyAlias,
      pubFp: decoyId.pubFp,
      clientSeq,
      t: text,
      meta: null,
      ttl: null,
      expiresAtMs: null,
      epoch: decoyBundle.epoch,
      parentHashes: [],
      ts,
      encPub: decoyId.encPub,
      roomFp: decoyBundle.fingerprint,
    });
    const [sig, pow] = await Promise.all([
      signEnvelope(decoyId.signKey, canonical),
      minePow(clientSeq),
    ]);
    const env = {
      v: 4,
      kind: "msg",
      t: text,
      alias: decoyAlias,
      pub: decoyId.pub,
      pubFp: decoyId.pubFp,
      encPub: decoyId.encPub,
      sig,
      clientSeq,
      clientNonce: pow.nonce,
      clientPow: pow.hash,
      ts,
      parentHashes: [],
      ttl: null,
      expiresAtMs: null,
      epoch: decoyBundle.epoch,
      meta: null,
    };
    const sealed = await seal(decoyBundle.aesKey, env, epochAad(decoyBundle));
    await transport.rpc("commit_block", {
      p_code_hash: decoyBundle.fingerprint,
      p_alias: ephemeralBlockAlias(),
      p_ciphertext: sealed.ciphertext,
      p_iv: sealed.iv,
      p_kind: "msg",
    });
  }
}

async function checkLocalRelayHealth(baseUrl, timeoutMs = 400) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const res = await fetch(`${baseUrl}/health`, { signal: controller.signal });
    clearTimeout(timer);
    if (!res.ok) return false;
    const data = await res.json();
    return Boolean(data?.ok);
  } catch {
    return false;
  }
}

async function startEmbeddedRelay() {
  const defaultBase = "http://127.0.0.1:8787";
  if (await checkLocalRelayHealth(defaultBase)) {
    return { relayUrl: defaultBase, close: null, reused: true };
  }
  const relay = createBlindRelay({ dataFile: null });
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  const listenOn = (port) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => {
        server.off("error", reject);
        resolve(server.address().port);
      });
    });

  let boundPort;
  try {
    boundPort = await listenOn(8787);
  } catch {
    boundPort = await listenOn(0);
  }
  return {
    relayUrl: `http://127.0.0.1:${boundPort}`,
    reused: false,
    close: () => {
      try {
        server.closeAllConnections?.();
        server.close();
      } catch {
        /* ignore */
      }
    },
  };
}

async function startTerminalChat(
  phrase,
  {
    pin = "",
    decoyPin = "",
    kdfSalt = "",
    inviteUri = "",
    duress = false,
    durableId = false,
    minConfirmations = DEFAULT_MIN_CONFIRMATIONS,
    version = "v2",
    nick = "",
    label = "",
    relayUrl = "",
    nostrRelays = null,
    useSupabase = false,
    useLocal = false,
    proxyUrl = "",
    explicitTor = false,
    allowDirect = false,
    allowLegacyV2 = false,
    allowUnverifiedPay = false,
    allowDeviceKeyWallet = false,
    showInvalid = false,
    defaultTtl = DEFAULT_MESSAGE_TTL_SEC,
    autoRekeyEvery = DEFAULT_AUTO_REKEY_INTERVAL,
    torBridgeMode = "",
    torBridgeLines = null,
    torPtBin = "",
    onionRendezvous = false,
    esploraMirrors = null,
    electrumUrl = "",
  } = {},
) {
  loadEnv();
  const cfg = loadCliConfig();
  const hasUrlEnv =
    Object.prototype.hasOwnProperty.call(process.env, "SUPABASE_URL") ||
    Object.prototype.hasOwnProperty.call(process.env, "VITE_SUPABASE_URL");
  const hasKeyEnv =
    Object.prototype.hasOwnProperty.call(process.env, "SUPABASE_PUBLISHABLE_KEY") ||
    Object.prototype.hasOwnProperty.call(process.env, "VITE_SUPABASE_PUBLISHABLE_KEY");
  const envUrl = process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || "";
  const envKey =
    process.env.SUPABASE_PUBLISHABLE_KEY || process.env.VITE_SUPABASE_PUBLISHABLE_KEY || "";
  const url = useSupabase ? envUrl || DEFAULT_SUPABASE_URL : hasUrlEnv ? envUrl : "";
  const key = useSupabase ? envKey || DEFAULT_SUPABASE_KEY : hasKeyEnv ? envKey : "";
  let resolvedRelay =
    relayUrl || process.env.OPENBIT_RELAY || process.env.BITCHAIN_RELAY || cfg.relayUrl || "";
  const configuredProxy =
    proxyUrl ||
    process.env.OPENBIT_PROXY ||
    process.env.BITCHAIN_PROXY ||
    (allowDirect ? "" : cfg.proxyUrl || "");
  const effectiveBridgeMode =
    torBridgeMode || process.env.OPENBIT_TOR_BRIDGES?.trim() || cfg.bridgeMode || "off";
  const effectiveBridgeLines =
    Array.isArray(torBridgeLines) && torBridgeLines.length > 0
      ? torBridgeLines
      : process.env.OPENBIT_TOR_BRIDGE_LINES
        ? process.env.OPENBIT_TOR_BRIDGE_LINES.split(/\r?\n|;/)
            .map((s) => s.trim())
            .filter(Boolean)
        : Array.isArray(cfg.bridgeLines)
          ? cfg.bridgeLines
          : [];
  const effectiveTorPtBin =
    torPtBin || process.env.OPENBIT_TOR_PT_BIN?.trim() || cfg.transportPluginPath || "";
  const resolvedEsploraMirrors =
    Array.isArray(esploraMirrors) && esploraMirrors.length > 0
      ? esploraMirrors
      : process.env.OPENBIT_ESPLORA_URLS
        ? process.env.OPENBIT_ESPLORA_URLS.split(/[\s,;]+/)
            .map((s) => s.trim())
            .filter(Boolean)
        : null;
  const resolvedElectrumUrl = electrumUrl || process.env.OPENBIT_ELECTRUM_URL?.trim() || "";
  const effectiveExplicitTor =
    explicitTor || onionRendezvous || Boolean(cfg.preferTor && !allowDirect);
  const effectiveAllowDirect =
    allowDirect || (cfg.torMode === "direct" && !explicitTor && !onionRendezvous);
  const hasCliOrEnvNostr = Boolean(nostrRelays || process.env.OPENBIT_NOSTR_RELAYS);
  const explicitLocalFallback =
    useLocal || (!resolvedRelay && !useSupabase && hasUrlEnv && !envUrl && !hasCliOrEnvNostr);

  let embeddedRelay = null;
  if (explicitLocalFallback || onionRendezvous) {
    embeddedRelay = await startEmbeddedRelay();
    resolvedRelay = embeddedRelay.relayUrl;
    if (!onionRendezvous) {
      if (embeddedRelay.reused) {
        console.log(`${C.dim}Connected to local room server (${resolvedRelay})${C.reset}`);
      } else {
        console.log(
          `${C.dim}Started local room server (${resolvedRelay}) — run "openbit setup" to chat across devices.${C.reset}`,
        );
      }
    }
  }

  const useNostrMesh = !resolvedRelay && !useSupabase && !(hasUrlEnv && envUrl && envKey);
  const relaysFile = path.join(CLI_CONFIG_DIR, "relays.json");
  const hasExplicitNostrRelays =
    Boolean(nostrRelays) ||
    Boolean(process.env.OPENBIT_NOSTR_RELAYS?.trim()) ||
    fs.existsSync(relaysFile);
  const resolvedNostrRelays = useNostrMesh
    ? loadNostrRelayPool({
        cliRelays: nostrRelays,
        configDir: CLI_CONFIG_DIR,
        hasProxy: true,
      })
    : [];
  const torCheckNostrRelays = hasExplicitNostrRelays
    ? resolvedNostrRelays
    : resolvedNostrRelays.filter((r) => !isOnionEndpoint(r));
  const nostrPowBits = process.env.OPENBIT_NOSTR_POW_BITS
    ? Number(process.env.OPENBIT_NOSTR_POW_BITS)
    : undefined;
  const nostrJitterSec = process.env.OPENBIT_NOSTR_JITTER_SEC
    ? Number(process.env.OPENBIT_NOSTR_JITTER_SEC)
    : undefined;
  const nostrMinAcks = process.env.OPENBIT_NOSTR_MIN_ACKS
    ? Number(process.env.OPENBIT_NOSTR_MIN_ACKS)
    : undefined;

  let torSpin = null;
  const promptPreRoomYesNo = async (question, defaultYes) => {
    if (!process.stdin.isTTY) return false;
    torSpin?.stop();
    torSpin = null;
    const rlPrompt = readline.createInterface({ input: process.stdin, output: process.stdout });
    const ans = (await ask(rlPrompt, question)).trim().toLowerCase();
    rlPrompt.close();
    if (!ans) return defaultYes;
    return ans === "y" || ans === "yes";
  };

  let torResolution;
  try {
    torResolution = await resolveTorTransport({
      relayUrl: resolvedRelay,
      nostrRelays: torCheckNostrRelays,
      proxyUrl: configuredProxy,
      explicitTor: effectiveExplicitTor,
      allowDirect: effectiveAllowDirect,
      bridgeMode: effectiveBridgeMode,
      bridgeLines: effectiveBridgeLines,
      transportPluginPath: effectiveTorPtBin,
      enableControlPort: onionRendezvous,
      promptInstall: () =>
        promptPreRoomYesNo(
          `${C.bold}Tor is not installed on this PC.${C.reset} Download & verify official Tor runtime (~15 MB) from torproject.org? ${C.dim}[Y/n]${C.reset}: `,
          true,
        ),
      promptDirect: () =>
        promptPreRoomYesNo(
          `${C.amber}Tor is unavailable.${C.reset} Connect DIRECTLY without Tor (your IP will be visible)? ${C.dim}[y/N]${C.reset}: `,
          false,
        ),
      onProgress: (pct) => {
        if (!torSpin) {
          torSpin = startSpinner(`Starting Tor (${pct}%)…`);
        } else {
          torSpin.update(`Starting Tor (${pct}%)…`);
        }
      },
      onStatus: (msg) => {
        torSpin?.stop();
        torSpin = null;
        if (msg.startsWith("WARNING:")) {
          console.log(`${C.amber}⚠ ${msg.slice("WARNING:".length).trim()}${C.reset}`);
        } else {
          console.log(`${C.green}✓ ${msg}${C.reset}`);
        }
      },
    });
  } catch (err) {
    torSpin?.stop();
    embeddedRelay?.close?.();
    console.error(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
    process.exit(1);
  }
  torSpin?.stop();

  let managedTorProcess = torResolution.managedTor;
  let resolvedProxy = torResolution.proxyUrl;
  let activeOnionRendezvous = null;
  if (onionRendezvous && embeddedRelay && managedTorProcess?.addOnion) {
    try {
      const localPort = Number(new URL(embeddedRelay.relayUrl).port || 8787);
      activeOnionRendezvous = await managedTorProcess.addOnion(localPort, 8787);
      console.log(
        `${C.green}✓ Tor v3 .onion rendezvous active:${C.reset} ${C.bold}${activeOnionRendezvous.onionUrl}${C.reset}`,
      );
      console.log(
        `${C.dim}Peers can join .onion-to-.onion via: openbit <invite> --relay ${activeOnionRendezvous.onionUrl}${C.reset}`,
      );
    } catch (err) {
      console.log(
        `${C.amber}⚠ Could not publish Tor v3 onion service: ${err instanceof Error ? err.message : String(err)}${C.reset}`,
      );
    }
  }
  let transport = null;
  const stopManagedTor = () => {
    try {
      if (activeOnionRendezvous?.serviceId && managedTorProcess?.delOnion) {
        void managedTorProcess.delOnion(activeOnionRendezvous.serviceId).catch(() => {});
      }
    } catch {
      /* ignore */
    }
    try {
      transport?.close?.();
    } catch {
      /* ignore */
    }
    try {
      managedTorProcess?.stop();
    } catch {
      /* ignore */
    }
    managedTorProcess = null;
    try {
      embeddedRelay?.close?.();
    } catch {
      /* ignore */
    }
  };
  process.once("exit", stopManagedTor);

  try {
    transport = createCliTransport({
      supabaseUrl: url,
      supabaseKey: key,
      relayUrl: resolvedRelay,
      proxyUrl: resolvedProxy,
      mode: useNostrMesh ? "nostr-mesh" : "",
      nostrRelays: resolvedNostrRelays,
      allowDirect: effectiveAllowDirect || torResolution.directFallback,
      powBits: nostrPowBits,
      jitterWindowSec: nostrJitterSec,
      minAcks: nostrMinAcks,
    });
  } catch (err) {
    stopManagedTor();
    console.error(`${C.alert}${err instanceof Error ? err.message : String(err)}${C.reset}`);
    process.exit(1);
  }

  const isNostrMesh = transport.mode === "nostr-mesh" || transport.mode === "nostr+tor";

  let cliPin = "";
  if (pin) {
    try {
      cliPin = validateRoomPasscode(pin);
    } catch (err) {
      stopManagedTor();
      console.error(`${C.alert}${err instanceof Error ? err.message : String(err)}${C.reset}`);
      process.exit(1);
    }
  }
  let cliDecoyPin = "";
  if (decoyPin) {
    try {
      cliDecoyPin = validateRoomPasscode(decoyPin);
      if (cliPin && cliDecoyPin === cliPin) {
        throw new Error("Decoy passcode must differ from primary passcode");
      }
    } catch (err) {
      stopManagedTor();
      console.error(`${C.alert}${err instanceof Error ? err.message : String(err)}${C.reset}`);
      process.exit(1);
    }
  }

  // Keep human-readable room label strictly local — NEVER send to server/relay
  const localRoomLabel = label || phrase.split(" ")[0];
  let alias = nick ? nick.slice(0, 24) : makeAlias();

  let bundle = null;
  let roomRows = null;
  let identity = null;

  if (isNostrMesh) {
    const isHighEntropySecret =
      /^[0-9a-f]{64}$/i.test(phrase.trim()) || phrase.trim().split(/\s+/).length >= 12;
    let activePin = cliPin;
    if (!activePin && !isHighEntropySecret) {
      console.log(
        `${C.amber}⚠ Short room code on decentralized relays has no central rate-limiter — passcode required.${C.reset}`,
      );
      while (!activePin) {
        const entered = await askSecret(
          `${C.bold}Room #${localRoomLabel} — enter passcode (8+ chars): ${C.reset}`,
        );
        if (entered === null) {
          stopManagedTor();
          process.exit(1);
        }
        try {
          activePin = validateRoomPasscode(entered);
        } catch (err) {
          console.log(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        }
      }
    }
    const spin = startSpinner(`Connecting to Nostr mesh (${transport.mesh.relays.length} relays)…`);
    const [derivedBundle, idKeys] = await Promise.all([
      deriveRoomBundle(phrase, { pin: activePin, version: "v4", saltHex: kdfSalt }),
      durableId ? loadOrCreateDurableIdentity() : createIdentity(),
    ]);
    spin.stop();
    bundle = derivedBundle;
    identity = idKeys;
    roomRows = [
      {
        id: bundle.fingerprint,
        label: "nostr-mesh",
        genesis_hash: null,
        height: 0,
      },
    ];
  } else {
    const probeSpin = startSpinner(`Opening room #${localRoomLabel}…`);
    const [gateId, idKeys] = await Promise.all([
      computeGateId(phrase),
      durableId ? loadOrCreateDurableIdentity() : createIdentity(),
    ]);
    identity = idKeys;
    const probePow = mineGatePow("probe_gate", gateId);
    const { data: probeRows, error: probeErr } = await transport.rpc("probe_gate", {
      p_gate_id: gateId,
      p_pow_ts: probePow.ts,
      p_pow_nonce: probePow.nonce,
    });
    probeSpin.stop();

    const gateSupported =
      !probeErr ||
      !/Could not find the function|PGRST202|Unknown RPC/i.test(probeErr.message ?? "");

    if (probeErr && gateSupported) {
      stopManagedTor();
      console.error(
        `${C.alert}Could not connect: ${sanitizeTerminalText(probeErr.message)}${C.reset}`,
      );
      process.exit(1);
    }

    if (!gateSupported) {
      // Graceful fallback for legacy Supabase deployments without room_gates RPCs
      let activePin = cliPin;
      while (!activePin) {
        const entered = await askSecret(
          `${C.bold}Room #${localRoomLabel} — enter passcode (8+ chars): ${C.reset}`,
        );
        if (entered === null) {
          stopManagedTor();
          process.exit(1);
        }
        try {
          activePin = validateRoomPasscode(entered);
        } catch (err) {
          console.log(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        }
      }
      const spin = startSpinner(`Preparing room keys…`);
      bundle = await deriveRoomBundle(phrase, { pin: activePin, version });
      const joinPow = mineGatePow("join_room", bundle.fingerprint);
      spin.update(`Joining room…`);
      const { data, error: joinErr } = await transport.rpc("join_room", {
        p_code_hash: bundle.fingerprint,
        p_label: null,
        p_pow_ts: joinPow.ts,
        p_pow_nonce: joinPow.nonce,
      });
      spin.stop();
      if (joinErr || !data?.[0]) {
        stopManagedTor();
        console.error(
          `${C.alert}Could not connect: ${sanitizeTerminalText(joinErr?.message ?? "unknown")}${C.reset}`,
        );
        process.exit(1);
      }
      roomRows = data;
    } else {
      let isNewChannel = !probeRows?.[0]?.exists;
      let lockedSeconds = Number(probeRows?.[0]?.locked_seconds ?? 0);

      while (!roomRows) {
        let activePin = "";
        let activeDecoyPin = "";
        if (isNewChannel) {
          if (cliPin) {
            activePin = cliPin;
          } else {
            const p1 = await askSecret(
              `${C.bold}New room #${localRoomLabel} — set creator passcode (8+ chars): ${C.reset}`,
            );
            if (p1 === null) {
              stopManagedTor();
              process.exit(1);
            }
            let clean1;
            try {
              clean1 = validateRoomPasscode(p1);
            } catch (err) {
              console.log(
                `${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`,
              );
              continue;
            }
            const p2 = await askSecret(`${C.bold}Confirm passcode: ${C.reset}`);
            if (p2 === null) {
              stopManagedTor();
              process.exit(1);
            }
            const clean2 = String(p2).replace(/^[\r\n]+|[\r\n]+$/g, "");
            if (clean1 !== clean2) {
              console.log(`${C.alert}✗ Passcodes did not match — try again.${C.reset}`);
              continue;
            }
            activePin = clean1;
          }

          if (cliDecoyPin) {
            if (cliDecoyPin === activePin) {
              console.log(
                `${C.alert}✗ Decoy passcode must differ from primary passcode.${C.reset}`,
              );
              stopManagedTor();
              process.exit(1);
            }
            activeDecoyPin = cliDecoyPin;
          } else if (duress) {
            while (!activeDecoyPin) {
              const d1 = await askSecret(
                `${C.bold}Optional backup decoy passcode (8+ chars, Enter to skip): ${C.reset}`,
              );
              if (d1 === null) {
                stopManagedTor();
                process.exit(1);
              }
              const trimmedD1 = d1.replace(/^[\r\n]+|[\r\n]+$/g, "");
              if (!trimmedD1) break;
              let cleanD;
              try {
                cleanD = validateRoomPasscode(trimmedD1);
                if (cleanD === activePin) {
                  throw new Error("Decoy passcode must differ from primary passcode");
                }
              } catch (err) {
                console.log(
                  `${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`,
                );
                continue;
              }
              const d2 = await askSecret(`${C.bold}Confirm decoy passcode: ${C.reset}`);
              if (d2 === null) {
                stopManagedTor();
                process.exit(1);
              }
              if (cleanD !== String(d2).replace(/^[\r\n]+|[\r\n]+$/g, "")) {
                console.log(`${C.alert}✗ Decoy passcodes did not match — try again.${C.reset}`);
                continue;
              }
              activeDecoyPin = cleanD;
            }
          }

          const spin = startSpinner(`Creating room #${localRoomLabel}…`);
          const creds = await computeGateCredentials(phrase, activePin, {
            version: "v4",
            kdfSalt,
          });
          const decoyCreds = activeDecoyPin
            ? await computeGateCredentials(phrase, activeDecoyPin, {
                version: "v4",
                kdfSalt: creds.kdfSalt,
              })
            : null;
          const claimPow = mineGatePow("claim_gate_and_join", creds.gateId);
          const { data, error } = await transport.rpc("claim_gate_and_join", {
            p_gate_id: creds.gateId,
            p_verifier: creds.verifier,
            p_code_hash: creds.bundle.fingerprint,
            p_label: null,
            p_kdf_version: creds.kdfVersion,
            p_kdf_salt: creds.kdfSalt,
            ...(decoyCreds
              ? {
                  p_decoy_verifier: decoyCreds.verifier,
                  p_decoy_code_hash: decoyCreds.bundle.fingerprint,
                }
              : {}),
            p_pow_ts: claimPow.ts,
            p_pow_nonce: claimPow.nonce,
          });
          if (!error && data?.[0] && decoyCreds) {
            await seedDecoyRoom(transport, decoyCreds.bundle).catch(() => {});
          }
          spin.stop();

          if (!error && data?.[0]) {
            bundle = creds.bundle;
            roomRows = data;
            break;
          }
          const errMsg = error?.message ?? "Failed to claim channel";
          if (/already exists/i.test(errMsg)) {
            console.log(
              `${C.amber}Channel #${localRoomLabel} was just claimed — enter creator passcode.${C.reset}`,
            );
            isNewChannel = false;
            continue;
          }
          console.error(`${C.alert}✗ ${sanitizeTerminalText(errMsg)}${C.reset}`);
          if (cliPin) {
            stopManagedTor();
            process.exit(1);
          }
          continue;
        }

        if (lockedSeconds > 0 && !cliPin) {
          console.log(
            `${C.alert}Channel #${localRoomLabel} is temporarily rate-limited (${lockedSeconds}s cooldown).${C.reset}`,
          );
          lockedSeconds = 0;
        }

        if (cliPin) {
          activePin = cliPin;
        } else {
          const entered = await askSecret(
            `${C.bold}Room #${localRoomLabel} locked — enter passcode: ${C.reset}`,
          );
          if (entered === null) {
            stopManagedTor();
            process.exit(1);
          }
          try {
            activePin = validateRoomPasscode(entered);
          } catch (err) {
            console.log(
              `${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`,
            );
            continue;
          }
        }

        const spin = startSpinner(`Unlocking room…`);
        const probeMeta = probeRows?.[0] ?? {};
        const probeKdfVer = Number(probeMeta.kdf_version ?? 3);
        const probeKdfSalt = typeof probeMeta.kdf_salt === "string" ? probeMeta.kdf_salt : "";
        const kdfMode = probeKdfVer === 4 && probeKdfSalt ? "v4" : "v3";
        const creds = await computeGateCredentials(phrase, activePin, {
          version: kdfMode,
          kdfSalt: probeKdfSalt,
        });
        const verifyPow = mineGatePow("verify_gate_and_join", creds.gateId);
        const { data, error } = await transport.rpc("verify_gate_and_join", {
          p_gate_id: creds.gateId,
          p_verifier: creds.verifier,
          p_code_hash: creds.bundle.fingerprint,
          p_label: null,
          p_pow_ts: verifyPow.ts,
          p_pow_nonce: verifyPow.nonce,
        });
        spin.stop();

        const row = data?.[0];
        const rejectedByRow = row && row.verified === false;
        if (error || !row || rejectedByRow) {
          const errMsg =
            error?.message ?? row?.error_msg ?? "Wrong channel passcode — access denied";
          console.log(`${C.alert}✗ ${sanitizeTerminalText(errMsg)}${C.reset}`);
          if (cliPin) {
            stopManagedTor();
            process.exit(1);
          }
          continue;
        }

        bundle = creds.bundle;
        roomRows = data;
      }
    }
  }

  const room = roomRows[0];
  const directWarning =
    torResolution.directFallback && !isLoopbackEndpoint(resolvedRelay)
      ? `${C.amber}⚠ DIRECT CONNECTION — IP VISIBLE TO RELAY/ISP (Tor inactive)${C.reset}`
      : null;
  const printHeader = () =>
    console.log(
      renderBrandHeader({
        roomLabel: localRoomLabel,
        fingerprint: bundle?.fingerprint ?? "",
        alias,
        pubFp: `${identity.pubFp.slice(0, 8)} (${identity.durable ? "durable" : "ephemeral"})`,
        height: Number(room.height ?? 0),
        ...(directWarning ? { extraLine: directWarning } : {}),
      }),
    );

  printHeader();

  let defaultTtlSec = defaultTtl;
  let autoRekeyEveryVal = autoRekeyEvery;
  let sentSinceRekey = 0;
  let rekeyInFlight = false;
  let lastHeight = 0;
  let nostrSinceSec = 0;
  let nostrHeightCounter = 0;
  const nostrAssignedHeights = new Map();
  let expectedPrevHash = room.genesis_hash ?? null;
  let expectedNextHeight = 1;
  let localBrokenAt = null;
  let localVerifiedCount = 0;
  let forgedSigCount = 0;
  const priorEpochKeys = new Map();
  let pullPromise = null;
  let pullQueued = false;
  const seenIds = new Set();
  const failedDecryptEpoch = new Map();
  const seenSenderSeq = new Set();
  const dagLedger = createDagLedger();
  const requestedDagParents = new Map();
  const respondedDagRequests = new Set();
  const ledgerState = createTerminalLedgerState();
  ledgerState.peers.set(identity.pubFp, {
    alias,
    pubFp: identity.pubFp,
    at: new Date().toISOString(),
  });
  if (identity.encPub) {
    ledgerState.encPubs.set(identity.pubFp.toLowerCase(), identity.encPub);
  }
  ledgerState.verifiedPeers.add(identity.pubFp.toLowerCase());
  if (identity.durable) {
    for (const savedFp of loadDurableVerifiedPeers()) {
      ledgerState.verifiedPeers.add(savedFp);
    }
  }
  let btcUsd = null;
  let btcPricePromise = null;
  let nwcConfig = null;
  let nwcLocked = false;
  let nwcBalanceSats = null;
  let rl = null;
  let rlClosed = false;
  let lineProcessing = false;
  const pendingLines = [];
  let inModal = false;
  let modalAborted = false;
  let modalPromptResolve = null;
  const queuedLogs = [];

  try {
    const initialVault = await loadNwcVault();
    if (initialVault.exists) {
      if (initialVault.config) nwcConfig = initialVault.config;
      else if (initialVault.locked) nwcLocked = true;
      if (initialVault.mode === "device") {
        console.log(
          `${C.amber}⚠ Legacy v1 device-key wallet vault (~/.openbit/wallet.key stores plaintext AES key) — run /wallet migrate to upgrade to Argon2id passphrase encryption.${C.reset}`,
        );
      }
    }
  } catch {
    /* ignore corrupt local wallet vault */
  }

  async function ensureNwcConfig({ interactive = true } = {}) {
    if (nwcConfig) return nwcConfig;
    const vault = await loadNwcVault();
    if (!vault.exists) return null;
    if (vault.config) {
      nwcConfig = vault.config;
      nwcLocked = false;
      return nwcConfig;
    }
    if (vault.locked && interactive && inModal) {
      const pinInput = await askModal(`${C.bold}Enter local NWC wallet unlock PIN: ${C.reset}`);
      const cleanPin = pinInput ? pinInput.trim() : "";
      if (!cleanPin) return null;
      const unlocked = await loadNwcVault({ unlockPin: cleanPin });
      if (unlocked.config) {
        nwcConfig = unlocked.config;
        nwcLocked = false;
        return nwcConfig;
      }
      console.log(`${C.alert}✗ ${unlocked.error ?? "Invalid wallet unlock PIN"}${C.reset}`);
    }
    return null;
  }

  function ensureBtcPrice() {
    if (btcPricePromise) return btcPricePromise;
    btcPricePromise = fetchBtcPriceUsd(transport.fetcher, {
      hasProxy: Boolean(resolvedProxy),
      allowDirect: effectiveAllowDirect || torResolution.directFallback,
      requireTor: true,
    })
      .then((p) => {
        if (typeof p === "number" && p > 0) btcUsd = p;
        return btcUsd;
      })
      .finally(() => {
        btcPricePromise = null;
      });
    return btcPricePromise;
  }

  void ensureBtcPrice();

  function logLine(text) {
    if (inModal) {
      queuedLogs.push(text);
      return;
    }
    if (rl && !rlClosed && !lineProcessing && process.stdout.isTTY) {
      readline.clearLine(process.stdout, 0);
      readline.cursorTo(process.stdout, 0);
      console.log(text);
      rl.prompt(true);
    } else {
      console.log(text);
    }
  }

  function flushModalLogs() {
    inModal = false;
    while (queuedLogs.length > 0) {
      logLine(queuedLogs.shift());
    }
  }

  function askModal(question) {
    if (modalAborted) return Promise.resolve(null);
    if (pendingLines.length > 0) {
      process.stdout.write(question);
      const next = pendingLines.shift();
      if (!process.stdin.isTTY) process.stdout.write("\n");
      return Promise.resolve(next);
    }
    if (rlClosed) return Promise.resolve(null);
    return new Promise((resolve) => {
      process.stdout.write(question);
      modalPromptResolve = resolve;
    });
  }

  async function processDecodedRow(
    row,
    payload,
    { openedWithPriorEpoch = false, sealedBox = null } = {},
  ) {
    const rowHeight = Number(row.height);
    const time = new Date(row.created_at).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });
    const isShredded =
      !row.ciphertext || !row.iv || row.shredded || row.ciphertext === "__shredded__";

    if (isShredded) {
      seenIds.add(row.id);
      lastHeight = Math.max(lastHeight, rowHeight);
      logLine(`${C.dim}[${time}] #${rowHeight} shredded (best-effort logical expiry)${C.reset}`);
      return { hiddenInvalid: 0, epochAdvanced: false };
    }
    if (!payload) {
      seenIds.add(row.id);
      lastHeight = Math.max(lastHeight, rowHeight);
      logLine(`${C.dim}[${time}] #${rowHeight} sealed${C.reset}`);
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    const sigCheck = await verifyPayloadEnvelope(payload, {
      roomFp: bundle.fingerprint,
      allowLegacyV2,
      roomKdfVersion: bundle.kdfVersion,
    });
    const sigValid = sigCheck.valid === true;
    if (!sigValid) forgedSigCount += 1;
    const authoritativePubFp = sigCheck.derivedPubFp ?? null;
    const blockId =
      sigCheck.blockId ??
      (/^[0-9a-f]{64}$/i.test(String(row.id ?? "")) ? row.id.toLowerCase() : null);
    const sender = sanitizeTerminalText(payload.alias ?? row.alias ?? "anon", { maxLen: 32 });
    const kind = sanitizeTerminalText(payload.kind ?? row.kind ?? "msg", { maxLen: 16 });
    const cleanText = sanitizeTerminalText(payload.t ?? "", {
      maxLen: 4000,
      allowNewlines: kind === "code",
    });

    const ttlSec =
      typeof payload.ttl === "number" && payload.ttl > 0
        ? payload.ttl
        : typeof payload.meta?.ttl === "number" && payload.meta.ttl > 0
          ? payload.meta.ttl
          : 0;
    const rowTsMs =
      typeof payload.ts === "number" && Number.isSafeInteger(payload.ts)
        ? payload.ts
        : Date.parse(row.created_at);
    const expiresAtMs =
      typeof payload.expiresAtMs === "number" && Number.isSafeInteger(payload.expiresAtMs)
        ? payload.expiresAtMs
        : ttlSec > 0 && Number.isFinite(rowTsMs)
          ? rowTsMs + ttlSec * 1000
          : null;

    if (blockId && dagLedger.isBurnedOrExpired(blockId, expiresAtMs, Date.now())) {
      seenIds.add(row.id);
      lastHeight = Math.max(lastHeight, rowHeight);
      payload.t = "";
      payload.meta = null;
      return { hiddenInvalid: 0, epochAdvanced: false, burnedRejected: true };
    }

    let replayAttack = false;
    if (
      sigValid &&
      authoritativePubFp &&
      typeof payload.clientSeq === "string" &&
      payload.clientSeq
    ) {
      const seqKey = `${authoritativePubFp}:${payload.clientSeq}`;
      if (seenSenderSeq.has(seqKey)) {
        replayAttack = true;
      } else {
        seenSenderSeq.add(seqKey);
      }
    }

    seenIds.add(row.id);
    lastHeight = Math.max(lastHeight, rowHeight);

    if (sigValid && !replayAttack && blockId) {
      dagLedger.addBlock(
        {
          blockId,
          parentHashes: Array.isArray(payload.parentHashes) ? payload.parentHashes : [],
          ts: Number.isFinite(rowTsMs) ? rowTsMs : Date.now(),
          clientPow: payload.clientPow ?? "",
          expiresAtMs,
          sigValid: true,
          replayAttack: false,
        },
        {
          nowMs: Date.now(),
          sealed:
            sealedBox ??
            (row.ciphertext && row.iv ? { ciphertext: row.ciphertext, iv: row.iv } : null),
        },
      );
    }

    const currentAad = epochAad(bundle);
    if (
      !openedWithPriorEpoch &&
      !replayAttack &&
      kind === "rekey" &&
      sigValid &&
      (payload.epoch ?? 0) === bundle.epoch &&
      typeof payload.meta?.nextEpoch === "number" &&
      Number.isInteger(payload.meta.nextEpoch) &&
      payload.meta.nextEpoch > bundle.epoch &&
      payload.meta.nextEpoch <= bundle.epoch + 16
    ) {
      const nextEpoch = payload.meta.nextEpoch;
      if (
        payload.meta?.mode === "pcs" &&
        payload.meta?.wraps &&
        typeof payload.meta.wraps === "object"
      ) {
        const myWrap = payload.meta.wraps[identity.pubFp.toLowerCase()];
        if (!myWrap) {
          logLine(
            `${C.dim}[${time}]${C.reset} ${C.alert}⚠ Excluded from PCS epoch e${nextEpoch} — this device key is not in verified wraps.${C.reset}`,
          );
          return { hiddenInvalid: 0, epochAdvanced: false };
        }
        const seedBytes = await eciesUnwrapSeed(myWrap, identity.encPriv, {
          senderPubFp: authoritativePubFp,
          recipientPubFp: identity.pubFp,
          nextEpoch,
          roomFp: bundle.fingerprint,
        });
        if (!seedBytes) {
          logLine(
            `${C.dim}[${time}]${C.reset} ${C.alert}⚠ Failed to unwrap PCS epoch e${nextEpoch} key.${C.reset}`,
          );
          return { hiddenInvalid: 0, epochAdvanced: false };
        }
        try {
          priorEpochKeys.set(bundle.epoch, {
            aesKey: bundle.aesKey,
            aesKeyBytes: bundle.aesKeyBytes ? new Uint8Array(bundle.aesKeyBytes) : null,
            aad: currentAad,
          });
          if (priorEpochKeys.size > 3) {
            const oldestEpoch = priorEpochKeys.keys().next().value;
            if (oldestEpoch !== undefined) {
              priorEpochKeys.get(oldestEpoch)?.aesKeyBytes?.fill(0);
              priorEpochKeys.delete(oldestEpoch);
            }
          }
          const prevBundle = bundle;
          bundle = await ratchetBundlePcs(bundle, nextEpoch, seedBytes);
          wipeBundle(prevBundle);
          sentSinceRekey = 0;
          const peerCount = Object.keys(payload.meta.wraps).length;
          logLine(
            `${C.dim}[${time}]${C.reset} ${C.green}↻ Epoch key rotated (e${bundle.epoch}, PCS · ${peerCount} peer(s))${C.reset}`,
          );
          return { hiddenInvalid: 0, epochAdvanced: true };
        } finally {
          seedBytes.fill(0);
        }
      }

      if (
        typeof payload.meta?.seed === "string" &&
        payload.meta.seed.length >= 8 &&
        payload.meta.seed.length <= 128
      ) {
        priorEpochKeys.set(bundle.epoch, {
          aesKey: bundle.aesKey,
          aesKeyBytes: bundle.aesKeyBytes ? new Uint8Array(bundle.aesKeyBytes) : null,
          aad: currentAad,
        });
        if (priorEpochKeys.size > 3) {
          const oldestEpoch = priorEpochKeys.keys().next().value;
          if (oldestEpoch !== undefined) {
            priorEpochKeys.get(oldestEpoch)?.aesKeyBytes?.fill(0);
            priorEpochKeys.delete(oldestEpoch);
          }
        }
        const prevBundle = bundle;
        bundle = await ratchetBundle(bundle, nextEpoch, payload.meta.seed);
        wipeBundle(prevBundle);
        sentSinceRekey = 0;
        logLine(
          `${C.dim}[${time}]${C.reset} ${C.green}↻ Epoch key rotated (e${bundle.epoch}, legacy PSK)${C.reset}`,
        );
        return { hiddenInvalid: 0, epochAdvanced: true };
      }
    }

    if (
      isNostrMesh &&
      sigValid &&
      !replayAttack &&
      kind === "dag_sync" &&
      authoritativePubFp !== identity.pubFp &&
      Array.isArray(payload.meta?.want) &&
      blockId &&
      !respondedDagRequests.has(blockId)
    ) {
      respondedDagRequests.add(blockId);
      const wants = payload.meta.want.slice(0, 4);
      for (const wantHash of wants) {
        const cached = dagLedger.getSealedForGossip(wantHash, Date.now());
        if (cached) {
          void transport
            .publishSealedBlock({
              ciphertext: cached.ciphertext,
              iv: cached.iv,
              tagKey: bundle.tagKey,
            })
            .catch(() => {});
        }
      }
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    const decodedBlock = {
      id: row.id,
      blockId: blockId ?? undefined,
      height: rowHeight,
      alias: sender,
      pubFp: authoritativePubFp ?? undefined,
      encPub: sigCheck.encPub ?? payload.encPub ?? undefined,
      kind,
      text: cleanText,
      meta: payload.meta,
      createdAt: row.created_at,
      sigValid: sigValid && !replayAttack,
      replayAttack,
      shredded: false,
    };
    const stateRes = applyBlockToLedgerState(ledgerState, decodedBlock);

    if (!sigValid || replayAttack) {
      if (!showInvalid) {
        return { hiddenInvalid: 1, epochAdvanced: false };
      }
    }

    if (["react", "vote", "rsvp", "ack", "rekey", "dag_sync"].includes(kind)) {
      if ((!sigValid || replayAttack) && showInvalid) {
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.alert}${sender}${C.reset} ${C.alert}${replayAttack ? "[replayed seq]" : "[forged sig]"}${C.reset} ${C.cyan}[${kind}]${C.reset}: ⚠ blocked`,
        );
      }
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    const tag = authoritativePubFp ? `${C.dim}#${authoritativePubFp.slice(0, 8)}${C.reset}` : "";
    const warn = replayAttack
      ? ` ${C.alert}[replayed seq]${C.reset}`
      : !sigValid
        ? ` ${C.alert}[forged sig]${C.reset}`
        : stateRes.aliasConflict
          ? ` ${C.alert}[key mismatch]${C.reset}`
          : "";

    if (kind === "settle") {
      const targetH = typeof payload.meta?.target === "number" ? payload.meta.target : "?";
      if (stateRes.ignoredForged) {
        logLine(
          `${C.dim}[${time}]${C.reset} ${C.alert}${sender}${C.reset}${tag} ${C.cyan}[settle #${targetH}]${C.reset}: ⚠ forged/replayed settlement blocked`,
        );
      } else if (stateRes.settlement?.replayBlocked) {
        logLine(
          `${C.dim}[${time}]${C.reset} ${C.alert}${sender}${C.reset}${tag}${warn} ${C.cyan}[settle #${targetH}]${C.reset}: ⚠ TxID replay blocked — already used on another payment`,
        );
      } else if (
        stateRes.settlement?.txid ||
        stateRes.settlement?.state === SETTLEMENT_STATES.CLAIMED_UNVERIFIED
      ) {
        const txid = stateRes.settlement.txid;
        const paid = stateRes.settlement.paidSats
          ? `${formatSats(stateRes.settlement.paidSats)} · `
          : "";
        if (txid) {
          const shortTx = `${txid.slice(0, 8)}…${txid.slice(-6)}`;
          logLine(
            `${C.dim}[${time}]${C.reset} ${C.amber}${sender}${C.reset}${tag}${warn} ${C.cyan}[settle #${targetH}]${C.reset}: ${C.amber}peer claimed txid${C.reset} (${paid}${shortTx} · unverified & claimant unproven on-chain — run /verifytx ${targetH} ${txid})`,
          );
        } else {
          logLine(
            `${C.dim}[${time}]${C.reset} ${C.amber}${sender}${C.reset}${tag}${warn} ${C.cyan}[settle #${targetH}]${C.reset}: ${C.amber}peer claimed settled without a valid txid${C.reset} (${paid}unverified locally)`,
          );
        }
      } else if (stateRes.settlement?.settledVia === "nwc") {
        const paid = stateRes.settlement.paidSats
          ? `${formatSats(stateRes.settlement.paidSats)} · `
          : "";
        const shortProof = stateRes.settlement.preimageHash
          ? ` · proof ${stateRes.settlement.preimageHash.slice(0, 10)}…`
          : "";
        logLine(
          `${C.dim}[${time}]${C.reset} ${C.green}${sender}${C.reset}${tag}${warn} ${C.cyan}[settle #${targetH}]${C.reset}: ${C.green}⚡ Paid via NWC${C.reset} (${paid}1-click${shortProof})`,
        );
      } else {
        logLine(
          `${C.dim}[${time}]${C.reset} ${C.green}${sender}${C.reset}${tag}${warn} ${C.cyan}[settle #${targetH}]${C.reset}: ${C.amber}⚡ marked paid${C.reset}`,
        );
      }
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    if (kind === "wallet") {
      if (stateRes.keyCompromised || !stateRes.addrCheck?.valid) {
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.alert}${sender}${C.reset}${tag}${warn} ${C.cyan}[wallet]${C.reset}: ${C.alert}⚠ forged or invalid /wallet address blocked${C.reset}`,
        );
      } else {
        const safety = computePeerSafetyNumber(payload.pubFp);
        const verified = stateRes.mine || isPeerVerified(ledgerState, payload.pubFp);
        const trustNote = verified
          ? `${C.green}✓ key verified${C.reset} ${C.dim}(safety ${safety})${C.reset}`
          : `${C.alert}⚠ UNVERIFIED KEY · safety ${safety}${C.reset} ${C.dim}(/verifypeer)${C.reset}`;
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.green}${sender}${C.reset}${tag} ${C.cyan}[wallet]${C.reset}: ${C.btcOrange}₿${C.reset} ${formatAddressEdgesAnsi(stateRes.addrCheck.address, C)} ${C.dim}(${stateRes.addrCheck.type})${C.reset} · ${trustNote}`,
        );
      }
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    if (kind === "pay" || kind === "split") {
      if (btcUsd === null) {
        await Promise.race([ensureBtcPrice(), new Promise((r) => setTimeout(r, 400))]);
      } else {
        void ensureBtcPrice();
      }
      const sats =
        typeof payload.meta?.sats === "number" &&
        Number.isSafeInteger(payload.meta.sats) &&
        payload.meta.sats > 0
          ? payload.meta.sats
          : null;
      if (sats === null) {
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.amber}${sender}${C.reset}${tag}${warn} ${C.cyan}[${kind}]${C.reset}: ${cleanText}`,
        );
        return { hiddenInvalid: 0, epochAdvanced: false };
      }
      if (stateRes.keyCompromised) {
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.alert}${sender}${C.reset}${tag}${warn} ${C.cyan}[${kind}]${C.reset}: ${C.alert}⚠ Key mismatch / forged sig — address & settlement blocked${C.reset}`,
        );
        return { hiddenInvalid: 0, epochAdvanced: false };
      }
      const rail = payload.meta?.rail === "lightning" ? "lightning" : "onchain";
      const invoice = typeof payload.meta?.invoice === "string" ? payload.meta.invoice : "";
      const note = sanitizeTerminalText(payload.meta?.note ?? "", { maxLen: 160 });
      const toLabel = sanitizeTerminalText(payload.meta?.to ?? "room", { maxLen: 64 });
      const fiat = formatFiatEstimate(sats, btcUsd);
      const resolved = resolveTargetAddressForBlock(ledgerState, decodedBlock);
      const keyStatus = getBlockTargetKeyStatus(ledgerState, decodedBlock, identity.pubFp);
      const unverifiedWarn =
        keyStatus.required && !keyStatus.verified
          ? `\n   ${C.alert}⚠ UNVERIFIED KEY${keyStatus.alias ? ` (@${sanitizeTerminalText(keyStatus.alias)})` : ""} · safety ${keyStatus.safetyNumber} — verify out-of-band via /verifypeer before paying${C.reset}`
          : "";

      if (kind === "split") {
        const perPerson = getBlockExpectedSats(ledgerState, decodedBlock) ?? sats;
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.amber}${sender}${C.reset}${tag} ${C.cyan}[split]${C.reset}: ${C.btcOrange}₿${C.reset} ${C.bold}${formatSats(sats)}${C.reset} ${C.btcOrange}(${formatBtc(sats)})${C.reset} · ${C.green}~${formatSats(perPerson)} / ea${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""} · ${cleanText}${unverifiedWarn}`,
        );
        if (resolved.address) {
          logLine(
            `   ${C.dim}addr:${C.reset} ${formatAddressEdgesAnsi(resolved.address, C)} ${C.dim}(${resolved.type}) · /qr ${rowHeight} · /verifytx ${rowHeight} <txid>${C.reset}`,
          );
        } else if (resolved.rawAddressInvalid) {
          logLine(
            `   ${C.alert}⚠ Invalid/non-mainnet address blocked (${sanitizeTerminalText(resolved.invalidReason)})${C.reset}`,
          );
        } else {
          logLine(
            `   ${C.dim}waiting for ${sender} to sign a /wallet bc1 address to enable QR & txid verify${C.reset}`,
          );
        }
      } else {
        logLine(
          `${C.dim}[${time}] #${rowHeight}${C.reset} ${C.amber}${sender}${C.reset}${tag} ${C.cyan}[${rail === "lightning" ? "lightning" : "pay"}]${C.reset}: ${C.btcOrange}₿${C.reset} ${C.bold}${formatSats(sats)}${C.reset} ${C.btcOrange}(${formatBtc(sats)})${C.reset} → ${C.bold}${toLabel}${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""}${note ? ` ${C.dim}· ${note}${C.reset}` : ""}${unverifiedWarn}`,
        );
        if (rail === "lightning" && invoice) {
          const lnCheck = validateLightningBlockAmount(decodedBlock);
          if (!lnCheck.valid) {
            logLine(`   ${C.alert}⚠ ${sanitizeTerminalText(lnCheck.reason)} — blocked${C.reset}`);
          } else {
            const shortInv =
              invoice.length > 36 ? `${invoice.slice(0, 22)}…${invoice.slice(-10)}` : invoice;
            const nwcHint = nwcConfig ? ` · /pay #${rowHeight} (NWC)` : "";
            logLine(
              `   ${C.amber}⚡ ${sanitizeTerminalText(shortInv)}${C.reset} ${C.dim}${nwcHint} · /qr ${rowHeight} · /settle ${rowHeight}${C.reset}`,
            );
          }
        } else if (resolved.address) {
          logLine(
            `   ${C.dim}addr:${C.reset} ${formatAddressEdgesAnsi(resolved.address, C)} ${C.dim}(${resolved.type}) · /qr ${rowHeight} · /verifytx ${rowHeight} <txid>${C.reset}`,
          );
        } else if (resolved.rawAddressInvalid) {
          logLine(
            `   ${C.alert}⚠ Invalid/non-mainnet address blocked (${sanitizeTerminalText(resolved.invalidReason)})${C.reset}`,
          );
        } else {
          logLine(
            `   ${C.dim}waiting for ${toLabel} to sign a /wallet bc1 address to enable QR & txid verify${C.reset}`,
          );
        }
      }
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    if (expiresAtMs !== null && Date.now() >= expiresAtMs) {
      if (blockId) dagLedger.isBurnedOrExpired(blockId, expiresAtMs, Date.now());
      payload.t = "";
      payload.meta = null;
      logLine(`${C.dim}[${time}] #${rowHeight} burned locally (TTL expired)${C.reset}`);
      return { hiddenInvalid: 0, epochAdvanced: false };
    }

    const color = kind === "panic" ? C.alert : C.green;
    logLine(
      `${C.dim}[${time}]${C.reset} ${color}${sender}${C.reset}${tag}${warn}${
        kind !== "msg" ? ` ${C.cyan}[${kind}]${C.reset}` : ""
      }: ${cleanText}${ttlSec > 0 ? ` ${C.amber}(burn ${ttlSec}s)${C.reset}` : ""}`,
    );
    if (expiresAtMs !== null) {
      const delay = Math.max(250, expiresAtMs - Date.now());
      const h = rowHeight;
      setTimeout(() => {
        dagLedger.purgeExpired(Date.now());
        payload.t = "";
        payload.meta = null;
        if (!rlClosed) logLine(`${C.amber}🔥 block #${h} burned from terminal memory${C.reset}`);
      }, delay).unref();
    }
    return { hiddenInvalid: 0, epochAdvanced: false };
  }

  async function pullOnce() {
    dagLedger.purgeExpired(Date.now());
    if (isNostrMesh) {
      const meshRes = await transport.fetchSealedBlocks({
        tagKey: bundle.tagKey,
        sinceSec: nostrSinceSec,
      });
      if (meshRes.healthyRelays > 0) {
        nostrSinceSec = Math.max(0, Math.floor(Date.now() / 1000) - 900);
      }
      const pending = meshRes.blocks.filter(
        (b) => !seenIds.has(b.innerHash) && failedDecryptEpoch.get(b.innerHash) !== bundle.epoch,
      );
      if (pending.length === 0) return;

      let batchHiddenInvalid = 0;
      let remaining = pending;
      for (let pass = 0; pass < 4 && remaining.length > 0; pass++) {
        const openedEntries = [];
        const stillLocked = [];
        const currentAad = epochAad(bundle);
        for (const b of remaining) {
          let openedWithPriorEpoch = false;
          let payload = await open(bundle.aesKey, b.ciphertext, b.iv, currentAad);
          if (!payload && priorEpochKeys.size > 0) {
            for (const entry of priorEpochKeys.values()) {
              payload = await open(entry.aesKey, b.ciphertext, b.iv, entry.aad);
              if (payload) {
                openedWithPriorEpoch = true;
                break;
              }
            }
          }
          if (payload) {
            failedDecryptEpoch.delete(b.innerHash);
            const innerTs =
              typeof payload.ts === "number" && Number.isFinite(payload.ts)
                ? payload.ts
                : b.createdAtSec * 1000;
            const computedId =
              payload.v === 4 && typeof payload.pubFp === "string"
                ? computeBlockIdV4(payload)
                : b.innerHash;
            openedEntries.push({
              b,
              payload,
              openedWithPriorEpoch,
              innerTs,
              blockId: computedId,
              parentHashes: Array.isArray(payload.parentHashes) ? payload.parentHashes : [],
              clientPow: payload.clientPow ?? "",
              ts: innerTs,
            });
          } else {
            stillLocked.push(b);
          }
        }

        const dagSorted = sortDagNodes(openedEntries, dagLedger.burnedHashes);
        const sortedItems = dagSorted.ordered;

        let advancedThisPass = false;
        for (const item of sortedItems) {
          let h = nostrAssignedHeights.get(item.b.innerHash);
          if (!h) {
            h = ++nostrHeightCounter;
            nostrAssignedHeights.set(item.b.innerHash, h);
          }
          localVerifiedCount += 1;
          const row = {
            id: item.b.innerHash,
            height: h,
            alias: item.payload.alias ?? "anon",
            kind: item.payload.kind ?? "msg",
            ciphertext: item.b.ciphertext,
            iv: item.b.iv,
            created_at: new Date(item.innerTs).toISOString(),
            shredded: false,
          };
          const res = await processDecodedRow(row, item.payload, {
            openedWithPriorEpoch: item.openedWithPriorEpoch,
            sealedBox: { ciphertext: item.b.ciphertext, iv: item.b.iv },
          });
          batchHiddenInvalid += res.hiddenInvalid;
          if (res.epochAdvanced) advancedThisPass = true;
        }

        remaining = stillLocked;
        if (!advancedThisPass) break;
      }
      for (const b of remaining) {
        failedDecryptEpoch.set(b.innerHash, bundle.epoch);
      }

      if (!showInvalid && batchHiddenInvalid > 0) {
        logLine(`${C.dim}[${batchHiddenInvalid} unauthenticated blocks hidden]${C.reset}`);
      }
      const { missingParents } = dagLedger.getOrderedState();
      const nowReqMs = Date.now();
      const needParents = missingParents.filter((h) => {
        const prevReq = requestedDagParents.get(h) ?? 0;
        return nowReqMs - prevReq > 60_000;
      });
      if (needParents.length > 0 && bundle) {
        const batchWant = needParents.slice(0, 4);
        batchWant.forEach((h) => requestedDagParents.set(h, nowReqMs));
        void sendEnvelope("dag_sync", "dag backfill request", { want: batchWant }, 30).catch(
          () => {},
        );
      }
      return;
    }

    for (let batch = 0; batch < 10; batch++) {
      const { data: rows, error } = await transport.rpc("fetch_blocks", {
        p_code_hash: bundle.fingerprint,
        p_after: lastHeight,
      });
      if (error || !rows?.length) break;
      const ordered = [...rows].sort((a, b) => Number(a.height) - Number(b.height));
      let sawEpochAdvance = false;
      let batchHiddenInvalid = 0;

      for (const row of ordered) {
        if (seenIds.has(row.id)) continue;
        const rowHeight = Number(row.height);
        const isShredded =
          !row.ciphertext || !row.iv || row.shredded || row.ciphertext === "__shredded__";
        let openedWithPriorEpoch = false;
        let payload = null;
        const currentAad = epochAad(bundle);
        if (!isShredded) {
          payload = await open(bundle.aesKey, row.ciphertext, row.iv, currentAad);
          if (!payload && priorEpochKeys.size > 0) {
            for (const entry of priorEpochKeys.values()) {
              payload = await open(entry.aesKey, row.ciphertext, row.iv, entry.aad);
              if (payload) {
                openedWithPriorEpoch = true;
                break;
              }
            }
          }
          // Defer undecryptable blocks when an epoch ratchet just ran in this batch without advancing chain pointers
          if (!payload && sawEpochAdvance) {
            break;
          }
        }

        if (rowHeight !== expectedNextHeight && localBrokenAt === null) {
          localBrokenAt = rowHeight;
        }
        if (expectedPrevHash && row.prev_hash !== expectedPrevHash && localBrokenAt === null) {
          localBrokenAt = rowHeight;
        }
        if (!verifyBlockHashV2(row, expectedPrevHash) && localBrokenAt === null) {
          localBrokenAt = rowHeight;
        }
        if (row.hash) expectedPrevHash = row.hash;
        expectedNextHeight = rowHeight + 1;
        localVerifiedCount += 1;

        const res = await processDecodedRow(row, payload, { openedWithPriorEpoch });
        batchHiddenInvalid += res.hiddenInvalid;
        if (res.epochAdvanced) sawEpochAdvance = true;
      }

      if (!showInvalid && batchHiddenInvalid > 0) {
        logLine(`${C.dim}[${batchHiddenInvalid} unauthenticated blocks hidden]${C.reset}`);
      }

      if (rows.length < 500) break;
    }
  }

  async function pull() {
    if (pullPromise) {
      pullQueued = true;
      return pullPromise;
    }
    pullPromise = (async () => {
      try {
        do {
          pullQueued = false;
          await pullOnce();
        } while (pullQueued);
      } finally {
        pullPromise = null;
      }
    })();
    return pullPromise;
  }

  async function performRekey({ mode = "auto", reason = "manual" } = {}) {
    if (!bundle) return { ok: false, error: "Session locked" };
    const nextEpoch = bundle.epoch + 1;
    const selfFp = identity.pubFp.toLowerCase();
    const otherVerified = Array.from(ledgerState.verifiedPeers).filter((fp) => fp !== selfFp);
    const usePcs =
      mode === "pcs" ||
      (mode === "auto" && (reason === "manual" || reason === "revoke" || otherVerified.length > 0));

    if (!usePcs) {
      const seed = toHex(webcrypto.getRandomValues(new Uint8Array(16)));
      return sendEnvelope("rekey", `epoch key rotation (legacy PSK) → e${nextEpoch}`, {
        nextEpoch,
        seed,
        reason,
      });
    }

    const seedBytes = webcrypto.getRandomValues(new Uint8Array(32));
    try {
      const wraps = {};
      const wrapTargets = new Set([selfFp, ...otherVerified]);
      const missingEncPub = [];
      for (const fp of wrapTargets) {
        const encPub = fp === selfFp ? identity.encPub : ledgerState.encPubs?.get(fp);
        if (!encPub) {
          missingEncPub.push(fp.slice(0, 8));
          continue;
        }
        wraps[fp] = await eciesWrapSeed(seedBytes, encPub, {
          senderPubFp: selfFp,
          recipientPubFp: fp,
          nextEpoch,
          roomFp: bundle.fingerprint,
        });
      }
      if (missingEncPub.length > 0 && !inModal) {
        logLine(
          `${C.amber}⚠ Skipped ${missingEncPub.length} verified peer(s) without X25519 key (${missingEncPub.join(", ")})${C.reset}`,
        );
      }
      const res = await sendEnvelope("rekey", `epoch key rotation (PCS) → e${nextEpoch}`, {
        mode: "pcs",
        nextEpoch,
        wraps,
        reason,
      });
      if (res.ok && bundle && bundle.epoch === nextEpoch - 1) {
        priorEpochKeys.set(bundle.epoch, {
          aesKey: bundle.aesKey,
          aesKeyBytes: bundle.aesKeyBytes ? new Uint8Array(bundle.aesKeyBytes) : null,
          aad: epochAad(bundle),
        });
        if (priorEpochKeys.size > 3) {
          const oldestEpoch = priorEpochKeys.keys().next().value;
          if (oldestEpoch !== undefined) {
            priorEpochKeys.get(oldestEpoch)?.aesKeyBytes?.fill(0);
            priorEpochKeys.delete(oldestEpoch);
          }
        }
        const prevBundle = bundle;
        bundle = await ratchetBundlePcs(bundle, nextEpoch, seedBytes);
        wipeBundle(prevBundle);
        sentSinceRekey = 0;
        const peerCount = Object.keys(wraps).length;
        logLine(
          `${C.green}↻ Epoch key rotated (e${bundle.epoch}, PCS · ${peerCount} peer(s))${C.reset}`,
        );
      }
      return res;
    } finally {
      seedBytes.fill(0);
    }
  }

  async function sendEnvelope(kind, t, meta, ttl) {
    try {
      if (!bundle) return { ok: false, error: "Session locked" };
      const effectiveTtl =
        ttl !== undefined
          ? ttl
          : !PERSISTENT_KINDS.has(kind) && defaultTtlSec
            ? defaultTtlSec
            : undefined;
      const ts = Date.now();
      const expiresAtMs = effectiveTtl ? ts + effectiveTtl * 1000 : null;
      const parentHashes = dagLedger.getParentHashes(4);
      const clientSeq = toHex(webcrypto.getRandomValues(new Uint8Array(12)));
      const canonical = canonicalEnvelopeV4({
        version: 4,
        kind,
        alias,
        pubFp: identity.pubFp,
        clientSeq,
        t,
        meta: meta ?? null,
        ttl: effectiveTtl ?? null,
        expiresAtMs,
        epoch: bundle.epoch,
        parentHashes,
        ts,
        encPub: identity.encPub,
        roomFp: bundle.fingerprint,
      });
      const [sig, pow] = await Promise.all([
        signEnvelope(identity.signKey, canonical),
        minePow(clientSeq),
      ]);
      const env = {
        v: 4,
        kind,
        t,
        alias,
        pub: identity.pub,
        pubFp: identity.pubFp,
        encPub: identity.encPub,
        sig,
        clientSeq,
        clientNonce: pow.nonce,
        clientPow: pow.hash,
        ts,
        parentHashes,
        ttl: effectiveTtl ?? null,
        expiresAtMs,
        epoch: bundle.epoch,
        meta: meta ?? null,
      };
      const blockId = computeBlockIdV4(env);
      env.blockId = blockId;
      const sealed = await seal(bundle.aesKey, env, epochAad(bundle));
      let committedHeight = null;
      if (isNostrMesh) {
        const pubRes = await transport.publishSealedBlock({
          ciphertext: sealed.ciphertext,
          iv: sealed.iv,
          tagKey: bundle.tagKey,
        });
        await pull();
        committedHeight = nostrAssignedHeights.get(pubRes.innerHash) ?? null;
      } else {
        const blindedAlias = ephemeralBlockAlias();
        const baseArgs = {
          p_code_hash: bundle.fingerprint,
          p_alias: blindedAlias,
          p_ciphertext: sealed.ciphertext,
          p_iv: sealed.iv,
          p_kind: "msg",
        };
        let { data: commitRows, error } = await transport.rpc(
          "commit_block",
          effectiveTtl && effectiveTtl > 0
            ? { ...baseArgs, p_ttl_seconds: Math.round(effectiveTtl) }
            : baseArgs,
        );
        if (
          error &&
          effectiveTtl &&
          effectiveTtl > 0 &&
          /p_ttl_seconds|Could not find the function/i.test(error.message)
        ) {
          ({ data: commitRows, error } = await transport.rpc("commit_block", baseArgs));
        }
        if (error) {
          if (!inModal)
            logLine(`${C.alert}rejected: ${sanitizeTerminalText(error.message)}${C.reset}`);
          return { ok: false, error: error.message };
        }
        await pull();
        committedHeight = Number(commitRows?.[0]?.height ?? 0) || null;
      }
      if (kind === "rekey" || kind === "dag_sync") {
        if (kind === "rekey") sentSinceRekey = 0;
      } else {
        sentSinceRekey += 1;
        if (
          autoRekeyEveryVal > 0 &&
          sentSinceRekey >= autoRekeyEveryVal &&
          !rekeyInFlight &&
          bundle
        ) {
          rekeyInFlight = true;
          sentSinceRekey = 0;
          try {
            await performRekey({ mode: "auto", reason: "auto" });
          } finally {
            rekeyInFlight = false;
          }
        }
      }
      return { ok: true, height: committedHeight, blockId };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!inModal) logLine(`${C.alert}rejected: ${msg}${C.reset}`);
      return { ok: false, error: msg };
    }
  }

  async function runTerminalPayUi(initialTab = "send") {
    inModal = true;
    modalAborted = false;
    try {
      await Promise.race([ensureBtcPrice(), new Promise((r) => setTimeout(r, 700))]);
      const myWallet = ledgerState.wallets.get(identity.pubFp);

      console.log("");
      const O = C.btcOrange;
      const R = C.reset;
      const btcCoin = [
        `  ${O}▄█▄█▄${R}  `,
        `  ${O}██  ██${R} `,
        `  ${O}█████${R}  `,
        `  ${O}██  ██${R} `,
        `  ${O}▀█▀█▀${R}  `,
      ];
      const walletSummary = myWallet
        ? `${formatAddressEdgesAnsi(myWallet.address, C)} ${C.dim}(${myWallet.type})${R}`
        : `${C.dim}not set — choose [3] to sign /wallet${R}`;
      const nwcSummary = nwcConfig
        ? `${C.green}connected${R} ${C.dim}(${nwcConfig.lud16 ?? `${nwcConfig.walletPubkey.slice(0, 10)}…`}${nwcBalanceSats !== null ? ` · ${formatSats(nwcBalanceSats)}` : ""})${R}`
        : nwcLocked
          ? `${C.amber}locked (PIN required)${R}`
          : `${C.dim}not paired — choose [4] to connect${R}`;
      const payMeta = [
        `${C.btcPill} ₿ ${R} ${O}Bitcoin /pay${R} ${C.dim}· Non-custodial · BTC-only${R}`,
        `${O}rail${R}     ${C.bold}Mainnet On-Chain (bc1) + Lightning (lnbc)${R}`,
        `${O}nwc${R}      ${nwcSummary}`,
        `${O}wallet${R}   ${walletSummary}`,
        `${O}${"─".repeat(48)}${R}`,
      ];
      for (let i = 0; i < btcCoin.length; i++) {
        console.log(` ${btcCoin[i]}  ${payMeta[i] ?? ""}`);
      }

      let mode = initialTab;
      if (initialTab === "send") {
        console.log("");
        console.log(`  ${C.green}[1]${C.reset} Send / Request BTC (on-chain bc1 or Lightning)`);
        console.log(`  ${C.green}[2]${C.reset} Split a bill with the room`);
        console.log(`  ${C.green}[3]${C.reset} Set my Bitcoin receive address (/wallet)`);
        console.log(
          `  ${C.green}[4]${C.reset} ${nwcConfig ? "Manage NWC 1-Click Wallet (balance / disconnect)" : "Connect NWC Wallet (1-click Lightning pay)"}`,
        );
        console.log(`  ${C.dim}[0] Cancel${C.reset}`);
        const pick = await askModal(`${C.bold}Choose [1-4, Enter=1, q=cancel]: ${C.reset}`);
        if (pick === null) return;
        const p = pick.trim().toLowerCase();
        if (p === "0" || p === "q" || p === "quit" || p === "cancel") {
          console.log(`${C.dim}Cancelled.${C.reset}`);
          return;
        }
        if (p === "2" || p === "split") mode = "split";
        else if (p === "3" || p === "wallet") mode = "wallet";
        else if (p === "4" || p === "nwc") mode = "nwc";
        else if (p === "" || p === "1" || p === "pay" || p === "send") mode = "send";
        else {
          console.log(`${C.alert}Invalid choice.${C.reset}`);
          return;
        }
      }

      if (mode === "wallet") {
        console.log("");
        console.log(
          `  ${C.green}[1]${C.reset} Set my Bitcoin receive address (signed /wallet bc1...)`,
        );
        console.log(
          `  ${C.green}[2]${C.reset} Connect / manage NWC Wallet (local encrypted ~/.openbit/wallet.enc)`,
        );
        console.log(`  ${C.dim}[0] Cancel${C.reset}`);
        const wPick = await askModal(`${C.bold}Choose [1-2, Enter=1, q=cancel]: ${C.reset}`);
        if (wPick === null) return;
        const wp = wPick.trim().toLowerCase();
        if (wp === "0" || wp === "q" || wp === "quit" || wp === "cancel") {
          console.log(`${C.dim}Cancelled.${C.reset}`);
          return;
        }
        if (wp === "2" || wp === "nwc") {
          mode = "nwc";
        } else if (wp !== "" && wp !== "1") {
          console.log(`${C.alert}Invalid choice.${C.reset}`);
          return;
        }
      }

      if (mode === "nwc") {
        console.log("");
        console.log(
          `${C.dim}Pair your external Lightning wallet via Nostr Wallet Connect (NIP-47).${C.reset}`,
        );
        console.log(
          `${C.dim}Saved encrypted locally (~/.openbit/wallet.enc, mode 0600). Never synced to chat.${C.reset}`,
        );
        const existingCfg = await ensureNwcConfig();
        if (existingCfg) {
          console.log(
            `  ${C.green}Connected:${C.reset} ${existingCfg.lud16 ?? existingCfg.walletPubkey} ${C.dim}(${existingCfg.relay})${R}`,
          );
          console.log(`  ${C.green}[1]${C.reset} Check live NWC balance`);
          console.log(`  ${C.green}[2]${C.reset} Replace / reconnect NWC URI`);
          console.log(`  ${C.alert}[3]${C.reset} Disconnect & wipe ~/.openbit/wallet.enc`);
          console.log(`  ${C.dim}[0] Cancel${C.reset}`);
          const nPick = await askModal(`${C.bold}Choose [1-3, Enter=1]: ${C.reset}`);
          if (nPick === null) return;
          const np = nPick.trim().toLowerCase();
          if (np === "0" || np === "q" || np === "cancel") return;
          if (np === "3" || np === "disconnect") {
            clearNwcVault();
            nwcConfig = null;
            nwcLocked = false;
            nwcBalanceSats = null;
            console.log(`${C.green}✓ NWC wallet disconnected and local vault wiped.${C.reset}`);
            return;
          }
          if (np === "" || np === "1") {
            const bSpin = startSpinner("Querying NWC wallet balance…");
            try {
              const bal = await getNwcBalance(existingCfg, { proxyUrl: resolvedProxy });
              bSpin.stop();
              nwcBalanceSats = bal.balanceSats;
              console.log(
                `  ${C.green}✓ Balance:${C.reset} ${C.bold}${formatSats(bal.balanceSats)}${C.reset} ${C.dim}(${bal.balanceMsats} msats)${C.reset}`,
              );
            } catch (err) {
              bSpin.stop();
              console.log(
                `${C.alert}✗ Balance check failed: ${err instanceof Error ? err.message : String(err)}${C.reset}`,
              );
            }
            return;
          }
        }

        let parsed = null;
        while (!parsed) {
          const rawUri = await askModal(
            `${C.bold}Paste nostr+walletconnect://... URI${C.reset} ${C.dim}(q=cancel)${C.reset}: `,
          );
          if (rawUri === null) return;
          const t = rawUri.trim();
          if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          try {
            parsed = parseNwcUri(t);
          } catch (err) {
            console.log(
              `${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`,
            );
          }
        }
        let chosenPass = "";
        while (true) {
          const promptLabel = allowDeviceKeyWallet
            ? `${C.bold}Wallet vault passphrase${C.reset} ${C.dim}(min 10 chars, not all digits; Enter = insecure --allow-device-key-wallet): ${C.reset}`
            : `${C.bold}Set NWC wallet vault passphrase${C.reset} ${C.dim}(min 10 chars, not all digits): ${C.reset}`;
          const p1 = await askModal(promptLabel);
          if (p1 === null) return;
          const clean = p1.replace(/^[\r\n]+|[\r\n]+$/g, "");
          if (!clean && allowDeviceKeyWallet) {
            console.log(
              `${C.amber}⚠ Saving wallet using legacy device-key mode (--allow-device-key-wallet). ~/.openbit/wallet.key stores the raw AES key on disk.${C.reset}`,
            );
            break;
          }
          const check = validateWalletPassphrase(clean);
          if (!check.ok) {
            console.log(`${C.alert}✗ ${check.reason}${C.reset}`);
            continue;
          }
          chosenPass = check.passphrase;
          break;
        }
        const saved = await saveNwcVault(parsed, {
          unlockPin: chosenPass,
          allowDeviceKey: allowDeviceKeyWallet,
        });
        nwcConfig = saved;
        nwcLocked = false;
        nwcBalanceSats = null;
        console.log(
          `${C.green}✓ Paired NWC wallet${C.reset} (${saved.lud16 ?? `${saved.walletPubkey.slice(0, 12)}…`}) → ~/.openbit/wallet.enc (0600)`,
        );
        const bSpin = startSpinner("Fetching NWC balance…");
        try {
          const bal = await getNwcBalance(saved, { proxyUrl: resolvedProxy });
          bSpin.stop();
          nwcBalanceSats = bal.balanceSats;
          console.log(`  ${C.green}✓ Balance:${C.reset} ${formatSats(bal.balanceSats)}`);
        } catch (err) {
          bSpin.stop();
          console.log(
            `  ${C.dim}(Saved; balance check deferred: ${err instanceof Error ? err.message : String(err)})${C.reset}`,
          );
        }
        return;
      }

      if (mode === "wallet") {
        console.log("");
        console.log(
          `${C.dim}Share your bc1q or bc1p receive address so peers can pay you safely.${C.reset}`,
        );
        console.log(
          `${C.dim}Signed with your ECDSA key to prevent address swaps. Never enter seed phrases.${C.reset}`,
        );
        let addrCheck = null;
        while (!addrCheck) {
          const raw = await askModal(
            `${C.bold}Mainnet bc1q / bc1p address${C.reset} ${C.dim}(q=cancel)${C.reset}: `,
          );
          if (raw === null) return;
          const trimmed = raw.trim();
          if (!trimmed || trimmed.toLowerCase() === "q" || trimmed.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          const res = validateBtcAddress(trimmed);
          if (!res.valid) {
            console.log(`${C.alert}✗ ${res.reason}${C.reset}`);
            continue;
          }
          addrCheck = res;
        }
        console.log(
          `  ${C.green}✓ Valid mainnet ${addrCheck.type}:${C.reset} ${formatAddressEdgesAnsi(addrCheck.address, C)}`,
        );
        const ok = await askModal(`${C.bold}Sign & broadcast /wallet? [Y/n]: ${C.reset}`);
        if (ok === null) return;
        const ans = ok.trim().toLowerCase();
        if (ans !== "" && ans !== "y" && ans !== "yes") {
          console.log(`${C.dim}Cancelled.${C.reset}`);
          return;
        }
        const sent = await sendEnvelope("wallet", addrCheck.address, {
          address: addrCheck.address,
          type: addrCheck.type,
        });
        if (!sent.ok) {
          console.log(`${C.alert}✗ Rejected: ${sent.error}${C.reset}`);
          return;
        }
        console.log(`${C.green}✓ Signed & committed /wallet block.${C.reset}`);
        return;
      }

      if (mode === "split") {
        let sats = null;
        while (sats === null) {
          const rawAmt = await askModal(
            `${C.bold}Total amount${C.reset} ${C.dim}(e.g. 50000 sats, 0.0005 btc, 10k; q=cancel)${C.reset}: `,
          );
          if (rawAmt === null) return;
          const t = rawAmt.trim();
          if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          const parsed = parseInteractiveAmount(t);
          if ("error" in parsed) {
            console.log(`${C.alert}✗ ${parsed.error}${C.reset}`);
            continue;
          }
          sats = parsed.sats;
        }
        const splitAmong = Math.max(ledgerState.peers.size, 2);
        const perPerson = Math.ceil(sats / splitAmong);
        const fiat = formatFiatEstimate(sats, btcUsd);
        console.log(
          `  ${C.green}✓ ${formatSats(sats)}${C.reset} ${C.amber}(${formatBtc(sats)})${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""} · ${C.green}≈ ${formatSats(perPerson)} / peer (${splitAmong} peers)${C.reset}`,
        );

        let splitAddress = myWallet?.address ?? "";
        while (true) {
          const hint = splitAddress ? `Enter=${shortBtcAddress(splitAddress)}` : "Enter=skip";
          const rawAddr = await askModal(
            `${C.bold}Receive bc1 address${C.reset} ${C.dim}(${hint}, 'none'=clear, q=cancel)${C.reset}: `,
          );
          if (rawAddr === null) return;
          const t = rawAddr.trim();
          if (t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          if (t.toLowerCase() === "none") {
            splitAddress = "";
            break;
          }
          if (!t) break;
          const tl = t.toLowerCase();
          if (
            tl.startsWith("lnbc") ||
            tl.startsWith("lntb") ||
            tl.startsWith("lnsb") ||
            tl.startsWith("lightning:")
          ) {
            console.log(
              `${C.alert}✗ That looks like a Lightning invoice — restart /pay and pick [2] Lightning, or enter a bc1... address.${C.reset}`,
            );
            continue;
          }

          const check = validateBtcAddress(t);
          if (!check.valid) {
            console.log(`${C.alert}✗ ${check.reason}${C.reset}`);
            continue;
          }
          splitAddress = check.address;
          break;
        }

        const rawNote = await askModal(
          `${C.bold}Note${C.reset} ${C.dim}(Enter="Bitcoin group split")${C.reset}: `,
        );
        if (rawNote === null) return;
        const note = rawNote.trim().slice(0, 100) || "Bitcoin group split";

        console.log("");
        console.log(`${C.amber}${C.bold}Pre-send safety review [GROUP SPLIT]${C.reset}`);
        console.log(
          `  Total:  ${C.bold}${formatSats(sats)}${C.reset} ${C.amber}(${formatBtc(sats)})${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""}`,
        );
        console.log(`  Share:  ${C.green}~${formatSats(perPerson)} / peer${C.reset}`);
        if (splitAddress) {
          console.log(
            `  Addr:   ${formatAddressEdgesAnsi(splitAddress, C)} ${C.dim}(first 8 · last 6)${C.reset}`,
          );
        }
        console.log(`  Note:   ${note}`);

        if (sats > HIGH_VALUE_THRESHOLD_SATS) {
          console.log(
            `${C.amber}⚠ Amount exceeds 100,000 sats — confirm you verified the destination edges above.${C.reset}`,
          );
          const hv = await askModal(`${C.bold}Type YES to commit high-value split: ${C.reset}`);
          if (hv === null || !["y", "yes"].includes(hv.trim().toLowerCase())) {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
        } else {
          const ok = await askModal(`${C.bold}Seal & commit split to chain? [Y/n]: ${C.reset}`);
          if (ok === null || !["", "y", "yes"].includes(ok.trim().toLowerCase())) {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
        }

        const splitSnap = createSplitSnapshot(ledgerState, sats, identity.pubFp);
        const sent = await sendEnvelope("split", note, {
          sats,
          btc: satsToBtc(sats),
          asset: "BTC",
          participants: splitSnap.participants,
          participantCount: splitSnap.participantCount,
          perPeerSats: splitSnap.perPeerSats,
          ...(splitAddress ? { address: splitAddress } : {}),
        });
        if (!sent.ok) {
          console.log(`${C.alert}✗ Rejected: ${sent.error}${C.reset}`);
          return;
        }
        console.log(`${C.green}✓ Committed group split block.${C.reset}`);
        if (splitAddress) {
          const uri = buildBip21Uri({ address: splitAddress, sats: perPerson, message: note });
          const nextAct = await askModal(
            `${C.bold}[O] Open in Desktop Wallet  [Q] Show QR  [Enter] Skip: ${C.reset}`,
          );
          const na = nextAct ? nextAct.trim().toLowerCase() : "";
          if (na === "o" || na === "open") {
            const launched = await openDesktopWalletUri(uri);
            if (launched.ok) {
              console.log(`${C.green}✓ Opened in desktop wallet (${launched.command}).${C.reset}`);
            } else {
              console.log(
                `${C.alert}✗ Could not launch desktop wallet: ${launched.error}${C.reset}`,
              );
              console.log(`\n${renderAnsiQr(uri)}\n${C.dim}${uri}${C.reset}\n`);
            }
          } else if (na === "q" || na === "y" || na === "yes" || na === "qr") {
            console.log("");
            console.log(renderAnsiQr(uri));
            console.log(`${C.dim}${uri}${C.reset}\n`);
          }
        }
        return;
      }

      // Transfer mode (on-chain bc1/@peer OR Lightning lnbc...)
      console.log("");
      console.log(`  ${C.green}[1]${C.reset} On-chain Bitcoin (bc1q / bc1p or @peer)`);
      console.log(`  ${C.amber}[2]${C.reset} Lightning invoice (lnbc...)`);
      const railPick = await askModal(`${C.bold}Rail [1/2, Enter=1, q=cancel]: ${C.reset}`);
      if (railPick === null) return;
      const rp = railPick.trim().toLowerCase();
      if (rp === "q" || rp === "quit" || rp === "cancel") {
        console.log(`${C.dim}Cancelled.${C.reset}`);
        return;
      }
      const rail = rp === "2" || rp === "ln" || rp === "lightning" ? "lightning" : "onchain";

      let sats = null;
      let address;
      let addressType;
      let invoice;
      let lnZeroAmount = false;
      let toAlias;
      let toPubFp;

      if (rail === "lightning") {
        let ln = null;
        while (!ln) {
          const rawInv = await askModal(
            `${C.bold}Mainnet BOLT-11 invoice (lnbc...)${C.reset} ${C.dim}(q=cancel)${C.reset}: `,
          );
          if (rawInv === null) return;
          const t = rawInv.trim();
          if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          const check = parseLightningInvoice(t);
          if (!check.valid) {
            console.log(`${C.alert}✗ ${check.reason}${C.reset}`);
            continue;
          }
          ln = check;
        }
        invoice = ln.invoice;
        if (ln.sats !== null) {
          sats = ln.sats;
          console.log(
            `  ${C.green}✓ Decoded:${C.reset} ${formatSats(sats)} ${C.amber}(${formatBtc(sats)})${C.reset}`,
          );
        } else {
          lnZeroAmount = true;
          console.log(`  ${C.green}✓ Valid amountless lnbc invoice${C.reset}`);
          while (sats === null) {
            const rawAmt = await askModal(
              `${C.bold}Amount${C.reset} ${C.dim}(e.g. 10000 sats, 0.0001 btc, 10k; q=cancel)${C.reset}: `,
            );
            if (rawAmt === null) return;
            const t = rawAmt.trim();
            if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
              console.log(`${C.dim}Cancelled.${C.reset}`);
              return;
            }
            const parsed = parseInteractiveAmount(t);
            if ("error" in parsed) {
              console.log(`${C.alert}✗ ${parsed.error}${C.reset}`);
              continue;
            }
            sats = parsed.sats;
          }
        }
      } else {
        const otherPeers = Array.from(ledgerState.peers.values()).filter(
          (p) => p.pubFp !== identity.pubFp,
        );
        if (otherPeers.length > 0) {
          console.log(`\n  ${C.dim}Room peers:${C.reset}`);
          otherPeers.forEach((p, idx) => {
            const pw = ledgerState.wallets.get(p.pubFp);
            const conflict = hasAliasConflict(ledgerState, p.alias);
            const badge = pw
              ? `${C.green}✓ ${shortBtcAddress(pw.address)}${C.reset}`
              : `${C.dim}no /wallet yet${C.reset}`;
            const conflictTag = conflict ? ` ${C.alert}[alias conflict]${C.reset}` : "";
            console.log(
              `    ${C.green}[${idx + 1}]${C.reset} @${p.alias} ${C.dim}#${p.pubFp.slice(0, 4)}${C.reset}  ${badge}${conflictTag}`,
            );
          });
        }

        while (true) {
          const rawDest = await askModal(
            `${C.bold}Send to${C.reset} ${C.dim}(${otherPeers.length ? "peer #, " : ""}@alias, or bc1q/bc1p address; q=cancel)${C.reset}: `,
          );
          if (rawDest === null) return;
          const t = rawDest.trim();
          if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }

          if (/^\d+$/.test(t) && otherPeers.length > 0) {
            const idx = Number(t) - 1;
            if (idx >= 0 && idx < otherPeers.length) {
              const peer = otherPeers[idx];
              if (!isPeerVerified(ledgerState, peer.pubFp)) {
                const safety = computePeerSafetyNumber(peer.pubFp);
                if (!allowUnverifiedPay) {
                  console.log(
                    `  ${C.alert}⚠ UNVERIFIED KEY for @${peer.alias} · safety ${safety}. Blocked payment to unverified key — verify via /verifypeer first (or pass --allow-unverified-pay).${C.reset}`,
                  );
                  continue;
                }
                console.log(
                  `  ${C.alert}⚠ WARNING: @${peer.alias} has an UNVERIFIED KEY (safety ${safety}) — override active (--allow-unverified-pay).${C.reset}`,
                );
              }
              toAlias = peer.alias;
              toPubFp = peer.pubFp;
              const pw = ledgerState.wallets.get(peer.pubFp);
              if (pw) {
                address = pw.address;
                addressType = pw.type;
                const badge = isPeerVerified(ledgerState, peer.pubFp)
                  ? `${C.green}✓ Verified key for @${peer.alias}${C.reset}`
                  : `${C.amber}Selected @${peer.alias}${C.reset}`;
                console.log(
                  `  ${badge} #${peer.pubFp.slice(0, 4)}:${C.reset} ${formatAddressEdgesAnsi(pw.address, C)}`,
                );
              } else {
                console.log(
                  `  ${C.amber}Selected @${peer.alias} #${peer.pubFp.slice(0, 4)}${C.reset} ${C.dim}(no signed /wallet yet)${C.reset}`,
                );
              }
              break;
            }
            console.log(`${C.alert}✗ Peer # out of range${C.reset}`);
            continue;
          }

          if (t.startsWith("@")) {
            const name = t.slice(1).trim();
            if (!name) {
              console.log(`${C.alert}✗ Specify a valid @alias${C.reset}`);
              continue;
            }
            const matching = otherPeers.filter((p) => p.alias.toLowerCase() === name.toLowerCase());
            if (matching.length > 1) {
              console.log(
                `${C.alert}✗ Multiple keys use @${name} — pick by peer # instead to prevent address swap.${C.reset}`,
              );
              continue;
            }
            toAlias = matching[0]?.alias ?? name;
            toPubFp = matching[0]?.pubFp;
            if (toPubFp && !isPeerVerified(ledgerState, toPubFp)) {
              const safety = computePeerSafetyNumber(toPubFp);
              if (!allowUnverifiedPay) {
                console.log(
                  `  ${C.alert}⚠ UNVERIFIED KEY for @${toAlias} · safety ${safety}. Blocked payment to unverified key — verify via /verifypeer first (or pass --allow-unverified-pay).${C.reset}`,
                );
                continue;
              }
              console.log(
                `  ${C.alert}⚠ WARNING: @${toAlias} has an UNVERIFIED KEY (safety ${safety}) — override active (--allow-unverified-pay).${C.reset}`,
              );
            }
            const pw = toPubFp ? ledgerState.wallets.get(toPubFp) : undefined;
            if (pw) {
              address = pw.address;
              addressType = pw.type;
              const badge =
                toPubFp && isPeerVerified(ledgerState, toPubFp)
                  ? `${C.green}✓ Verified key for @${toAlias} wallet:${C.reset}`
                  : `${C.amber}⚠ Unverified @${toAlias} wallet:${C.reset}`;
              console.log(`  ${badge} ${formatAddressEdgesAnsi(pw.address, C)}`);
            }
            break;
          }

          const tl = t.toLowerCase();
          if (
            tl.startsWith("lnbc") ||
            tl.startsWith("lntb") ||
            tl.startsWith("lnsb") ||
            tl.startsWith("lightning:")
          ) {
            console.log(
              `${C.alert}✗ That looks like a Lightning invoice — restart /pay and pick [2] Lightning, or enter a bc1... address.${C.reset}`,
            );
            continue;
          }

          const check = validateBtcAddress(t);
          if (!check.valid) {
            console.log(`${C.alert}✗ ${check.reason}${C.reset}`);
            continue;
          }
          address = check.address;
          addressType = check.type;
          console.log(
            `  ${C.green}✓ Valid mainnet ${check.type}:${C.reset} ${formatAddressEdgesAnsi(check.address, C)}`,
          );
          break;
        }

        while (sats === null) {
          const rawAmt = await askModal(
            `${C.bold}Amount${C.reset} ${C.dim}(e.g. 10000 sats, 0.0001 btc, or 1k/5k/10k/50k; q=cancel)${C.reset}: `,
          );
          if (rawAmt === null) return;
          const t = rawAmt.trim();
          if (!t || t.toLowerCase() === "q" || t.toLowerCase() === "cancel") {
            console.log(`${C.dim}Cancelled.${C.reset}`);
            return;
          }
          const parsed = parseInteractiveAmount(t);
          if ("error" in parsed) {
            console.log(`${C.alert}✗ ${parsed.error}${C.reset}`);
            continue;
          }
          sats = parsed.sats;
        }
      }

      const fiat = formatFiatEstimate(sats, btcUsd);
      console.log(
        `  ${C.green}✓ ${formatSats(sats)}${C.reset} ${C.amber}(${formatBtc(sats)})${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""}`,
      );

      const rawNote = await askModal(
        `${C.bold}Note${C.reset} ${C.dim}(optional, Enter=skip)${C.reset}: `,
      );
      if (rawNote === null) return;
      const note = rawNote.trim().slice(0, 100);

      const badge = rail === "lightning" ? "BOLT-11" : addressType ? addressType : "PEER";
      const toDisplay = toAlias ? `@${toAlias}` : address ? shortBtcAddress(address) : "lightning";

      console.log("");
      console.log(`${C.amber}${C.bold}Pre-send safety review [${badge}]${C.reset}`);
      console.log(
        `  Amount: ${C.bold}${formatSats(sats)}${C.reset} ${C.amber}(${formatBtc(sats)})${C.reset}${fiat ? ` ${C.dim}${fiat}${C.reset}` : ""}`,
      );
      if (toAlias) {
        console.log(
          `  Peer:   @${toAlias}${toPubFp ? ` ${C.dim}#${toPubFp.slice(0, 4)}${C.reset}` : ""}`,
        );
      }
      if (address) {
        console.log(
          `  Addr:   ${formatAddressEdgesAnsi(address, C)} ${C.dim}(clipboard check: first 8 · last 6)${C.reset}`,
        );
      }
      if (invoice) {
        const shortInv =
          invoice.length > 50 ? `${invoice.slice(0, 32)}…${invoice.slice(-14)}` : invoice;
        console.log(`  Bolt11: ${C.amber}${shortInv}${C.reset}`);
      }
      if (note) console.log(`  Note:   ${note}`);

      const activeNwc = rail === "lightning" ? await ensureNwcConfig() : null;
      if (rail === "lightning" && activeNwc) {
        if (nwcBalanceSats === null) {
          try {
            const bal = await Promise.race([
              getNwcBalance(activeNwc, { proxyUrl: resolvedProxy }),
              new Promise((r) => setTimeout(() => r(null), 2500)),
            ]);
            if (bal) nwcBalanceSats = bal.balanceSats;
          } catch {
            /* ignore transient balance error before confirm */
          }
        }
        console.log(
          `  NWC:    ${C.green}${activeNwc.lud16 ?? `${activeNwc.walletPubkey.slice(0, 12)}…`}${C.reset}${nwcBalanceSats !== null ? ` · ${C.bold}${formatSats(nwcBalanceSats)}${C.reset}` : ""}`,
        );
      }

      if (sats > HIGH_VALUE_THRESHOLD_SATS) {
        console.log(
          `${C.amber}⚠ Amount exceeds 100,000 sats — confirm you verified the destination edges and mainnet address.${C.reset}`,
        );
        const hv = await askModal(`${C.bold}Type YES to confirm high-value payment: ${C.reset}`);
        if (hv === null || !["y", "yes"].includes(hv.trim().toLowerCase())) {
          console.log(`${C.dim}Cancelled.${C.reset}`);
          return;
        }
      } else {
        const ok = await askModal(`${C.bold}Seal & commit payment to chain? [Y/n]: ${C.reset}`);
        if (ok === null || !["", "y", "yes"].includes(ok.trim().toLowerCase())) {
          console.log(`${C.dim}Cancelled.${C.reset}`);
          return;
        }
      }

      const btc = satsToBtc(sats);
      const sent = await sendEnvelope("pay", `${formatSats(sats)} (${btc} BTC) → ${toDisplay}`, {
        sats,
        btc,
        asset: "BTC",
        rail,
        to: toDisplay,
        ...(toPubFp ? { toPubFp } : {}),
        ...(address ? { address, addressType } : {}),
        ...(invoice ? { invoice } : {}),
        ...(note ? { note } : {}),
      });
      if (!sent.ok) {
        console.log(`${C.alert}✗ Rejected: ${sent.error}${C.reset}`);
        return;
      }
      console.log(`${C.green}✓ Committed Bitcoin /pay block.${C.reset}`);

      let walletUri = null;
      if (rail === "lightning" && invoice) {
        walletUri = buildLightningUri(invoice);
      } else if (address) {
        walletUri = buildBip21Uri({ address, sats, ...(note ? { message: note } : {}) });
      }
      if (rail === "lightning" && invoice && activeNwc) {
        const nwcPick = await askModal(
          `${C.bold}[Y] Pay immediately via NWC (1-click)  [Q] Show QR only  [Enter] Skip: ${C.reset}`,
        );
        const np = nwcPick ? nwcPick.trim().toLowerCase() : "";
        if (np === "y" || np === "yes") {
          const pSpin = startSpinner("Paying Lightning invoice via NWC…");
          try {
            const paid = await payNwcInvoice(activeNwc, invoice, {
              amountMsats: lnZeroAmount ? sats * 1000 : undefined,
              proxyUrl: resolvedProxy,
            });
            pSpin.stop();
            console.log(
              `${C.green}✓ Paid via NWC (preimage ${paid.preimage.slice(0, 14)}…)${C.reset}`,
            );
            nwcBalanceSats = null;
            if (sent.height) {
              await sendEnvelope("settle", "paid via NWC", {
                target: sent.height,
                settledVia: "nwc",
                preimageHash: paid.preimageHash,
                paidSats: sats,
              });
            }
          } catch (err) {
            pSpin.stop();
            console.log(
              `${C.alert}✗ NWC payment failed: ${err instanceof Error ? err.message : String(err)}${C.reset}`,
            );
          }
        } else if (np === "q" || np === "qr") {
          console.log("");
          console.log(renderAnsiQr(walletUri));
          console.log(`${C.dim}${walletUri}${C.reset}\n`);
        }
      } else if (walletUri) {
        const nextAct = await askModal(
          `${C.bold}[O] Open in Desktop Wallet  [Q] Show QR  [Enter] Skip: ${C.reset}`,
        );
        const na = nextAct ? nextAct.trim().toLowerCase() : "";
        if (na === "o" || na === "open") {
          const launched = await openDesktopWalletUri(walletUri);
          if (launched.ok) {
            console.log(`${C.green}✓ Opened in desktop wallet (${launched.command}).${C.reset}`);
          } else {
            console.log(`${C.alert}✗ Could not launch desktop wallet: ${launched.error}${C.reset}`);
            console.log(`\n${renderAnsiQr(walletUri)}\n${C.dim}${walletUri}${C.reset}\n`);
          }
        } else if (na === "q" || na === "y" || na === "yes" || na === "qr") {
          console.log("");
          console.log(renderAnsiQr(walletUri));
          console.log(`${C.dim}${walletUri}${C.reset}\n`);
        }
      }
    } finally {
      modalPromptResolve = null;
      flushModalLogs();
    }
  }

  function findPayBlock(requestedHeight) {
    if (requestedHeight !== null) {
      return ledgerState.payBlocks.get(requestedHeight) ?? null;
    }
    for (let i = ledgerState.payOrder.length - 1; i >= 0; i--) {
      const b = ledgerState.payBlocks.get(ledgerState.payOrder[i]);
      if (b) return b;
    }
    return null;
  }

  await pull();
  const timer = setInterval(() => void pull(), 1500);
  rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    prompt: `${C.green}› ${C.reset}`,
  });
  if (!process.stdin.isTTY && process.stdin.readableEnded) {
    clearInterval(timer);
    rlClosed = true;
    rl.close();
  } else {
    rl.prompt();
  }

  function wipeSessionAndExit({ nukeVault = false, message = "" } = {}) {
    clearInterval(timer);
    rlClosed = true;
    try {
      rl?.close();
    } catch {
      /* ignore */
    }
    wipeBundle(bundle);
    wipeIdentity(identity);
    wipeNwcConfig(nwcConfig);
    bundle = null;
    for (const entry of priorEpochKeys.values()) {
      entry?.aesKeyBytes?.fill(0);
    }
    priorEpochKeys.clear();
    dagLedger.wipe();
    nwcConfig = null;
    seenIds.clear();
    failedDecryptEpoch.clear();
    seenSenderSeq.clear();
    ledgerState.peers.clear();
    ledgerState.encPubs?.clear();
    ledgerState.verifiedPeers?.clear();
    ledgerState.wallets.clear();
    ledgerState.payBlocks.clear();
    ledgerState.payOrder.length = 0;
    ledgerState.settlements.clear();
    if (nukeVault) {
      try {
        clearNwcVault();
      } catch {
        /* ignore */
      }
      try {
        clearDurableIdentity();
      } catch {
        /* ignore */
      }
      try {
        clearDurableVerifiedPeers();
      } catch {
        /* ignore */
      }
      try {
        if (fs.existsSync(CLI_CONFIG_FILE)) fs.unlinkSync(CLI_CONFIG_FILE);
      } catch {
        /* ignore */
      }
      try {
        managedTorProcess?.stop();
        managedTorProcess = null;
      } catch {
        /* ignore */
      }
      resetTorData();
    }
    stopManagedTor();
    wipeTerminalScreenAndScrollback();
    if (message) console.log(message);
    process.exit(0);
  }

  rl.on("SIGINT", () => {
    if (inModal) {
      modalAborted = true;
      if (modalPromptResolve) {
        const res = modalPromptResolve;
        modalPromptResolve = null;
        process.stdout.write("\n");
        console.log(`${C.dim}Cancelled.${C.reset}`);
        res(null);
      }
      return;
    }
    wipeSessionAndExit();
  });

  rl.on("close", () => {
    rlClosed = true;
    if (modalPromptResolve) {
      const res = modalPromptResolve;
      modalPromptResolve = null;
      res(null);
    }
    clearInterval(timer);
  });

  async function handleLine(line) {
    const text = line.trim();
    if (!text) return;
    if (text === "/quit" || text === "/exit") {
      wipeSessionAndExit();
      return;
    }
    if (text === "/lock") {
      wipeSessionAndExit({
        message: `${C.dim}[openbit] Session locked & screen cleared.${C.reset}`,
      });
      return;
    }
    if (text === "/nuke") {
      wipeSessionAndExit({
        nukeVault: true,
        message: `${C.alert}[openbit] Session nuked, saved wallet cleared & screen wiped.${C.reset}`,
      });
      return;
    }
    if (text === "/clear") {
      wipeTerminalScreenAndScrollback();
      printHeader();
      return;
    }
    if (text === "/ttl" || text.startsWith("/ttl ")) {
      const arg = text.slice(4).trim();
      if (!arg) {
        logLine(
          defaultTtlSec
            ? `${C.green}Auto-delete timer:${C.reset} ${C.bold}${defaultTtlSec}s${C.reset} ${C.dim}(change with /ttl <5s..24h|off>)${C.reset}`
            : `${C.amber}Auto-delete timer:${C.reset} off ${C.dim}(turn on with /ttl <5s..24h>)${C.reset}`,
        );
        return;
      }
      const parsed = parseTtlInput(arg);
      if (parsed.invalid) {
        logLine(`${C.alert}usage: /ttl <5s..24h|off> (e.g. /ttl 5m, /ttl 60s, /ttl off)${C.reset}`);
        return;
      }
      defaultTtlSec = parsed.ttl;
      logLine(
        defaultTtlSec
          ? `${C.green}✓ Auto-delete timer set → ${defaultTtlSec}s${C.reset}`
          : `${C.amber}✓ Auto-delete timer turned off${C.reset}`,
      );
      return;
    }
    if (text === "/help") {
      logLine(`
${C.green}${C.bold}Bitcoin & Payments (BTC-only):${C.reset}
  ${C.bold}/pay${C.reset}                         Open interactive Bitcoin pay, split & wallet menu
  ${C.bold}/pay${C.reset} <amt> <sats|btc> <to>   Send BTC to @alias, bc1... address, or lnbc... invoice
  ${C.bold}/pay${C.reset} <lnbc...>               Pay a Lightning invoice directly
  ${C.bold}/pay #N${C.reset} / ${C.bold}/paynwc [N]${C.reset}        1-click pay a room Lightning block via NWC
  ${C.bold}/split${C.reset} [amt sats|btc]        Split a Bitcoin bill across the room (or interactive)
  ${C.bold}/wallet${C.reset} [bc1...]             Save & sign your Bitcoin receive address (or interactive)
  ${C.bold}/wallet connect${C.reset} <nwc-uri>    Pair NWC wallet locally (~/.openbit/wallet.enc)
  ${C.bold}/wallet balance${C.reset}              Check paired NWC Lightning balance in sats
  ${C.bold}/wallet disconnect${C.reset}           Disconnect & wipe local NWC wallet vault
  ${C.bold}/qr${C.reset} [block#]                 Show scannable wallet QR code for a payment
  ${C.bold}/open${C.reset} [block#]               Launch Desktop Wallet (bitcoin:/lightning: URI)
  ${C.bold}/verifytx${C.reset} [block#] <txid> [bh] Check a Bitcoin txid on Mempool or Core RPC
  ${C.bold}/settle${C.reset} [block#]             Mark a Lightning payment as paid

${C.green}${C.bold}Chat & Security:${C.reset}
  ${C.bold}/ttl${C.reset} [5s..24h|off]           View or set default message auto-burn (default 300s)
  ${C.bold}/drop${C.reset} [30s|5m|1h] <msg>      Send a self-destructing message (default 30s)
  ${C.bold}/rekey${C.reset} [pcs|psk|auto <N|off>] PCS key rotation (verified peers only) or auto-rekey
  ${C.bold}/revoke${C.reset} <#N|@alias|pubFp>    Revoke peer trust & rotate epoch key via PCS
  ${C.bold}/invite${C.reset}                      Show self-certifying room invite & QR
  ${C.bold}/poll${C.reset} <q> | <a1> | <a2>      Start a room poll
  ${C.bold}/vibe${C.reset} <status>               Set your status
  ${C.bold}/nick${C.reset} <name>                 Change your display name
  ${C.bold}/who${C.reset}                         List active peers & signed wallets
  ${C.bold}/verifypeer${C.reset} [#N|@alias]      Verify peer key safety number out-of-band
  ${C.bold}/verify${C.reset}                      Check Merkle-DAG & ECDSA chain integrity
  ${C.bold}/tor${C.reset} [on|off|status|reset] Check Tor status or toggle the Tor kill switch
  ${C.bold}/rendezvous${C.reset} [status|off]     Inspect or stop Tor v3 .onion peer rendezvous
  ${C.bold}/clear${C.reset}  ${C.bold}/lock${C.reset}  ${C.bold}/nuke${C.reset}  ${C.bold}/quit${C.reset}  Wipe scrollback / lock / nuke vault / exit`);
      return;
    }
    if (text === "/rendezvous" || text.startsWith("/rendezvous ")) {
      const sub = text.slice(11).trim().toLowerCase();
      if (sub === "off") {
        if (activeOnionRendezvous?.serviceId && managedTorProcess?.delOnion) {
          await managedTorProcess.delOnion(activeOnionRendezvous.serviceId).catch(() => {});
          activeOnionRendezvous = null;
          logLine(`${C.amber}✓ Tor v3 .onion rendezvous stopped.${C.reset}`);
        } else {
          logLine(`${C.dim}No active Tor v3 .onion rendezvous.${C.reset}`);
        }
        return;
      }
      if (activeOnionRendezvous) {
        logLine(
          `${C.green}✓ Tor v3 .onion rendezvous:${C.reset} ${C.bold}${activeOnionRendezvous.onionUrl}${C.reset}\n  ${C.dim}Peers join via: openbit <invite> --relay ${activeOnionRendezvous.onionUrl}${C.reset}`,
        );
      } else {
        logLine(
          `${C.dim}No active .onion rendezvous. Launch with --onion-rendezvous to host a Tor v3 peer endpoint.${C.reset}`,
        );
      }
      return;
    }
    if (text === "/invite") {
      if (inviteUri) {
        logLine(
          `${C.green}Self-certifying room invite (v4-invite):${C.reset}\n  ${C.bold}${inviteUri}${C.reset}`,
        );
        logLine(`\n${renderAnsiQr(inviteUri)}\n`);
      } else {
        logLine(
          `${C.dim}Room #${localRoomLabel} · fp ${bundle.fingerprint.slice(0, 16)}… (passcode-protected or custom secret)${C.reset}`,
        );
      }
      return;
    }
    if (text === "/tor" || text.startsWith("/tor ")) {
      const sub = text.slice(4).trim().toLowerCase();
      if (!sub || sub === "status") {
        logLine(
          resolvedProxy
            ? `${C.green}✓ Tor active:${C.reset} ${transport.mode} (${resolvedProxy})${managedTorProcess?.pid ? ` · pid ${managedTorProcess.pid}` : ""}`
            : `${C.amber}⚠ Tor OFF (Direct mode):${C.reset} ${transport.mode} — your IP is visible to the relay/Mempool. Run ${C.bold}/tor on${C.reset} to enable Tor.`,
        );
        return;
      }
      if (sub === "off" || sub.startsWith("off ")) {
        if (
          isOnionEndpoint(resolvedRelay) ||
          (hasExplicitNostrRelays && resolvedNostrRelays.some((r) => isOnionEndpoint(r)))
        ) {
          logLine(
            `${C.alert}✗ Cannot disable Tor for a .onion relay (fail-closed). Use /quit to disconnect.${C.reset}`,
          );
          return;
        }
        const confirmed =
          sub.includes("--confirm") ||
          !process.stdin.isTTY ||
          (await (async () => {
            inModal = true;
            try {
              const ans = await askModal(
                `${C.amber}Kill Switch:${C.reset} Disabling Tor exposes your real IP to the relay/Mempool. Switch to DIRECT mode? ${C.dim}[y/N]${C.reset}: `,
              );
              const clean = (ans ?? "").trim().toLowerCase();
              return clean === "y" || clean === "yes";
            } finally {
              flushModalLogs();
            }
          })());
        if (!confirmed) {
          logLine(`${C.green}✓ Kept Tor active (Kill Switch unchanged).${C.reset}`);
          return;
        }
        try {
          transport?.close?.();
        } catch {
          /* ignore */
        }
        try {
          managedTorProcess?.stop();
        } catch {
          /* ignore */
        }
        managedTorProcess = null;
        resolvedProxy = "";
        transport = createCliTransport({
          supabaseUrl: url,
          supabaseKey: key,
          relayUrl: resolvedRelay,
          proxyUrl: "",
          mode: useNostrMesh ? "nostr-mesh" : "",
          nostrRelays: resolvedNostrRelays,
          allowDirect: true,
          powBits: nostrPowBits,
          jitterWindowSec: nostrJitterSec,
          minAcks: nostrMinAcks,
        });
        logLine(`${C.amber}⚠ Tor stopped — switched to DIRECT mode (${transport.mode}).${C.reset}`);
        return;
      }
      if (sub === "on") {
        if (resolvedProxy) {
          logLine(`${C.green}✓ Tor is already active (${resolvedProxy}).${C.reset}`);
          return;
        }
        const spin = startSpinner("Starting Tor…");
        try {
          const nextTor = await resolveTorTransport({
            relayUrl: resolvedRelay,
            nostrRelays: torCheckNostrRelays,
            proxyUrl: configuredProxy,
            explicitTor: true,
            allowDirect: false,
            isTTY: Boolean(process.stdin.isTTY),
            onProgress: (pct) => spin.update(`Starting Tor (${pct}%)…`),
            onStatus: () => {},
          });
          spin.stop();
          try {
            transport?.close?.();
          } catch {
            /* ignore */
          }
          managedTorProcess = nextTor.managedTor;
          resolvedProxy = nextTor.proxyUrl;
          transport = createCliTransport({
            supabaseUrl: url,
            supabaseKey: key,
            relayUrl: resolvedRelay,
            proxyUrl: resolvedProxy,
            mode: useNostrMesh ? "nostr-mesh" : "",
            nostrRelays: resolvedNostrRelays,
            allowDirect: false,
            powBits: nostrPowBits,
            jitterWindowSec: nostrJitterSec,
            minAcks: nostrMinAcks,
          });
          logLine(`${C.green}✓ Tor active (${resolvedProxy}) · mode ${transport.mode}${C.reset}`);
        } catch (err) {
          spin.stop();
          logLine(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        }
        return;
      }
      if (sub === "reset") {
        try {
          managedTorProcess?.stop();
        } catch {
          /* ignore */
        }
        managedTorProcess = null;
        resetTorData();
        logLine(
          `${C.amber}✓ Cleared local Tor consensus cache (${CLI_CONFIG_DIR}/tor-data).${C.reset}`,
        );
        return;
      }
      logLine(`${C.dim}usage: /tor [status|on|off|reset]${C.reset}`);
      return;
    }
    if (text === "/whoami") {
      logLine(
        `${C.green}Identity:${C.reset} @${sanitizeTerminalText(alias)} · ${identity.durable ? "durable" : "ephemeral session"}\n  ${C.dim}256-bit pubFp:${C.reset} ${identity.pubFp}\n  ${C.dim}Safety number:${C.reset} ${computePeerSafetyNumber(identity.pubFp)}`,
      );
      return;
    }
    if (text === "/verifypeer" || text.startsWith("/verifypeer ")) {
      const rest = text.slice(11).trim();
      const otherPeers = Array.from(ledgerState.peers.values())
        .filter((p) => p.pubFp !== identity.pubFp)
        .sort((a, b) => a.pubFp.localeCompare(b.pubFp));
      if (!rest) {
        if (otherPeers.length === 0) {
          logLine(`${C.dim}No other peers observed yet in this room.${C.reset}`);
          return;
        }
        const lines = otherPeers.map((p, idx) => {
          const safety = computePeerSafetyNumber(p.pubFp);
          const verified = isPeerVerified(ledgerState, p.pubFp);
          const status = verified
            ? `${C.green}✓ VERIFIED${C.reset}`
            : `${C.alert}⚠ UNVERIFIED${C.reset}`;
          return `  [#${idx + 1}] @${sanitizeTerminalText(p.alias)} ${C.dim}#${p.pubFp.slice(0, 8)}${C.reset} · safety ${C.bold}${safety}${C.reset} · ${status}`;
        });
        logLine(
          `${C.green}Peer Safety Numbers (${otherPeers.length}):${C.reset}\n${lines.join("\n")}\n${C.dim}Compare out-of-band, then run /verifypeer <#N|@alias> confirm${C.reset}`,
        );
        return;
      }
      const tokens = rest.split(/\s+/).filter(Boolean);
      const confirm =
        tokens.length >= 2 &&
        ["confirm", "yes", "verify"].includes(tokens[tokens.length - 1].toLowerCase());
      const selector = confirm ? tokens.slice(0, -1).join(" ").trim() : rest;
      let targetPeer = null;
      if (/^#?\d+$/.test(selector)) {
        const idx = Number(selector.replace(/^#/, "")) - 1;
        if (idx >= 0 && idx < otherPeers.length) targetPeer = otherPeers[idx];
      } else if (/^[0-9a-f]{64}$/i.test(selector)) {
        targetPeer = otherPeers.find((p) => p.pubFp.toLowerCase() === selector.toLowerCase()) ?? {
          alias: "peer",
          pubFp: selector.toLowerCase(),
        };
      } else if (selector.startsWith("@") || selector.length > 0) {
        const name = selector.replace(/^@/, "").toLowerCase();
        const matches = otherPeers.filter((p) => p.alias.toLowerCase() === name);
        if (matches.length > 1) {
          logLine(
            `${C.alert}✗ Multiple keys use @${sanitizeTerminalText(name)} — select by #N or full 64-hex pubFp.${C.reset}`,
          );
          return;
        }
        targetPeer = matches[0] ?? null;
      }
      if (!targetPeer) {
        logLine(`${C.alert}✗ Peer not found. Run /verifypeer to list peer #s.${C.reset}`);
        return;
      }
      const safety = computePeerSafetyNumber(targetPeer.pubFp);
      if (!confirm) {
        logLine(
          `${C.amber}Out-of-band verification for @${sanitizeTerminalText(targetPeer.alias)}:${C.reset}\n  ${C.dim}Safety number:${C.reset} ${C.bold}${safety}${C.reset}\n  ${C.dim}256-bit pubFp:${C.reset} ${targetPeer.pubFp}\n${C.dim}Run /verifypeer ${selector} confirm once verified out-of-band.${C.reset}`,
        );
        return;
      }
      const vr = verifyPeerFingerprint(ledgerState, targetPeer.pubFp);
      if (!vr.ok) {
        logLine(`${C.alert}✗ ${vr.error}${C.reset}`);
        return;
      }
      let persistNote =
        "session-only (ephemeral keys rotate every restart; use --durable-id for persistent trust)";
      if (identity.durable) {
        saveDurableVerifiedPeers(ledgerState.verifiedPeers);
        persistNote = "persisted to ~/.openbit/verified_peers.json (--durable-id)";
      }
      logLine(
        `${C.green}✓ Verified @${sanitizeTerminalText(targetPeer.alias)} · safety ${vr.safetyNumber}${C.reset} ${C.dim}(${persistNote})${C.reset}`,
      );
      return;
    }
    if (text === "/who") {
      const peerLines = Array.from(ledgerState.peers.values()).map((p) => {
        const w = ledgerState.wallets.get(p.pubFp);
        const me = p.pubFp === identity.pubFp ? ` ${C.green}(you)${C.reset}` : "";
        const safety = computePeerSafetyNumber(p.pubFp);
        const trust =
          p.pubFp === identity.pubFp
            ? ""
            : isPeerVerified(ledgerState, p.pubFp)
              ? ` ${C.green}[verified]${C.reset}`
              : ` ${C.alert}[unverified]${C.reset}`;
        const conflict = hasAliasConflict(ledgerState, p.alias)
          ? ` ${C.alert}[key mismatch]${C.reset}`
          : "";
        const wTxt = w ? ` · ${C.btcOrange}₿${C.reset} ${shortBtcAddress(w.address)}` : "";
        return `  @${sanitizeTerminalText(p.alias)} ${C.dim}#${p.pubFp.slice(0, 8)} (${safety})${C.reset}${me}${trust}${conflict}${C.dim}${wTxt}${C.reset}`;
      });
      logLine(`${C.green}Peers (${peerLines.length}):${C.reset}\n${peerLines.join("\n")}`);
      return;
    }
    if (text === "/nick" || text.startsWith("/nick ")) {
      const next = text
        .slice(6)
        .trim()
        .replace(/[^\w-]/g, "")
        .slice(0, 24);
      if (next) {
        alias = next;
        ledgerState.peers.set(identity.pubFp, {
          alias,
          pubFp: identity.pubFp,
          at: new Date().toISOString(),
        });
        logLine(`${C.green}✓ alias rotated → @${alias}${C.reset}`);
      } else {
        logLine(`${C.dim}usage: /nick <alias>${C.reset}`);
      }
      return;
    }
    if (text === "/vibe" || text.startsWith("/vibe ")) {
      const v = text.slice(6).trim().slice(0, 28);
      if (v) await sendEnvelope("vibe", v, { vibe: v });
      else logLine(`${C.dim}usage: /vibe <status>${C.reset}`);
      return;
    }
    if (text === "/drop" || text.startsWith("/drop ")) {
      const rest = text.slice(6).trim();
      const tokens = rest.split(/\s+/).filter(Boolean);
      const ttlMatch = tokens[0] ? /^(\d+)(s|m|h)$/i.exec(tokens[0]) : null;
      let ttl = 30;
      let body = rest;
      if (ttlMatch) {
        const n = Number(ttlMatch[1]);
        const unit = ttlMatch[2].toLowerCase();
        if (Number.isFinite(n) && n > 0) {
          ttl =
            unit === "s"
              ? Math.min(Math.max(n, 5), 3600)
              : unit === "m"
                ? Math.min(n * 60, 3600)
                : Math.min(n * 3600, 86400);
          body = tokens.slice(1).join(" ").trim();
        }
      }
      if (body) await sendEnvelope("drop", body, { ttl }, ttl);
      else logLine(`${C.dim}usage: /drop [30s|5m|1h] <message>${C.reset}`);
      return;
    }

    const cryptoCmd = parseTerminalCryptoCommand(text, ledgerState);
    if (cryptoCmd) {
      if (cryptoCmd.type === "error") {
        logLine(`${C.alert}${cryptoCmd.message}${C.reset}`);
        return;
      }
      if (cryptoCmd.type === "open_pay_ui") {
        await runTerminalPayUi(cryptoCmd.initialTab);
        return;
      }
      if (cryptoCmd.type === "commit") {
        if (cryptoCmd.kind === "pay" || cryptoCmd.kind === "split") {
          const targetFp =
            (typeof cryptoCmd.meta?.toPubFp === "string" ? cryptoCmd.meta.toPubFp : "") ||
            resolvePeerByAlias(ledgerState, cryptoCmd.meta?.to)?.pubFp ||
            "";
          if (
            targetFp &&
            targetFp.toLowerCase() !== identity.pubFp.toLowerCase() &&
            !isPeerVerified(ledgerState, targetFp)
          ) {
            const safety = computePeerSafetyNumber(targetFp);
            if (!allowUnverifiedPay) {
              logLine(
                `${C.alert}⚠ UNVERIFIED KEY (safety ${safety}) — Blocked payment to unverified key. Verify peer first via /verifypeer (or pass --allow-unverified-pay).${C.reset}`,
              );
              return;
            }
            logLine(
              `${C.alert}⚠ UNVERIFIED KEY override active (--allow-unverified-pay) · safety ${safety}${C.reset}`,
            );
          }
        }
        await sendEnvelope(cryptoCmd.kind, cryptoCmd.text, cryptoCmd.meta);
        return;
      }
      if (cryptoCmd.type === "nwc_connect") {
        inModal = true;
        modalAborted = false;
        try {
          const parsed = parseNwcUri(cryptoCmd.uri);
          let chosenPass = "";
          while (true) {
            const p1 = await askModal(
              allowDeviceKeyWallet
                ? `${C.bold}Wallet vault passphrase${C.reset} ${C.dim}(min 10 chars; Enter = insecure device-key): ${C.reset}`
                : `${C.bold}Set NWC wallet vault passphrase${C.reset} ${C.dim}(min 10 chars, not all digits): ${C.reset}`,
            );
            if (p1 === null) return;
            const clean = p1.replace(/^[\r\n]+|[\r\n]+$/g, "");
            if (!clean && allowDeviceKeyWallet) {
              console.log(
                `${C.amber}⚠ Legacy device-key wallet mode (--allow-device-key-wallet): ~/.openbit/wallet.key stores raw AES key on disk.${C.reset}`,
              );
              break;
            }
            const check = validateWalletPassphrase(clean);
            if (!check.ok) {
              console.log(`${C.alert}✗ ${check.reason}${C.reset}`);
              continue;
            }
            chosenPass = check.passphrase;
            break;
          }
          const saved = await saveNwcVault(parsed, {
            unlockPin: chosenPass,
            allowDeviceKey: allowDeviceKeyWallet,
          });
          nwcConfig = saved;
          nwcLocked = false;
          nwcBalanceSats = null;
          logLine(
            `${C.green}✓ Paired NWC wallet${C.reset} (${saved.lud16 ?? `${saved.walletPubkey.slice(0, 12)}…`}) → ~/.openbit/wallet.enc (0600)`,
          );
          try {
            const bal = await getNwcBalance(saved, { proxyUrl: resolvedProxy });
            nwcBalanceSats = bal.balanceSats;
            logLine(`  ${C.green}✓ Balance:${C.reset} ${formatSats(bal.balanceSats)}`);
          } catch (err) {
            logLine(
              `  ${C.dim}(Balance check deferred: ${err instanceof Error ? err.message : String(err)})${C.reset}`,
            );
          }
        } catch (err) {
          logLine(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        } finally {
          modalPromptResolve = null;
          flushModalLogs();
        }
        return;
      }
      if (cryptoCmd.type === "nwc_migrate") {
        inModal = true;
        modalAborted = false;
        try {
          const p1 = await askModal(
            `${C.bold}New Argon2id wallet passphrase${C.reset} ${C.dim}(min 10 chars, not all digits): ${C.reset}`,
          );
          if (p1 === null) return;
          const res = await migrateNwcVault({ unlockPin: p1 });
          if (res.migrated) {
            logLine(
              `${C.green}✓ Migrated ~/.openbit/wallet.enc to Argon2id v2 and deleted legacy wallet.key.${C.reset}`,
            );
          } else {
            logLine(`${C.dim}${res.reason}${C.reset}`);
          }
        } catch (err) {
          logLine(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        } finally {
          modalPromptResolve = null;
          flushModalLogs();
        }
        return;
      }
      if (cryptoCmd.type === "nwc_balance") {
        const activeCfg = await ensureNwcConfig({ interactive: false });
        if (!activeCfg) {
          logLine(
            nwcLocked
              ? `${C.amber}NWC wallet is locked with a PIN — run /pay -> [4] to unlock.${C.reset}`
              : `${C.dim}No NWC wallet paired yet — run /wallet connect <nostr+walletconnect://...> or /pay -> [4].${C.reset}`,
          );
          return;
        }
        const bSpin = startSpinner("Querying NWC wallet balance…");
        try {
          const bal = await getNwcBalance(activeCfg, { proxyUrl: resolvedProxy });
          bSpin.stop();
          nwcBalanceSats = bal.balanceSats;
          logLine(
            `${C.green}✓ NWC balance:${C.reset} ${C.bold}${formatSats(bal.balanceSats)}${C.reset} ${C.dim}(${activeCfg.lud16 ?? `${activeCfg.walletPubkey.slice(0, 10)}…`})${C.reset}`,
          );
        } catch (err) {
          bSpin.stop();
          logLine(`${C.alert}✗ ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        }
        return;
      }
      if (cryptoCmd.type === "nwc_disconnect") {
        clearNwcVault();
        nwcConfig = null;
        nwcLocked = false;
        nwcBalanceSats = null;
        logLine(`${C.green}✓ NWC wallet disconnected and local vault wiped.${C.reset}`);
        return;
      }
      if (cryptoCmd.type === "pay_nwc") {
        let block = findPayBlock(cryptoCmd.height);
        if (cryptoCmd.height === null && block && block.meta?.rail !== "lightning") {
          for (let i = ledgerState.payOrder.length - 1; i >= 0; i--) {
            const candidate = ledgerState.payBlocks.get(ledgerState.payOrder[i]);
            if (candidate && candidate.meta?.rail === "lightning") {
              block = candidate;
              break;
            }
          }
        }
        if (!block) {
          logLine(`${C.dim}No Lightning payment block found to pay.${C.reset}`);
          return;
        }
        if (block.keyCompromised) {
          logLine(`${C.alert}⚠ Key mismatch / forged sig — NWC payment blocked.${C.reset}`);
          return;
        }
        const nwcKeyStatus = getBlockTargetKeyStatus(ledgerState, block, identity.pubFp);
        if (nwcKeyStatus.required && !nwcKeyStatus.verified) {
          if (!allowUnverifiedPay) {
            logLine(
              `${C.alert}⚠ UNVERIFIED KEY (safety ${nwcKeyStatus.safetyNumber}) — Blocked payment to unverified key. Verify peer first via /verifypeer (or pass --allow-unverified-pay).${C.reset}`,
            );
            return;
          }
          logLine(
            `${C.alert}⚠ UNVERIFIED KEY override active (--allow-unverified-pay) · safety ${nwcKeyStatus.safetyNumber}${C.reset}`,
          );
        }
        if (block.meta?.rail !== "lightning") {
          logLine(
            `${C.alert}Block #${block.height} is on-chain — use /open ${block.height} or /qr ${block.height}.${C.reset}`,
          );
          return;
        }
        const lnCheck = validateLightningBlockAmount(block);
        if (!lnCheck.valid || !lnCheck.invoice) {
          logLine(
            `${C.alert}⚠ ${lnCheck.reason ?? "Invalid Lightning invoice"} — blocked.${C.reset}`,
          );
          return;
        }
        const expectedSats = getBlockExpectedSats(ledgerState, block);
        if (expectedSats === null) {
          logLine(`${C.alert}⚠ Invalid payment amount on block #${block.height}.${C.reset}`);
          return;
        }
        inModal = true;
        modalAborted = false;
        try {
          const activeNwc = await ensureNwcConfig();
          if (!activeNwc) {
            logLine(
              `${C.dim}No NWC wallet paired/unlocked — run /wallet connect <nostr+walletconnect://...> or /pay -> [4].${C.reset}`,
            );
            return;
          }
          if (expectedSats >= HIGH_VALUE_THRESHOLD_SATS) {
            const hv = await askModal(
              `${C.amber}⚠ High-value NWC pay (${formatSats(expectedSats)})${C.reset} — ${C.bold}Type YES to pay block #${block.height}: ${C.reset}`,
            );
            if (hv === null || !["y", "yes"].includes(hv.trim().toLowerCase())) {
              console.log(`${C.dim}Cancelled.${C.reset}`);
              return;
            }
          }
          const pSpin = startSpinner(`Paying block #${block.height} via NWC…`);
          try {
            const paid = await payNwcInvoice(activeNwc, lnCheck.invoice, {
              amountMsats: lnCheck.invoiceSats === null ? expectedSats * 1000 : undefined,
              proxyUrl: resolvedProxy,
            });
            pSpin.stop();
            console.log(
              `${C.green}✓ Paid block #${block.height} via NWC (preimage ${paid.preimage.slice(0, 14)}…)${C.reset}`,
            );
            nwcBalanceSats = null;
            await sendEnvelope("settle", "paid via NWC", {
              target: block.height,
              settledVia: "nwc",
              preimageHash: paid.preimageHash,
              paidSats: expectedSats,
            });
          } catch (err) {
            pSpin.stop();
            console.log(
              `${C.alert}✗ NWC payment failed: ${err instanceof Error ? err.message : String(err)}${C.reset}`,
            );
          }
        } finally {
          modalPromptResolve = null;
          flushModalLogs();
        }
        return;
      }
      if (cryptoCmd.type === "open_uri") {
        const block = findPayBlock(cryptoCmd.height);
        if (!block) {
          logLine(`${C.dim}No payment or split block found.${C.reset}`);
          return;
        }
        if (block.keyCompromised) {
          logLine(`${C.alert}⚠ Key mismatch / forged sig — blocked for safety.${C.reset}`);
          return;
        }
        const openKeyStatus = getBlockTargetKeyStatus(ledgerState, block, identity.pubFp);
        if (openKeyStatus.required && !openKeyStatus.verified) {
          if (!allowUnverifiedPay) {
            logLine(
              `${C.alert}⚠ UNVERIFIED KEY (safety ${openKeyStatus.safetyNumber}) — Blocked payment to unverified key. Verify peer first via /verifypeer (or pass --allow-unverified-pay).${C.reset}`,
            );
            return;
          }
          logLine(
            `${C.alert}⚠ UNVERIFIED KEY override active (--allow-unverified-pay) · safety ${openKeyStatus.safetyNumber}${C.reset}`,
          );
        }
        const uri = getBlockWalletUri(ledgerState, block, {
          requireVerified: true,
          myPubFp: identity.pubFp,
          allowUnverified: allowUnverifiedPay,
        });
        if (!uri) {
          logLine(`${C.dim}Waiting for recipient to sign a /wallet bc1 address first.${C.reset}`);
          return;
        }
        const launched = await openDesktopWalletUri(uri);
        if (launched.ok) {
          logLine(
            `${C.green}✓ Launched desktop wallet for block #${block.height} (${launched.command}).${C.reset}`,
          );
        } else {
          logLine(`${C.alert}✗ Could not launch desktop wallet: ${launched.error}${C.reset}`);
          logLine(`${C.dim}${uri}${C.reset}`);
        }
        return;
      }
      if (cryptoCmd.type === "qr") {
        const block = findPayBlock(cryptoCmd.height);
        if (!block) {
          logLine(`${C.dim}No payment or split block found — send one with /pay first.${C.reset}`);
          return;
        }
        if (block.keyCompromised) {
          logLine(`${C.alert}⚠ Key mismatch / forged sig — QR blocked for safety.${C.reset}`);
          return;
        }
        const qrKeyStatus = getBlockTargetKeyStatus(ledgerState, block, identity.pubFp);
        if (qrKeyStatus.required && !qrKeyStatus.verified) {
          if (!allowUnverifiedPay) {
            logLine(
              `${C.alert}⚠ UNVERIFIED KEY (safety ${qrKeyStatus.safetyNumber}) — Blocked payment to unverified key. Verify peer first via /verifypeer (or pass --allow-unverified-pay).${C.reset}`,
            );
            return;
          }
          logLine(
            `${C.alert}⚠ UNVERIFIED KEY override active (--allow-unverified-pay) · safety ${qrKeyStatus.safetyNumber}${C.reset}`,
          );
        }
        const uri = getBlockWalletUri(ledgerState, block, {
          requireVerified: true,
          myPubFp: identity.pubFp,
          allowUnverified: allowUnverifiedPay,
        });
        if (!uri) {
          const resolved = resolveTargetAddressForBlock(ledgerState, block);
          logLine(
            resolved.rawAddressInvalid
              ? `${C.alert}⚠ Invalid/non-mainnet address blocked (${resolved.invalidReason})${C.reset}`
              : `${C.dim}Waiting for recipient to sign a /wallet bc1 address first.${C.reset}`,
          );
          return;
        }
        const resolved = resolveTargetAddressForBlock(ledgerState, block);
        const sats = getBlockExpectedSats(ledgerState, block);
        logLine(
          `\n${C.btcOrange}₿${C.reset} ${C.btcOrange}Payment QR · block #${block.height}${C.reset}${sats ? ` (${formatSats(sats)})` : ""}`,
        );
        if (resolved.address) {
          logLine(`  ${C.dim}addr:${C.reset} ${formatAddressEdgesAnsi(resolved.address, C)}`);
        }
        logLine(`\n${renderAnsiQr(uri)}\n${C.dim}${uri}${C.reset}\n`);
        return;
      }
      if (cryptoCmd.type === "verifytx") {
        let block = findPayBlock(cryptoCmd.height);
        if (cryptoCmd.height === null && block && block.meta?.rail === "lightning") {
          for (let i = ledgerState.payOrder.length - 1; i >= 0; i--) {
            const candidate = ledgerState.payBlocks.get(ledgerState.payOrder[i]);
            if (candidate && candidate.meta?.rail !== "lightning") {
              block = candidate;
              break;
            }
          }
        }
        if (!block) {
          logLine(`${C.dim}No on-chain payment or split block found to verify.${C.reset}`);
          return;
        }
        if (block.keyCompromised) {
          logLine(`${C.alert}⚠ Key mismatch / forged sig — verification blocked.${C.reset}`);
          return;
        }
        const firstClaim = ledgerState.txIdFirstClaim.get(cryptoCmd.txid);
        if (
          firstClaim &&
          (firstClaim.target !== block.height || firstClaim.actor !== identity.pubFp)
        ) {
          logLine(
            `${C.alert}⚠ TxID already claimed on another payment block (replay blocked)${C.reset}`,
          );
          return;
        }
        const resolved = resolveTargetAddressForBlock(ledgerState, block);
        const minSats = getBlockExpectedSats(ledgerState, block);
        if (!resolved.address || !minSats) {
          logLine(
            `${C.alert}Cannot verify: block #${block.height} has no valid mainnet bc1 address yet.${C.reset}`,
          );
          return;
        }
        const btcRpcUrl = process.env.OPENBIT_BTC_RPC_URL?.trim() || "";
        const btcRpcAuth = process.env.OPENBIT_BTC_RPC_AUTH?.trim() || "";
        const txFetcher = btcRpcUrl && isLoopbackEndpoint(btcRpcUrl) ? fetch : transport.fetcher;
        const sourceLabel = btcRpcUrl
          ? "Bitcoin Core RPC"
          : resolvedElectrumUrl
            ? "Electrum + Esplora quorum"
            : "multi-source Esplora mirrors";
        const txSpin = startSpinner(
          `Verifying txid against ${sourceLabel} (min ${formatSats(minSats)}, min ${minConfirmations} conf)…`,
        );
        const prevLocal = ledgerState.localVerifications?.get(`${block.height}:${cryptoCmd.txid}`);
        const res = await verifyTxOnMempool(
          {
            txid: cryptoCmd.txid,
            address: resolved.address,
            minSats,
            minConfirmations,
            previouslyConfirmed: Boolean(prevLocal?.verifiedOnChain),
            btcRpcUrl,
            btcRpcAuth,
            electrumUrl: resolvedElectrumUrl,
            esploraMirrors: resolvedEsploraMirrors,
            hasProxy: Boolean(resolvedProxy),
            allowDirect: effectiveAllowDirect || torResolution.directFallback,
            requireTor: true,
            proxyUrl: resolvedProxy,
            blockHash: cryptoCmd.blockHash ?? "",
          },
          txFetcher,
        );
        txSpin.stop();

        if (res.state === SETTLEMENT_STATES.REORGED) {
          recordLocalSettlementVerification(ledgerState, {
            target: block.height,
            actor: identity.pubFp,
            verification: res,
          });
          logLine(
            `${C.alert}⚠ REORGED:${C.reset} ${sanitizeTerminalText(res.error ?? "Previously confirmed tx missing on Bitcoin Core node")}`,
          );
          return;
        }
        if (!res.ok || !res.found) {
          logLine(
            `${C.alert}✗ ${sanitizeTerminalText(res.error ?? "Transaction not found")}${C.reset}`,
          );
          return;
        }
        if (!res.exactMatch) {
          logLine(
            `${C.alert}✗ Tx paid ${formatSats(res.paidSats)} to ${shortBtcAddress(resolved.address)}, expected at least ${formatSats(minSats)}${C.reset}`,
          );
          return;
        }
        recordLocalSettlementVerification(ledgerState, {
          target: block.height,
          actor: identity.pubFp,
          verification: res,
        });
        if (!res.confirmed) {
          logLine(
            `${C.amber}⏳ ${res.state}: ${formatSats(res.paidSats)} seen in mempool (${res.confirmations}/${res.minConfirmations} conf via ${res.verificationSource}) — waiting for confirmation before settling.${C.reset}`,
          );
          return;
        }
        logLine(
          `${C.green}✓ ${res.state}:${C.reset} addr received ${formatSats(res.paidSats)} (${res.confirmations} conf via ${res.verificationSource} · claimant self-reported)`,
        );
        await sendEnvelope("settle", `settled (${res.state})`, {
          target: block.height,
          txid: res.txid,
          paidSats: res.paidSats,
          confirmations: res.confirmations,
          state: res.state,
          verificationSource: res.verificationSource,
        });
        return;
      }
      if (cryptoCmd.type === "settle") {
        let block = findPayBlock(cryptoCmd.height);
        if (cryptoCmd.height === null && block && block.meta?.rail !== "lightning") {
          for (let i = ledgerState.payOrder.length - 1; i >= 0; i--) {
            const candidate = ledgerState.payBlocks.get(ledgerState.payOrder[i]);
            if (candidate && candidate.meta?.rail === "lightning") {
              block = candidate;
              break;
            }
          }
        }
        if (!block) {
          logLine(`${C.dim}No payment or split block found to settle.${C.reset}`);
          return;
        }
        if (block.keyCompromised) {
          logLine(`${C.alert}⚠ Key mismatch / forged sig — settlement blocked.${C.reset}`);
          return;
        }
        const expectedSats = getBlockExpectedSats(ledgerState, block);
        if (expectedSats !== null && block.meta?.rail !== "lightning") {
          logLine(
            `${C.alert}On-chain BTC payments require Mempool verification — use /verifytx ${block.height} <txid>${C.reset}`,
          );
          return;
        }
        await sendEnvelope("settle", "settled", { target: block.height });
        return;
      }
    }

    if (text === "/poll" || text.startsWith("/poll ")) {
      const parts = text
        .slice(6)
        .split("|")
        .map((s) => s.trim())
        .filter(Boolean);
      if (parts.length >= 3) {
        await sendEnvelope("poll", parts[0], { options: parts.slice(1, 6) });
      } else {
        logLine(`${C.dim}usage: /poll <question> | <opt1> | <opt2>${C.reset}`);
      }
      return;
    }
    if (text === "/revoke" || text.startsWith("/revoke ")) {
      const selector = text.slice(7).trim();
      const otherPeers = Array.from(ledgerState.peers.values())
        .filter((p) => p.pubFp !== identity.pubFp)
        .sort((a, b) => a.pubFp.localeCompare(b.pubFp));
      if (!selector) {
        logLine(`${C.dim}usage: /revoke <#N|@alias|64-hex-pubFp>${C.reset}`);
        return;
      }
      let targetPeer = null;
      if (/^#?\d+$/.test(selector)) {
        const idx = Number(selector.replace(/^#/, "")) - 1;
        if (idx >= 0 && idx < otherPeers.length) targetPeer = otherPeers[idx];
      } else if (/^[0-9a-f]{64}$/i.test(selector)) {
        targetPeer = { alias: "peer", pubFp: selector.toLowerCase() };
      } else {
        const name = selector.replace(/^@/, "").toLowerCase();
        const matches = otherPeers.filter((p) => p.alias.toLowerCase() === name);
        if (matches.length > 1) {
          logLine(
            `${C.alert}✗ Multiple keys use @${sanitizeTerminalText(name)} — revoke by #N or full 64-hex pubFp.${C.reset}`,
          );
          return;
        }
        targetPeer = matches[0] ?? null;
      }
      if (!targetPeer) {
        logLine(`${C.alert}✗ Peer not found. Run /verifypeer to list peer #s.${C.reset}`);
        return;
      }
      revokePeerFingerprint(ledgerState, targetPeer.pubFp);
      if (identity.durable) {
        saveDurableVerifiedPeers(ledgerState.verifiedPeers);
      }
      logLine(
        `${C.amber}⚠ Revoked @${sanitizeTerminalText(targetPeer.alias)} (#${targetPeer.pubFp.slice(0, 8)}) — rotating epoch key via PCS…${C.reset}`,
      );
      await performRekey({ mode: "pcs", reason: "revoke" });
      return;
    }
    if (text === "/rekey" || text.startsWith("/rekey ")) {
      const rest = text.slice(6).trim();
      if (rest.toLowerCase().startsWith("auto")) {
        const arg = rest.slice(4).trim().toLowerCase();
        if (!arg) {
          logLine(
            autoRekeyEveryVal > 0
              ? `${C.green}Auto-rekey interval:${C.reset} every ${autoRekeyEveryVal} message(s)`
              : `${C.amber}Auto-rekey interval:${C.reset} off`,
          );
          return;
        }
        if (arg === "off" || arg === "0" || arg === "none") {
          autoRekeyEveryVal = 0;
          logLine(`${C.amber}✓ Automatic /rekey disabled${C.reset}`);
          return;
        }
        const n = Number(arg);
        if (!Number.isInteger(n) || n < 1 || n > 1000) {
          logLine(`${C.alert}usage: /rekey [pcs|psk|auto <1..1000|off>]${C.reset}`);
          return;
        }
        autoRekeyEveryVal = n;
        logLine(`${C.green}✓ Auto-rekey interval set → every ${n} message(s)${C.reset}`);
        return;
      }
      const modeArg = rest.toLowerCase();
      if (modeArg === "psk") {
        await performRekey({ mode: "psk", reason: "manual" });
      } else {
        await performRekey({ mode: "pcs", reason: "manual" });
      }
      return;
    }
    if (text === "/verify") {
      await pullOnce();
      const dagState = dagLedger.getOrderedState();
      const missingSuffix =
        dagState.missingParents.length > 0
          ? ` · ${dagState.missingParents.length} missing parent(s)`
          : "";
      if (isNostrMesh) {
        if (forgedSigCount > 0) {
          logLine(
            `${C.alert}⚠ ${forgedSigCount} block(s) failed ECDSA signature verification${C.reset}`,
          );
        } else {
          logLine(
            `${C.green}✓ mesh verified · ${localVerifiedCount} block(s) AES-GCM + ECDSA checked · ${dagState.tips.length} DAG tip(s)${missingSuffix} across ${transport.mesh.relays.length} Nostr relays${C.reset}`,
          );
        }
        return;
      }
      const { data } = await transport.rpc("verify_chain", { p_code_hash: bundle.fingerprint });
      const res = data?.[0];
      if (localBrokenAt !== null) {
        logLine(`${C.alert}⚠ local prev_hash mismatch at block #${localBrokenAt}${C.reset}`);
      } else if (forgedSigCount > 0) {
        logLine(
          `${C.alert}⚠ ${forgedSigCount} block(s) failed ECDSA signature verification${C.reset}`,
        );
      } else if (res?.valid) {
        logLine(
          `${C.green}✓ chain intact · ${res.blocks} block(s) server-verified · ${localVerifiedCount} local prev_hash + ECDSA checked (${dagState.tips.length} DAG tip(s)${missingSuffix})${C.reset}`,
        );
      } else {
        logLine(`${C.alert}⚠ broken at block ${res?.broken_at}${C.reset}`);
      }
      return;
    }

    await sendEnvelope("msg", text);
  }

  async function drainLines() {
    if (lineProcessing) return;
    lineProcessing = true;
    try {
      while (pendingLines.length > 0) {
        const nextLine = pendingLines.shift();
        try {
          await handleLine(nextLine);
        } catch (err) {
          logLine(`${C.alert}error: ${err instanceof Error ? err.message : String(err)}${C.reset}`);
        }
      }
    } finally {
      lineProcessing = false;
      if (!rlClosed && !inModal) rl.prompt();
    }
  }

  rl.on("line", (line) => {
    if (modalPromptResolve) {
      const res = modalPromptResolve;
      modalPromptResolve = null;
      res(line);
      return;
    }
    pendingLines.push(line);
    void drainLines();
  });
}

const CLI_CONFIG_DIR =
  process.env.OPENBIT_CONFIG_DIR?.trim() || path.join(os.homedir(), ".openbit");
const CLI_CONFIG_FILE = path.join(CLI_CONFIG_DIR, "config.json");
const DURABLE_ID_FILE = path.join(CLI_CONFIG_DIR, "identity.enc");
const DURABLE_ID_KEY_FILE = path.join(CLI_CONFIG_DIR, "identity.key");
const DURABLE_VERIFIED_PEERS_FILE = path.join(CLI_CONFIG_DIR, "verified_peers.json");

function loadDurableVerifiedPeers() {
  try {
    if (!fs.existsSync(DURABLE_VERIFIED_PEERS_FILE)) return [];
    const parsed = JSON.parse(fs.readFileSync(DURABLE_VERIFIED_PEERS_FILE, "utf8"));
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((fp) =>
        String(fp ?? "")
          .trim()
          .toLowerCase(),
      )
      .filter((fp) => /^[0-9a-f]{64}$/.test(fp));
  } catch {
    return [];
  }
}

function saveDurableVerifiedPeers(set) {
  fs.mkdirSync(CLI_CONFIG_DIR, { recursive: true, mode: 0o700 });
  const list = Array.from(set ?? []).filter((fp) => /^[0-9a-f]{64}$/.test(fp));
  const tmp = `${DURABLE_VERIFIED_PEERS_FILE}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(list, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DURABLE_VERIFIED_PEERS_FILE);
  try {
    fs.chmodSync(DURABLE_VERIFIED_PEERS_FILE, 0o600);
  } catch {
    /* ignore */
  }
}

function clearDurableVerifiedPeers() {
  if (fs.existsSync(DURABLE_VERIFIED_PEERS_FILE)) fs.unlinkSync(DURABLE_VERIFIED_PEERS_FILE);
}

async function loadOrCreateDurableIdentity() {
  fs.mkdirSync(CLI_CONFIG_DIR, { recursive: true, mode: 0o700 });
  if (fs.existsSync(DURABLE_ID_FILE) && fs.existsSync(DURABLE_ID_KEY_FILE)) {
    try {
      const keyHex = fs.readFileSync(DURABLE_ID_KEY_FILE, "utf8").trim();
      const encRecord = JSON.parse(fs.readFileSync(DURABLE_ID_FILE, "utf8"));
      const plain = await decryptLocalSecret(encRecord, keyHex);
      if (plain) {
        return await importDurableIdentity(JSON.parse(plain));
      }
    } catch {
      /* regenerate if corrupt */
    }
  }
  const id = await createIdentity({ exportable: true, durable: true });
  const exported = await exportDurableIdentity(id);
  const keyHex = toHex(webcrypto.getRandomValues(new Uint8Array(32)));
  const sealed = await encryptLocalSecret(JSON.stringify(exported), keyHex);
  fs.writeFileSync(DURABLE_ID_KEY_FILE, keyHex, { mode: 0o600 });
  fs.writeFileSync(DURABLE_ID_FILE, JSON.stringify(sealed), { mode: 0o600 });
  try {
    fs.chmodSync(DURABLE_ID_KEY_FILE, 0o600);
    fs.chmodSync(DURABLE_ID_FILE, 0o600);
  } catch {
    /* ignore */
  }
  return id;
}

function clearDurableIdentity() {
  if (fs.existsSync(DURABLE_ID_FILE)) fs.unlinkSync(DURABLE_ID_FILE);
  if (fs.existsSync(DURABLE_ID_KEY_FILE)) fs.unlinkSync(DURABLE_ID_KEY_FILE);
}

function loadCliConfig() {
  try {
    if (!fs.existsSync(CLI_CONFIG_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(CLI_CONFIG_FILE, "utf8"));
    if (!parsed || typeof parsed !== "object") return {};
    if (typeof parsed.relayUrl === "string" && parsed.relayUrl.trim()) {
      try {
        parsed.relayUrl = validateRelayEndpointUrl(parsed.relayUrl, { hasProxy: true });
      } catch {
        parsed.relayUrl = "";
      }
    } else {
      parsed.relayUrl = "";
    }
    return parsed;
  } catch {
    return {};
  }
}

function saveCliConfig(cfg) {
  fs.mkdirSync(CLI_CONFIG_DIR, { recursive: true, mode: 0o700 });
  const tmp = `${CLI_CONFIG_FILE}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, CLI_CONFIG_FILE);
  try {
    fs.chmodSync(CLI_CONFIG_FILE, 0o600);
  } catch {
    /* ignore */
  }
}

function ask(rl, question) {
  return new Promise((resolve) => {
    let settled = false;
    const onClose = () => {
      if (!settled) {
        settled = true;
        resolve("");
      }
    };
    rl.once("close", onClose);
    rl.question(question, (answer) => {
      if (!settled) {
        settled = true;
        rl.off("close", onClose);
        resolve(answer);
      }
    });
  });
}

async function runSetupWizard() {
  console.log(renderBrandHeader());
  const prev = loadCliConfig();
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  console.log(
    `${C.green}${C.bold}openbit quick setup${C.reset} ${C.dim}(passcodes & room names are NEVER saved)${C.reset}\n`,
  );

  let relayUrl = prev.relayUrl || "";
  const relayPromptHint = relayUrl
    ? `(Enter = keep ${relayUrl}, "auto" = automatic, or paste https://...)`
    : `(Enter = automatic, or paste https://... / http://...onion:8787)`;

  while (true) {
    const relayInput = await ask(
      rl,
      `${C.bold}Server / Relay URL${C.reset} ${C.dim}${relayPromptHint}${C.reset}: `,
    );
    const trimmedRelay = relayInput.trim();
    if (!trimmedRelay) {
      break;
    }
    if (/^(n|no|none|auto|clear|reset)$/i.test(trimmedRelay)) {
      relayUrl = "";
      break;
    }
    try {
      relayUrl = validateRelayEndpointUrl(trimmedRelay, { hasProxy: true });
      break;
    } catch (err) {
      console.log(
        `${C.alert}✗ ${err instanceof Error ? err.message : "Invalid relay URL"}${C.reset}`,
      );
    }
  }

  let proxyUrl = "";
  let torMode = "auto";
  let preferTor = false;
  while (true) {
    const torInput = await ask(
      rl,
      `${C.bold}Use Tor privacy by default?${C.reset} ${C.dim}[Y/n, "always" = fail-closed, or custom host:port]${C.reset}: `,
    );
    const torClean = torInput.trim();
    if (!torClean || /^y(es)?$/i.test(torClean)) {
      proxyUrl = "";
      torMode = "auto";
      preferTor = false;
      break;
    }
    if (/^always$/i.test(torClean)) {
      proxyUrl = "";
      torMode = "auto";
      preferTor = true;
      break;
    }
    if (/^n(o)?$/i.test(torClean) || /^direct$/i.test(torClean)) {
      proxyUrl = "";
      torMode = "direct";
      preferTor = false;
      break;
    }
    try {
      const candidate = torClean.includes("://") ? torClean : `socks5h://${torClean}`;
      parseProxyUrl(candidate);
      proxyUrl = candidate;
      torMode = "auto";
      break;
    } catch (err) {
      console.log(
        `${C.alert}✗ ${err instanceof Error ? err.message : "Invalid SOCKS5 proxy"}${C.reset}`,
      );
    }
  }
  rl.close();

  saveCliConfig({ relayUrl, proxyUrl, preferTor, torMode });
  console.log(`\n${C.green}✓ Saved settings to ${CLI_CONFIG_FILE}.${C.reset}\n`);
}

function printTargetBanner(target) {
  if (target.fromDial) {
    console.log(
      `${C.green}Dial #${target.fromDial}${C.reset} → ${C.bold}${target.phrase}${C.reset}`,
    );
  } else if (target.generated) {
    console.log(
      `${C.green}Random room secret (256-bit)${C.reset} → ${C.bold}${target.phrase}${C.reset}`,
    );
    if (target.inviteUri) {
      console.log(
        `${C.green}Invite (v4-invite)${C.reset} → ${C.bold}${target.inviteUri}${C.reset}`,
      );
    }
    console.log(
      `${C.dim}Share this invite/room secret locally/out-of-band with peers so they can join this room.${C.reset}`,
    );
  } else if (target.isV4Invite) {
    console.log(
      `${C.green}Self-certifying v4-invite${C.reset} → ${C.bold}#${target.label}${C.reset}`,
    );
  }
}

async function interactiveWizard() {
  loadEnv();
  console.log(renderBrandHeader());
  let raw = "";
  if (!process.stdin.isTTY) {
    process.stdout.write(
      `${C.bold}Room number or phrase${C.reset} ${C.dim}(press Enter for a random room)${C.reset}: `,
    );
    raw = (await readPipedLine()) ?? "";
  } else {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    raw = await ask(
      rl,
      `${C.bold}Room number or phrase${C.reset} ${C.dim}(press Enter for a random room)${C.reset}: `,
    );
    rl.close();
  }

  const salt = process.env.OPENBIT_VOICE_SALT ?? process.env.BITCHAIN_VOICE_SALT ?? "";
  const target = await resolveTarget(raw, salt);
  printTargetBanner(target);
  await startTerminalChat(target.phrase, {
    label: target.label,
    kdfSalt: target.kdfSalt ?? "",
    inviteUri: target.inviteUri ?? "",
  });
}

async function main() {
  loadEnv();
  const rawArgs = process.argv.slice(2);
  const salt = process.env.OPENBIT_VOICE_SALT ?? process.env.BITCHAIN_VOICE_SALT ?? "";

  if (rawArgs.length === 0) {
    await interactiveWizard();
    return;
  }

  const first = rawArgs[0];
  if (first === "setup") {
    await runSetupWizard();
    return;
  }
  if (first === "tor") {
    const sub = (rawArgs[1] ?? "status").toLowerCase();
    const cfg = loadCliConfig();
    if (sub === "off" || sub === "direct") {
      saveCliConfig({ ...cfg, torMode: "direct", preferTor: false });
      console.log(`${C.amber}⚠ Tor Kill Switch set to OFF (Direct mode by default).${C.reset}`);
      return;
    }
    if (sub === "on" || sub === "auto") {
      saveCliConfig({ ...cfg, torMode: "auto", preferTor: true });
      console.log(`${C.green}✓ Tor privacy enabled by default.${C.reset}`);
      return;
    }
    if (sub === "reset") {
      resetTorData();
      console.log(
        `${C.amber}✓ Cleared cached Tor consensus (${CLI_CONFIG_DIR}/tor-data).${C.reset}`,
      );
      return;
    }
    const detected = await detectTorProxy();
    const localBin = findLocalTorBinary();
    const mode = cfg.torMode === "direct" ? "direct (OFF)" : "tor-by-default (ON)";
    console.log(`${C.green}Tor mode:${C.reset} ${mode}`);
    console.log(
      `${C.dim}Running proxy:${C.reset} ${detected ?? "none"}  ·  ${C.dim}Local Tor binary:${C.reset} ${localBin ?? "not installed (prompts on first run)"}`,
    );
    return;
  }
  if (first === "help" || rawArgs.includes("--help") || rawArgs.includes("-h")) {
    console.log(`
${C.green}${C.bold}openbit${C.reset} — private encrypted terminal chat

${C.bold}Quick start:${C.reset}
  openbit                         Start a random room on Nostr Mesh via Tor (zero server)
  openbit 4829                    Create or join encrypted room #4829 via Tor
  openbit 4829 --direct           Disable Tor for this session (direct connection)
  openbit 4829 --tor              Require Tor strictly (fail-closed even if config=direct)
  openbit --tor-bridges <mode>    Use Tor bridges (obfs4|snowflake|custom|off)
  openbit --tor-bridge "<line>"   Add a custom Tor Bridge line (repeatable)
  openbit --onion-rendezvous      Host a Tor v3 .onion peer-to-peer rendezvous endpoint
  openbit --esplora <urls>        Comma-separated Esplora / Mempool mirrors for /verifytx
  openbit --electrum <url>        Optional Electrum server (ssl://host:50002) over Tor
  openbit --nostr-relays <urls>   Comma-separated wss:// / .onion Nostr relay pool
  openbit 4829 --relay <url>      Connect through your own server or .onion URL
  openbit 4829 --local            Use local embedded room server (offline single-PC)
  openbit 4829 --duress           Set an optional decoy passcode (fake room)
  openbit 4829 --ttl <5s..off>    Set auto-delete timer (default 300s)
  openbit tor [on|off|status]     Toggle default Tor kill switch or check status
  openbit setup                   Save default server or Tor preference
`);
    return;
  }

  // Extract flags: --tor / --direct / --duress / --decoy-pass / --proxy / --relay / --pin / --pass / --nick / --ttl / --rekey-every
  let pin = "";
  let decoyPin = "";
  let duress = false;
  let durableId = false;
  let minConfirmations = DEFAULT_MIN_CONFIRMATIONS;
  let nick = "";
  let relayUrl = "";
  let nostrRelays = null;
  let useSupabase = false;
  let useLocal = false;
  let proxyUrl = "";
  let explicitTor = false;
  let allowDirect = false;
  let allowLegacyV2 = false;
  let allowUnverifiedPay = false;
  let allowDeviceKeyWallet = false;
  let showInvalid = false;
  let defaultTtl = DEFAULT_MESSAGE_TTL_SEC;
  let autoRekeyEvery = DEFAULT_AUTO_REKEY_INTERVAL;
  let torBridgeMode = "";
  const torBridgeLines = [];
  let torPtBin = "";
  let onionRendezvous = false;
  let esploraMirrors = null;
  let electrumUrl = "";
  const words = [];

  for (let i = 0; i < rawArgs.length; i++) {
    const a = rawArgs[i];
    if (
      a === "-c" ||
      a === "--chat" ||
      (i === 0 && (a === "chat" || a === "start" || a === "dial"))
    ) {
      continue;
    } else if (a === "--tor") {
      explicitTor = true;
    } else if (a === "--direct") {
      allowDirect = true;
    } else if (a === "--tor-bridges" && rawArgs[i + 1]) {
      torBridgeMode = rawArgs[++i].trim().toLowerCase();
    } else if (a === "--tor-bridge" && rawArgs[i + 1]) {
      torBridgeLines.push(rawArgs[++i]);
    } else if (a === "--tor-pt-bin" && rawArgs[i + 1]) {
      torPtBin = rawArgs[++i];
    } else if (a === "--onion-rendezvous") {
      onionRendezvous = true;
    } else if (a === "--esplora" && rawArgs[i + 1]) {
      esploraMirrors = rawArgs[++i]
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (a === "--electrum" && rawArgs[i + 1]) {
      electrumUrl = rawArgs[++i];
    } else if (a === "--allow-legacy-v2") {
      allowLegacyV2 = true;
    } else if (a === "--allow-unverified-pay") {
      allowUnverifiedPay = true;
    } else if (a === "--allow-device-key-wallet") {
      allowDeviceKeyWallet = true;
    } else if (a === "--show-invalid") {
      showInvalid = true;
    } else if (a === "--duress") {
      duress = true;
    } else if (a === "--durable-id") {
      durableId = true;
    } else if (a === "--min-conf" && rawArgs[i + 1]) {
      const n = Number(rawArgs[++i]);
      if (Number.isInteger(n) && n >= 1 && n <= 100) minConfirmations = n;
    } else if (a === "--decoy-pass" && rawArgs[i + 1]) {
      decoyPin = rawArgs[++i];
      duress = true;
    } else if (a === "--proxy" && rawArgs[i + 1]) {
      proxyUrl = rawArgs[++i];
    } else if (a === "--relay" && rawArgs[i + 1]) {
      relayUrl = rawArgs[++i];
    } else if (a === "--nostr-relays" && rawArgs[i + 1]) {
      nostrRelays = rawArgs[++i];
    } else if (a === "--supabase") {
      useSupabase = true;
    } else if (a === "--local") {
      useLocal = true;
    } else if ((a === "--pin" || a === "--pass") && rawArgs[i + 1]) {
      pin = rawArgs[++i];
    } else if (a === "--nick" && rawArgs[i + 1]) {
      nick = rawArgs[++i];
    } else if (a === "--ttl" && rawArgs[i + 1]) {
      const parsedTtl = parseTtlInput(rawArgs[++i]);
      if (!parsedTtl.invalid) defaultTtl = parsedTtl.ttl;
    } else if (a === "--rekey-every" && rawArgs[i + 1]) {
      const rawN = rawArgs[++i].trim().toLowerCase();
      if (rawN === "off" || rawN === "0") autoRekeyEvery = 0;
      else if (/^\d+$/.test(rawN) && Number(rawN) >= 1 && Number(rawN) <= 1000) {
        autoRekeyEvery = Number(rawN);
      }
    } else {
      words.push(a);
    }
  }

  const target = await resolveTarget(words.join(" "), salt);
  printTargetBanner(target);

  await startTerminalChat(target.phrase, {
    pin,
    decoyPin,
    kdfSalt: target.kdfSalt ?? "",
    inviteUri: target.inviteUri ?? "",
    duress,
    durableId,
    minConfirmations,
    nick,
    label: target.label,
    relayUrl,
    nostrRelays,
    useSupabase,
    useLocal,
    proxyUrl,
    explicitTor,
    allowDirect,
    allowLegacyV2,
    allowUnverifiedPay,
    allowDeviceKeyWallet,
    showInvalid,
    defaultTtl,
    autoRekeyEvery,
    torBridgeMode,
    torBridgeLines,
    torPtBin,
    onionRendezvous,
    esploraMirrors,
    electrumUrl,
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
