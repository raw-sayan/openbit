/**
 * Nostr Wallet Connect (NIP-47) + Audited secp256k1/BIP-340 (@noble/curves)
 * + NIP-44 v2 (with explicit NIP-04 fallback) + Tor-aware `ws` WebSocket
 * + Encrypted Local Vault (~/.openbit/wallet.enc).
 */

import { spawn } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
  webcrypto,
} from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { chacha20 } from "@noble/ciphers/chacha.js";
import { schnorr } from "@noble/curves/secp256k1.js";
import { expand as hkdfExpand, extract as hkdfExtract } from "@noble/hashes/hkdf.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { WebSocket } from "ws";
import {
  b64,
  decryptLocalSecret,
  deriveArgon2id,
  encryptLocalSecret,
  generateKdfSaltHex,
  sha256Hex,
  unb64,
} from "./crypto.mjs";
import { parseLightningInvoice } from "./terminal-pay.mjs";
import { isOnionEndpoint, openSocks5Socket, parseProxyUrl } from "./transport.mjs";

const subtle = webcrypto.subtle;
const enc = new TextEncoder();

const HEX64_RE = /^[0-9a-f]{64}$/i;
export const MIN_WALLET_PASSPHRASE_LEN = 10;
export const MAX_WALLET_PASSPHRASE_LEN = 128;
const COMMON_WEAK_WALLET_PASSPHRASES = new Set([
  "password123",
  "password1234",
  "password12345",
  "1234567890",
  "0123456789",
  "0987654321",
  "9876543210",
  "qwerty1234",
  "qwerty12345",
  "qwertyuiop",
  "letmein123",
  "openbit123",
  "bitcoin123",
  "lightning123",
  "passphrase",
  "changeme123",
  "admin12345",
  "iloveyou12",
  "welcome123",
]);

export function validateWalletPassphrase(raw) {
  const clean = String(raw ?? "").replace(/^[\r\n]+|[\r\n]+$/g, "");
  if (clean.length < MIN_WALLET_PASSPHRASE_LEN || clean.length > MAX_WALLET_PASSPHRASE_LEN) {
    return {
      ok: false,
      reason: `Wallet passphrase must be ${MIN_WALLET_PASSPHRASE_LEN}–${MAX_WALLET_PASSPHRASE_LEN} characters.`,
    };
  }
  if (/^\d+$/.test(clean)) {
    return {
      ok: false,
      reason:
        "All-digit wallet PINs are rejected; use at least 10 characters including letters or symbols.",
    };
  }
  if (new Set(clean).size < 3) {
    return {
      ok: false,
      reason: "Wallet passphrase must contain at least 3 distinct characters.",
    };
  }
  const lower = clean.toLowerCase();
  const collapsed = lower.replace(/[\s\-_!?.]+/g, "");
  if (COMMON_WEAK_WALLET_PASSPHRASES.has(lower) || COMMON_WEAK_WALLET_PASSPHRASES.has(collapsed)) {
    return {
      ok: false,
      reason: "Trivially common wallet passphrase rejected; choose a unique passphrase.",
    };
  }
  return { ok: true, passphrase: clean };
}

function writeFileAtomic0600(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    /* ignore */
  }
  const tmpPath = `${filePath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  try {
    const fd = fs.openSync(tmpPath, "w", 0o600);
    try {
      fs.writeSync(fd, content, 0, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      /* ignore */
    }
    fs.renameSync(tmpPath, filePath);
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      /* ignore */
    }
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      /* ignore */
    }
    throw err;
  }
}
const HEX128_RE = /^[0-9a-f]{128}$/i;
const MAX_WS_MESSAGE_BYTES = 1024 * 1024; // 1 MiB strict max accumulated message size
const MAX_NWC_REPLAY_CACHE = 4096;

const seenNwcEventIds = new Set();

function recordSeenNwcEventId(id) {
  const clean = String(id ?? "").toLowerCase();
  if (!HEX64_RE.test(clean)) return false;
  if (seenNwcEventIds.has(clean)) return false;
  if (seenNwcEventIds.size >= MAX_NWC_REPLAY_CACHE) {
    const oldest = seenNwcEventIds.values().next().value;
    if (oldest) seenNwcEventIds.delete(oldest);
  }
  seenNwcEventIds.add(clean);
  return true;
}

export function taggedHash(tag, ...parts) {
  const tagDigest = createHash("sha256").update(tag, "utf8").digest();
  const h = createHash("sha256").update(tagDigest).update(tagDigest);
  for (const p of parts) {
    h.update(p);
  }
  return h.digest();
}

export function getPublicKeyHex(privHex) {
  if (typeof privHex !== "string" || !HEX64_RE.test(privHex)) {
    throw new Error("Expected 64-hex secp256k1 secret key");
  }
  const privBytes = Buffer.from(privHex, "hex");
  return Buffer.from(schnorr.getPublicKey(privBytes)).toString("hex");
}

export function signSchnorr(msg32, priv32, aux32 = randomBytes(32)) {
  const m = Buffer.from(msg32);
  const s = Buffer.from(priv32);
  const a = Buffer.from(aux32);
  if (m.length !== 32 || s.length !== 32 || a.length !== 32) {
    throw new Error("BIP-340 signSchnorr requires 32-byte message, secret, and aux");
  }
  return Buffer.from(schnorr.sign(m, s, a));
}

export function verifySchnorr(msg32, pubX32, sig64) {
  try {
    const m = Buffer.from(msg32);
    const px = Buffer.from(pubX32);
    const sig = Buffer.from(sig64);
    if (m.length !== 32 || px.length !== 32 || sig.length !== 64) return false;
    return schnorr.verify(sig, m, px);
  } catch {
    return false;
  }
}

export function computeEcdhX(privHex, theirPubHex) {
  if (!HEX64_RE.test(privHex) || !HEX64_RE.test(theirPubHex)) {
    throw new Error("Expected 64-hex keys for secp256k1 ECDH");
  }
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(Buffer.from(privHex, "hex"));
  return ecdh.computeSecret(Buffer.from(`02${theirPubHex.toLowerCase()}`, "hex"));
}

export function computeNip04SharedSecret(privHex, theirPubHex) {
  return computeEcdhX(privHex, theirPubHex);
}

/**
 * Legacy NIP-04 encryption (AES-256-CBC without MAC or padding).
 * Used ONLY as an explicit fallback when the wallet does not support NIP-44 v2.
 */
export function encryptNip04(plaintext, privHex, theirPubHex) {
  const shared = computeEcdhX(privHex, theirPubHex);
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", shared, iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  return `${ct.toString("base64")}?iv=${iv.toString("base64")}`;
}

export function decryptNip04(payload, privHex, theirPubHex) {
  const str = String(payload ?? "");
  const sep = str.indexOf("?iv=");
  if (sep === -1) throw new Error("Malformed NIP-04 ciphertext");
  const ctBuf = Buffer.from(str.slice(0, sep), "base64");
  const ivBuf = Buffer.from(str.slice(sep + 4), "base64");
  if (ivBuf.length !== 16) throw new Error("Invalid NIP-04 IV length");
  const shared = computeEcdhX(privHex, theirPubHex);
  const decipher = createDecipheriv("aes-256-cbc", shared, ivBuf);
  const plain = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  return plain.toString("utf8");
}

function calcNip44PaddedLen(unpaddedLen) {
  if (!Number.isInteger(unpaddedLen) || unpaddedLen < 1 || unpaddedLen > 65535) {
    throw new Error("NIP-44 plaintext length out of range (1..65535)");
  }
  if (unpaddedLen <= 32) return 32;
  const nextPower = 1 << (Math.floor(Math.log2(unpaddedLen - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

export function computeNip44ConversationKey(privHex, theirPubHex) {
  const sharedX = computeEcdhX(privHex, theirPubHex);
  return Buffer.from(hkdfExtract(nobleSha256, sharedX, enc.encode("nip44-v2")));
}

function deriveNip44MessageKeys(conversationKey, nonce32) {
  if (conversationKey.length !== 32 || nonce32.length !== 32) {
    throw new Error("Invalid NIP-44 key or nonce length");
  }
  const okm = Buffer.from(hkdfExpand(nobleSha256, conversationKey, nonce32, 76));
  return {
    chachaKey: okm.subarray(0, 32),
    chachaNonce: okm.subarray(32, 44),
    hmacKey: okm.subarray(44, 76),
  };
}

export function encryptNip44(plaintext, privHex, theirPubHex, nonceOverride = null) {
  const unpadded = Buffer.from(String(plaintext), "utf8");
  const paddedLen = calcNip44PaddedLen(unpadded.length);
  const padded = Buffer.alloc(2 + paddedLen);
  padded.writeUInt16BE(unpadded.length, 0);
  unpadded.copy(padded, 2);

  const nonce = nonceOverride ? Buffer.from(nonceOverride) : randomBytes(32);
  if (nonce.length !== 32) throw new Error("NIP-44 nonce must be 32 bytes");
  const convKey = computeNip44ConversationKey(privHex, theirPubHex);
  const { chachaKey, chachaNonce, hmacKey } = deriveNip44MessageKeys(convKey, nonce);

  const ciphertext = Buffer.from(chacha20(chachaKey, chachaNonce, padded));
  const mac = createHmac("sha256", hmacKey).update(nonce).update(ciphertext).digest();
  return Buffer.concat([Buffer.from([0x02]), nonce, ciphertext, mac]).toString("base64");
}

export function decryptNip44(payload, privHex, theirPubHex) {
  const str = String(payload ?? "");
  if (!str || str.startsWith("#")) {
    throw new Error("Unsupported NIP-44 payload version or format");
  }
  const raw = Buffer.from(str, "base64");
  if (raw.length < 99 || raw.length > 65603) {
    throw new Error("Invalid NIP-44 payload size");
  }
  if (raw[0] !== 0x02) {
    throw new Error(`Unsupported NIP-44 version ${raw[0]}`);
  }
  const nonce = raw.subarray(1, 33);
  const ciphertext = raw.subarray(33, raw.length - 32);
  const mac = raw.subarray(raw.length - 32);

  const convKey = computeNip44ConversationKey(privHex, theirPubHex);
  const { chachaKey, chachaNonce, hmacKey } = deriveNip44MessageKeys(convKey, nonce);
  const expectedMac = createHmac("sha256", hmacKey).update(nonce).update(ciphertext).digest();
  if (!timingSafeEqual(mac, expectedMac)) {
    throw new Error("NIP-44 MAC verification failed");
  }

  const padded = Buffer.from(chacha20(chachaKey, chachaNonce, ciphertext));
  if (padded.length < 34) throw new Error("Invalid NIP-44 padded plaintext");
  const unpaddedLen = padded.readUInt16BE(0);
  if (
    unpaddedLen < 1 ||
    unpaddedLen > 65535 ||
    padded.length !== 2 + calcNip44PaddedLen(unpaddedLen)
  ) {
    throw new Error("Invalid NIP-44 unpadded length");
  }
  return padded.subarray(2, 2 + unpaddedLen).toString("utf8");
}

export function signNostrEvent({ kind, content, tags = [], created_at }, privHex) {
  const pubkey = getPublicKeyHex(privHex);
  const ts = Number.isInteger(created_at) ? created_at : Math.floor(Date.now() / 1000);
  const serialized = JSON.stringify([0, pubkey, ts, kind, tags, String(content ?? "")]);
  const idBuf = createHash("sha256").update(serialized, "utf8").digest();
  const sigBuf = signSchnorr(idBuf, Buffer.from(privHex, "hex"), randomBytes(32));
  return {
    id: idBuf.toString("hex"),
    pubkey,
    created_at: ts,
    kind,
    tags,
    content: String(content ?? ""),
    sig: sigBuf.toString("hex"),
  };
}

export function verifyNostrEvent(event) {
  if (
    !event ||
    typeof event !== "object" ||
    !HEX64_RE.test(String(event.id ?? "")) ||
    !HEX64_RE.test(String(event.pubkey ?? "")) ||
    !HEX128_RE.test(String(event.sig ?? "")) ||
    !Number.isInteger(event.created_at) ||
    !Number.isInteger(event.kind) ||
    !Array.isArray(event.tags) ||
    typeof event.content !== "string"
  ) {
    return false;
  }
  const serialized = JSON.stringify([
    0,
    event.pubkey.toLowerCase(),
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  const expectedId = createHash("sha256").update(serialized, "utf8").digest();
  if (expectedId.toString("hex") !== event.id.toLowerCase()) return false;
  return verifySchnorr(expectedId, Buffer.from(event.pubkey, "hex"), Buffer.from(event.sig, "hex"));
}

function isAllowedNwcRelayUrl(rawRelay) {
  try {
    const u = new URL(rawRelay);
    if (u.protocol === "wss:") return Boolean(u.hostname);
    if (u.protocol === "ws:") {
      const h = u.hostname.toLowerCase();
      return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h.endsWith(".onion");
    }
    return false;
  } catch {
    return false;
  }
}

export function parseNwcUri(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("NWC pairing URI is required");
  if (!/^nostr\+walletconnect:\/\//i.test(trimmed)) {
    throw new Error("Expected nostr+walletconnect:// URI");
  }
  const afterScheme = trimmed.slice("nostr+walletconnect://".length);
  const qIdx = afterScheme.indexOf("?");
  if (qIdx === -1) throw new Error("NWC URI missing relay and secret query parameters");
  const rawPubkey = afterScheme.slice(0, qIdx).replace(/\/+$/, "");
  if (!HEX64_RE.test(rawPubkey)) {
    throw new Error("Invalid NWC wallet pubkey — expected 64-character hex");
  }
  const walletPubkey = rawPubkey.toLowerCase();
  const params = new URLSearchParams(afterScheme.slice(qIdx + 1));
  const relays = params
    .getAll("relay")
    .map((r) => r.trim())
    .filter(Boolean);
  if (relays.length === 0) throw new Error("NWC URI missing relay= parameter");
  for (const r of relays) {
    if (!isAllowedNwcRelayUrl(r)) {
      throw new Error(
        `Invalid NWC relay URL "${r}" — wss:// (or .onion / localhost ws://) required`,
      );
    }
  }
  const secret = (params.get("secret") ?? "").trim().toLowerCase();
  if (!HEX64_RE.test(secret)) {
    throw new Error("Invalid NWC secret — expected 64-character hex");
  }
  const clientPubkey = getPublicKeyHex(secret);
  const lud16Raw = params.get("lud16")?.trim() ?? "";
  const lud16 = lud16Raw ? lud16Raw.slice(0, 120) : null;
  const secretBytes = new Uint8Array(Buffer.from(secret, "hex"));

  return {
    uri: trimmed,
    walletPubkey,
    relay: relays[0],
    relays,
    secret,
    secretBytes,
    clientPubkey,
    lud16,
  };
}

export function wipeNwcConfig(config) {
  if (!config || typeof config !== "object") return;
  if (config.secretBytes instanceof Uint8Array) {
    config.secretBytes.fill(0);
  }
}

function createTorWsAgent(relayUrl, proxyUrl) {
  const url = new URL(relayUrl);
  const isWss = url.protocol === "wss:";
  const port = Number(url.port || (isWss ? 443 : 80));
  const proxy = parseProxyUrl(proxyUrl);
  if (!proxy) throw new Error("Invalid SOCKS5 proxy");

  const AgentCtor = isWss ? https.Agent : http.Agent;
  const agent = new AgentCtor();
  agent.createConnection = (_opts, cb) => {
    openSocks5Socket(proxy, url.hostname, port, isWss, { ioTimeoutMs: 20_000 })
      .then((sock) => {
        sock.resume();
        cb(null, sock);
      })
      .catch((err) => cb(err));
  };
  return agent;
}

async function openNwcSocket(relayUrl, proxyUrl = "") {
  if (isOnionEndpoint(relayUrl) && !proxyUrl) {
    throw new Error("Refusing .onion NWC relay without active Tor SOCKS5h proxy (fail-closed)");
  }
  const wsOpts = {
    maxPayload: MAX_WS_MESSAGE_BYTES,
    handshakeTimeout: 15_000,
    perMessageDeflate: false,
    ...(proxyUrl ? { agent: createTorWsAgent(relayUrl, proxyUrl) } : {}),
  };
  const ws = new WebSocket(relayUrl, wsOpts);
  const messageListeners = new Set();
  const closeListeners = new Set();

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try {
        ws.terminate();
      } catch {
        /* ignore */
      }
      reject(new Error("NWC relay connection timed out"));
    }, 15_000);
    ws.once("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.once("error", (err) => {
      clearTimeout(timer);
      reject(
        new Error(
          `Failed to connect to NWC relay ${relayUrl}: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    });
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;
    const text = typeof data === "string" ? data : Buffer.from(data).toString("utf8");
    if (Buffer.byteLength(text, "utf8") > MAX_WS_MESSAGE_BYTES) {
      ws.close(1009, "Message too big");
      return;
    }
    for (const fn of messageListeners) fn(text);
  });
  ws.on("close", () => {
    for (const fn of closeListeners) fn();
  });
  ws.on("error", (err) => {
    for (const fn of closeListeners) fn(err);
  });

  return {
    send(text) {
      ws.send(String(text));
    },
    onMessage(fn) {
      messageListeners.add(fn);
    },
    onClose(fn) {
      closeListeners.add(fn);
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
  };
}

export async function getNwcInfo(config, { proxyUrl = "", timeoutMs = 8_000 } = {}) {
  const ws = await openNwcSocket(config.relay, proxyUrl);
  const subId = `bci_${randomBytes(6).toString("hex")}`;

  return new Promise((resolve, reject) => {
    let settled = false;
    let info = { capabilities: [], encryption: ["nip04"] };
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      ws.close();
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => finish(null, info), timeoutMs);

    ws.onClose(() => finish(null, info));
    ws.onMessage((raw) => {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }
      if (!Array.isArray(msg)) return;
      if (msg[0] === "EOSE" && msg[1] === subId) {
        finish(null, info);
        return;
      }
      if (msg[0] === "EVENT" && msg[1] === subId && msg[2]) {
        const ev = msg[2];
        if (
          ev.kind === 13194 &&
          String(ev.pubkey ?? "").toLowerCase() === config.walletPubkey &&
          verifyNostrEvent(ev)
        ) {
          const capabilities = String(ev.content ?? "")
            .trim()
            .split(/\s+/)
            .filter(Boolean);
          const encTag = ev.tags.find((t) => Array.isArray(t) && t[0] === "encryption")?.[1];
          const encryption = encTag ? String(encTag).split(/\s+/).filter(Boolean) : ["nip04"];
          info = { capabilities, encryption };
          finish(null, info);
        }
      }
    });

    ws.send(
      JSON.stringify(["REQ", subId, { kinds: [13194], authors: [config.walletPubkey], limit: 1 }]),
    );
  });
}

export async function nwcRpc(
  config,
  { method, params = {}, proxyUrl = "", timeoutMs = 20_000, encryption = "auto" } = {},
) {
  let scheme = encryption;
  if (scheme === "auto") {
    try {
      const info = await getNwcInfo(config, { proxyUrl, timeoutMs: 2500 });
      scheme = info.encryption.includes("nip44_v2") ? "nip44_v2" : "nip04";
    } catch {
      scheme = "nip04";
    }
  }
  if (scheme !== "nip44_v2" && scheme !== "nip04") {
    throw new Error(`Unsupported NWC encryption scheme: ${scheme}`);
  }

  const ws = await openNwcSocket(config.relay, proxyUrl);
  const subId = `bc_${randomBytes(6).toString("hex")}`;
  const reqBody = JSON.stringify({ method, params });
  const encrypted =
    scheme === "nip44_v2"
      ? encryptNip44(reqBody, config.secret, config.walletPubkey)
      : encryptNip04(reqBody, config.secret, config.walletPubkey);
  const reqEvent = signNostrEvent(
    {
      kind: 23194,
      content: encrypted,
      tags: [
        ["p", config.walletPubkey],
        ["encryption", scheme],
      ],
    },
    config.secret,
  );

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      ws.close();
      if (err) reject(err);
      else resolve(val);
    };

    const timer = setTimeout(
      () => finish(new Error(`NWC ${method} timed out after ${Math.round(timeoutMs / 1000)}s`)),
      timeoutMs,
    );

    ws.onClose((err) => {
      finish(err instanceof Error ? err : new Error("NWC relay disconnected"));
    });

    ws.onMessage((raw) => {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg.length < 2) return;
      if (msg[0] === "OK" && msg[1] === reqEvent.id && msg[2] === false) {
        finish(new Error(`NWC relay rejected request: ${msg[3] ?? "rejected"}`));
        return;
      }
      if (msg[0] !== "EVENT" || msg[1] !== subId || !msg[2]) return;
      const ev = msg[2];
      const nowSec = Math.floor(Date.now() / 1000);
      if (
        ev.kind !== 23195 ||
        String(ev.pubkey ?? "").toLowerCase() !== config.walletPubkey ||
        !Number.isInteger(ev.created_at) ||
        ev.created_at < reqEvent.created_at - 30 ||
        ev.created_at > nowSec + 60 ||
        !verifyNostrEvent(ev)
      ) {
        return;
      }

      // Strict correlation: valid `e` tag matching reqEvent.id AND `p` tag matching clientPubkey are REQUIRED
      const eTags = ev.tags
        .filter((t) => Array.isArray(t) && t[0] === "e" && typeof t[1] === "string")
        .map((t) => t[1].toLowerCase());
      if (!eTags.includes(reqEvent.id)) return;

      const pTags = ev.tags
        .filter((t) => Array.isArray(t) && t[0] === "p" && typeof t[1] === "string")
        .map((t) => t[1].toLowerCase());
      if (pTags.length > 0 && !pTags.includes(config.clientPubkey)) return;

      // Anti-replay: reject duplicate NWC response event IDs
      if (!recordSeenNwcEventId(ev.id)) return;

      let reply;
      try {
        const isNip04 = ev.content.includes("?iv=");
        if (isNip04 && encryption === "nip44_v2") return;
        const plain = isNip04
          ? decryptNip04(ev.content, config.secret, config.walletPubkey)
          : decryptNip44(ev.content, config.secret, config.walletPubkey);
        reply = JSON.parse(plain);
      } catch {
        return;
      }
      if (!reply || typeof reply !== "object" || reply.result_type !== method) return;
      if (reply.error) {
        finish(new Error(reply.error.message || reply.error.code || "NWC wallet error"));
        return;
      }
      finish(null, { ...(reply.result ?? {}), encryptionUsed: scheme });
    });

    try {
      ws.send(
        JSON.stringify([
          "REQ",
          subId,
          {
            kinds: [23195],
            authors: [config.walletPubkey],
            "#p": [config.clientPubkey],
            "#e": [reqEvent.id],
            since: reqEvent.created_at - 30,
          },
        ]),
      );
      ws.send(JSON.stringify(["EVENT", reqEvent]));
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export async function getNwcBalance(config, { proxyUrl = "", encryption = "auto" } = {}) {
  const result = await nwcRpc(config, {
    method: "get_balance",
    params: {},
    proxyUrl,
    timeoutMs: 15_000,
    encryption,
  });
  const balanceMsats = Number(result?.balance ?? 0);
  if (!Number.isFinite(balanceMsats) || balanceMsats < 0) {
    throw new Error("Invalid balance returned by NWC wallet");
  }
  return {
    balanceMsats,
    balanceSats: Math.floor(balanceMsats / 1000),
    encryptionUsed: result.encryptionUsed,
  };
}

export async function verifyNwcPreimageHash(expectedPaymentHash, preimageHex) {
  const expected = String(expectedPaymentHash ?? "")
    .trim()
    .toLowerCase();
  if (!HEX64_RE.test(expected)) {
    throw new Error("BOLT-11 invoice missing required 32-byte payment_hash");
  }
  const preimage = String(preimageHex ?? "")
    .trim()
    .toLowerCase();
  if (!HEX64_RE.test(preimage)) {
    throw new Error("NWC wallet returned invalid payment preimage (expected 32-byte hex)");
  }
  const preimageHash = await sha256Hex(Buffer.from(preimage, "hex"));
  if (preimageHash !== expected) {
    throw new Error(
      `NWC preimage SHA-256 (${preimageHash.slice(0, 12)}…) does not match invoice payment_hash`,
    );
  }
  return preimageHash;
}

export async function payNwcInvoice(
  config,
  bolt11,
  {
    amountMsats,
    proxyUrl = "",
    encryption = "auto",
    nowSec,
    invoiceParser = parseLightningInvoice,
  } = {},
) {
  const parsed = invoiceParser(bolt11, { nowSec });
  if (!parsed.valid) {
    throw new Error(`Invalid BOLT-11 invoice: ${parsed.reason}`);
  }
  const expectedPaymentHash = String(parsed.paymentHash ?? "")
    .trim()
    .toLowerCase();
  if (!HEX64_RE.test(expectedPaymentHash)) {
    throw new Error("BOLT-11 invoice missing required 32-byte payment_hash");
  }
  const params = { invoice: parsed.invoice };
  if (typeof amountMsats === "number" && Number.isSafeInteger(amountMsats) && amountMsats > 0) {
    params.amount = amountMsats;
  }
  const result = await nwcRpc(config, {
    method: "pay_invoice",
    params,
    proxyUrl,
    timeoutMs: 45_000,
    encryption,
  });
  const preimage = String(result?.preimage ?? "")
    .trim()
    .toLowerCase();
  const preimageHash = await verifyNwcPreimageHash(expectedPaymentHash, preimage);
  return {
    preimage,
    preimageHash,
    feesPaidMsats: typeof result?.fees_paid === "number" ? result.fees_paid : null,
    encryptionUsed: result.encryptionUsed,
  };
}

export function getDefaultWalletPaths(vaultDir = path.join(os.homedir(), ".openbit")) {
  return {
    dir: vaultDir,
    walletFile: path.join(vaultDir, "wallet.enc"),
    keyFile: path.join(vaultDir, "wallet.key"),
  };
}

async function derivePinKeyHexPbkdf2(pin, saltBytes) {
  const base = await subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 310_000, hash: "SHA-256" },
    base,
    256,
  );
  return Buffer.from(bits).toString("hex");
}

async function derivePinKeyHexArgon2(pin, saltBytes) {
  const bits = await deriveArgon2id(pin, saltBytes);
  return Buffer.from(bits).toString("hex");
}

export async function saveNwcVault(
  config,
  { unlockPin = "", vaultDir, allowDeviceKey = false } = {},
) {
  const parsed = parseNwcUri(config.uri ?? config);
  const paths = getDefaultWalletPaths(vaultDir);
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(paths.dir, 0o700);
  } catch {
    /* ignore */
  }
  const payloadStr = JSON.stringify({
    uri: parsed.uri,
    walletPubkey: parsed.walletPubkey,
    relay: parsed.relay,
    lud16: parsed.lud16,
  });

  const cleanPin = String(unlockPin ?? "").replace(/^[\r\n]+|[\r\n]+$/g, "");
  let record;
  if (cleanPin.length > 0) {
    const strength = validateWalletPassphrase(cleanPin);
    if (!strength.ok) {
      throw new Error(strength.reason);
    }
    const saltHex = generateKdfSaltHex();
    const salt = Buffer.from(saltHex, "hex");
    const keyHex = await derivePinKeyHexArgon2(strength.passphrase, salt);
    const sealed = await encryptLocalSecret(payloadStr, keyHex);
    record = { v: 2, mode: "pin", kdf: "argon2id", salt: b64(salt), iv: sealed.iv, ct: sealed.ct };
    if (fs.existsSync(paths.keyFile)) {
      fs.unlinkSync(paths.keyFile);
    }
  } else if (allowDeviceKey) {
    let keyHex = "";
    if (fs.existsSync(paths.keyFile)) {
      const candidate = fs.readFileSync(paths.keyFile, "utf8").trim();
      if (HEX64_RE.test(candidate)) keyHex = candidate;
    }
    if (!keyHex) {
      keyHex = randomBytes(32).toString("hex");
    }
    writeFileAtomic0600(paths.keyFile, keyHex);
    const sealed = await encryptLocalSecret(payloadStr, keyHex);
    record = { v: 1, mode: "device", iv: sealed.iv, ct: sealed.ct };
  } else {
    throw new Error(
      "Wallet passphrase required (min 10 characters, not all digits). Pass allowDeviceKey: true only for explicit legacy device-key mode.",
    );
  }

  writeFileAtomic0600(paths.walletFile, JSON.stringify(record));
  return parsed;
}

export async function migrateNwcVault({ unlockPin = "", vaultDir } = {}) {
  const strength = validateWalletPassphrase(unlockPin);
  if (!strength.ok) {
    throw new Error(strength.reason);
  }
  const loaded = await loadNwcVault({ vaultDir });
  if (!loaded.exists || !loaded.config) {
    return { migrated: false, reason: "No readable legacy wallet vault found" };
  }
  if (loaded.mode !== "device") {
    return { migrated: false, reason: "Wallet vault already uses passphrase encryption" };
  }
  await saveNwcVault(loaded.config, { unlockPin: strength.passphrase, vaultDir });
  return { migrated: true, mode: "pin" };
}

export async function loadNwcVault({ unlockPin = "", vaultDir } = {}) {
  const paths = getDefaultWalletPaths(vaultDir);
  if (!fs.existsSync(paths.walletFile)) {
    return { exists: false, locked: false, mode: null, config: null };
  }
  try {
    fs.chmodSync(paths.walletFile, 0o600);
  } catch {
    /* ignore */
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(paths.walletFile, "utf8"));
  } catch {
    return { exists: false, locked: false, mode: null, config: null };
  }
  if (!record || (record.v !== 1 && record.v !== 2)) {
    return { exists: false, locked: false, mode: null, config: null };
  }

  if (record.mode === "pin") {
    const cleanPin = String(unlockPin ?? "").replace(/^[\r\n]+|[\r\n]+$/g, "");
    if (!cleanPin) {
      return { exists: true, locked: true, mode: "pin", config: null };
    }
    if (typeof record.salt !== "string") {
      return {
        exists: true,
        locked: true,
        mode: "pin",
        error: "Corrupt wallet salt",
        config: null,
      };
    }
    const saltBytes = unb64(record.salt);
    const keyHex =
      record.v === 2 && record.kdf === "argon2id"
        ? await derivePinKeyHexArgon2(cleanPin, saltBytes)
        : await derivePinKeyHexPbkdf2(cleanPin, saltBytes);
    const plain = await decryptLocalSecret({ v: 1, iv: record.iv, ct: record.ct }, keyHex);
    if (!plain) {
      return {
        exists: true,
        locked: true,
        mode: "pin",
        error: "Wrong wallet unlock PIN",
        config: null,
      };
    }
    try {
      const parsed = parseNwcUri(JSON.parse(plain).uri);
      return { exists: true, locked: false, mode: "pin", config: parsed };
    } catch {
      return { exists: false, locked: false, mode: null, config: null };
    }
  }

  if (!fs.existsSync(paths.keyFile)) {
    return { exists: false, locked: false, mode: null, config: null };
  }
  try {
    fs.chmodSync(paths.keyFile, 0o600);
  } catch {
    /* ignore */
  }
  const keyHex = fs.readFileSync(paths.keyFile, "utf8").trim();
  const plain = await decryptLocalSecret({ v: 1, iv: record.iv, ct: record.ct }, keyHex);
  if (!plain) {
    return { exists: false, locked: false, mode: null, config: null };
  }
  try {
    const parsed = parseNwcUri(JSON.parse(plain).uri);
    return {
      exists: true,
      locked: false,
      mode: "device",
      insecureLegacyDeviceKey: true,
      config: parsed,
    };
  } catch {
    return { exists: false, locked: false, mode: null, config: null };
  }
}

export function clearNwcVault({ vaultDir } = {}) {
  const paths = getDefaultWalletPaths(vaultDir);
  if (fs.existsSync(paths.walletFile)) fs.unlinkSync(paths.walletFile);
  if (fs.existsSync(paths.keyFile)) fs.unlinkSync(paths.keyFile);
}

export function openDesktopWalletUri(uri) {
  const clean = String(uri ?? "").trim();
  if (!clean || /[\r\n\0\s"'`$&|;<>()]/.test(clean)) {
    return { ok: false, error: "Unsafe or malformed wallet URI" };
  }
  if (
    !/^bitcoin:bc1[0-9a-z]{11,90}(\?[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?$/i.test(clean) &&
    !/^lightning:lnbc[0-9a-z]{10,}$/i.test(clean)
  ) {
    return {
      ok: false,
      error: "Only mainnet bitcoin:bc1... or lightning:lnbc... URIs are allowed",
    };
  }

  let cmd;
  let args;
  if (process.platform === "darwin") {
    cmd = "open";
    args = [clean];
  } else if (process.platform === "win32") {
    cmd = "rundll32";
    args = ["url.dll,FileProtocolHandler", clean];
  } else {
    cmd = "xdg-open";
    args = [clean];
  }

  return new Promise((resolve) => {
    try {
      const child = spawn(cmd, args, {
        detached: true,
        stdio: "ignore",
        shell: false,
      });
      let settled = false;
      child.on("error", (err) => {
        if (!settled) {
          settled = true;
          resolve({ ok: false, error: err.message });
        }
      });
      child.unref();
      setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve({ ok: true, command: cmd });
        }
      }, 80).unref();
    } catch (err) {
      resolve({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  });
}
