/**
 * Zero-dependency Nostr Wallet Connect (NIP-47) + BIP-340 Schnorr + NIP-04
 * + Tor-aware RFC 6455 WebSocket + Encrypted Local Vault (~/.openbit/wallet.enc).
 */

import { spawn } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  randomBytes,
  webcrypto,
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { b64, decryptLocalSecret, encryptLocalSecret, sha256Hex, unb64 } from "./crypto.mjs";
import { openSocks5Socket, parseProxyUrl } from "./transport.mjs";

const subtle = webcrypto.subtle;
const enc = new TextEncoder();

// secp256k1 domain parameters
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SECP_G = [SECP_GX, SECP_GY, 1n];

const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX128_RE = /^[0-9a-f]{128}$/i;

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m) {
  const x = mod(a, m);
  if (x === 0n) throw new Error("Modular inverse of zero");
  return modPow(x, m - 2n, m);
}

function jacDouble(pt) {
  if (!pt || pt[2] === 0n) return null;
  const [x1, y1, z1] = pt;
  if (y1 === 0n) return null;
  const y1Sq = (y1 * y1) % SECP_P;
  const s = (4n * x1 * y1Sq) % SECP_P;
  const m = (3n * x1 * x1) % SECP_P;
  const x3 = mod(m * m - 2n * s, SECP_P);
  const y1Fourth = (y1Sq * y1Sq) % SECP_P;
  const y3 = mod(m * (s - x3) - 8n * y1Fourth, SECP_P);
  const z3 = (2n * y1 * z1) % SECP_P;
  return z3 === 0n ? null : [x3, y3, z3];
}

function jacAdd(p, q) {
  if (!p || p[2] === 0n) return q;
  if (!q || q[2] === 0n) return p;
  const [x1, y1, z1] = p;
  const [x2, y2, z2] = q;
  const z1Sq = (z1 * z1) % SECP_P;
  const z2Sq = (z2 * z2) % SECP_P;
  const u1 = (x1 * z2Sq) % SECP_P;
  const u2 = (x2 * z1Sq) % SECP_P;
  const s1 = (y1 * z2 * z2Sq) % SECP_P;
  const s2 = (y2 * z1 * z1Sq) % SECP_P;
  if (u1 === u2) {
    return s1 === s2 ? jacDouble(p) : null;
  }
  const h = mod(u2 - u1, SECP_P);
  const r = mod(s2 - s1, SECP_P);
  const h2 = (h * h) % SECP_P;
  const h3 = (h * h2) % SECP_P;
  const u1h2 = (u1 * h2) % SECP_P;
  const x3 = mod(r * r - h3 - 2n * u1h2, SECP_P);
  const y3 = mod(r * (u1h2 - x3) - s1 * h3, SECP_P);
  const z3 = (h * z1 * z2) % SECP_P;
  return z3 === 0n ? null : [x3, y3, z3];
}

function toAffine(pt) {
  if (!pt || pt[2] === 0n) return null;
  const zInv = modInv(pt[2], SECP_P);
  const zInv2 = (zInv * zInv) % SECP_P;
  const zInv3 = (zInv2 * zInv) % SECP_P;
  return [(pt[0] * zInv2) % SECP_P, (pt[1] * zInv3) % SECP_P];
}

function pointMul(k, base = SECP_G) {
  if (k <= 0n) return null;
  let acc = null;
  let addend = base;
  let scalar = k;
  while (scalar > 0n) {
    if ((scalar & 1n) === 1n) acc = jacAdd(acc, addend);
    addend = jacDouble(addend);
    scalar >>= 1n;
  }
  return toAffine(acc);
}

function bytesToBigInt(buf) {
  if (buf.length === 0) return 0n;
  return BigInt(`0x${Buffer.from(buf).toString("hex")}`);
}

function bigIntToBytes32(num) {
  const hex = num.toString(16).padStart(64, "0");
  return Buffer.from(hex, "hex");
}

function liftX(x) {
  if (x < 0n || x >= SECP_P) return null;
  const c = (modPow(x, 3n, SECP_P) + 7n) % SECP_P;
  const y = modPow(c, (SECP_P + 1n) / 4n, SECP_P);
  if ((y * y) % SECP_P !== c) return null;
  return (y & 1n) === 0n ? [x, y] : [x, SECP_P - y];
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
  const d = BigInt(`0x${privHex}`);
  if (d < 1n || d >= SECP_N) {
    throw new Error("Secret key out of secp256k1 scalar range");
  }
  const pt = pointMul(d);
  if (!pt) throw new Error("Invalid public key derivation");
  return bigIntToBytes32(pt[0]).toString("hex");
}

export function signSchnorr(msg32, priv32, aux32 = randomBytes(32)) {
  const m = Buffer.from(msg32);
  const s = Buffer.from(priv32);
  const a = Buffer.from(aux32);
  if (m.length !== 32 || s.length !== 32 || a.length !== 32) {
    throw new Error("BIP-340 signSchnorr requires 32-byte message, secret, and aux");
  }
  const d0 = bytesToBigInt(s);
  if (d0 < 1n || d0 >= SECP_N) throw new Error("Invalid secp256k1 private key");
  const P = pointMul(d0);
  if (!P) throw new Error("Invalid secp256k1 point");
  const d = (P[1] & 1n) === 0n ? d0 : SECP_N - d0;
  const px = bigIntToBytes32(P[0]);

  const auxHash = taggedHash("BIP0340/aux", a);
  const dBytes = bigIntToBytes32(d);
  const t = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) t[i] = dBytes[i] ^ auxHash[i];

  const rand = taggedHash("BIP0340/nonce", t, px, m);
  const k0 = bytesToBigInt(rand) % SECP_N;
  if (k0 === 0n) throw new Error("Nonce generation failed (k0=0)");

  const R = pointMul(k0);
  if (!R) throw new Error("Nonce point at infinity");
  const k = (R[1] & 1n) === 0n ? k0 : SECP_N - k0;
  const rx = bigIntToBytes32(R[0]);

  const e = bytesToBigInt(taggedHash("BIP0340/challenge", rx, px, m)) % SECP_N;
  const sigS = bigIntToBytes32((k + e * d) % SECP_N);
  return Buffer.concat([rx, sigS]);
}

export function verifySchnorr(msg32, pubX32, sig64) {
  try {
    const m = Buffer.from(msg32);
    const px = Buffer.from(pubX32);
    const sig = Buffer.from(sig64);
    if (m.length !== 32 || px.length !== 32 || sig.length !== 64) return false;
    const P = liftX(bytesToBigInt(px));
    if (!P) return false;
    const rx = sig.subarray(0, 32);
    const r = bytesToBigInt(rx);
    const s = bytesToBigInt(sig.subarray(32, 64));
    if (r >= SECP_P || s >= SECP_N) return false;
    const e = bytesToBigInt(taggedHash("BIP0340/challenge", rx, px, m)) % SECP_N;
    const sG = pointMul(s, SECP_G);
    const negE = (SECP_N - e) % SECP_N;
    const negEP = negE === 0n ? null : pointMul(negE, [P[0], P[1], 1n]);
    const R = toAffine(
      jacAdd(sG ? [sG[0], sG[1], 1n] : null, negEP ? [negEP[0], negEP[1], 1n] : null),
    );
    if (!R || (R[1] & 1n) !== 0n || R[0] !== r) return false;
    return true;
  } catch {
    return false;
  }
}

export function computeNip04SharedSecret(privHex, theirPubHex) {
  if (!HEX64_RE.test(privHex) || !HEX64_RE.test(theirPubHex)) {
    throw new Error("Expected 64-hex keys for NIP-04 ECDH");
  }
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(Buffer.from(privHex, "hex"));
  return ecdh.computeSecret(Buffer.from(`02${theirPubHex.toLowerCase()}`, "hex"));
}

export function encryptNip04(plaintext, privHex, theirPubHex) {
  const shared = computeNip04SharedSecret(privHex, theirPubHex);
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
  const shared = computeNip04SharedSecret(privHex, theirPubHex);
  const decipher = createDecipheriv("aes-256-cbc", shared, ivBuf);
  const plain = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  return plain.toString("utf8");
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
  // Normalize scheme to parse reliably with WHATWG URL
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

  return {
    uri: trimmed,
    walletPubkey,
    relay: relays[0],
    relays,
    secret,
    clientPubkey,
    lud16,
  };
}

/**
 * Minimal RFC 6455 WebSocket client over Tor SOCKS5h (`openSocks5Socket`),
 * avoiding any DNS or IP leaks when `--tor` is active.
 */
async function openSocks5WebSocket(relayUrl, proxyUrl) {
  const url = new URL(relayUrl);
  const isWss = url.protocol === "wss:";
  const port = Number(url.port || (isWss ? 443 : 80));
  const proxy = parseProxyUrl(proxyUrl);
  if (!proxy) throw new Error("Invalid SOCKS5 proxy");

  const socket = await openSocks5Socket(proxy, url.hostname, port, isWss, { ioTimeoutMs: 0 });
  const wsKey = randomBytes(16).toString("base64");
  const acceptHash = createHash("sha1")
    .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest("base64");

  const pathAndQuery = `${url.pathname || "/"}${url.search}`;
  const req = [
    `GET ${pathAndQuery} HTTP/1.1`,
    `Host: ${url.host}`,
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Key: ${wsKey}`,
    "Sec-WebSocket-Version: 13",
    "\r\n",
  ].join("\r\n");

  socket.write(req);

  let buf = Buffer.alloc(0);
  let handshaked = false;
  let closed = false;
  let fragChunks = [];
  const messageListeners = new Set();
  const closeListeners = new Set();

  function sendFrame(opcode, payloadBuf) {
    if (closed) return;
    const len = payloadBuf.length;
    const mask = randomBytes(4);
    let header;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i++) {
      masked[i] = payloadBuf[i] ^ mask[i & 3];
    }
    socket.write(Buffer.concat([header, mask, masked]));
  }

  function parseFrames() {
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > 4n * 1024n * 1024n) throw new Error("WebSocket frame too large");
        len = Number(bigLen);
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      let payload = buf.subarray(offset + maskLen, offset + maskLen + len);
      if (masked) {
        const maskKey = buf.subarray(offset, offset + 4);
        const copy = Buffer.from(payload);
        for (let i = 0; i < copy.length; i++) copy[i] ^= maskKey[i & 3];
        payload = copy;
      }
      buf = buf.subarray(offset + maskLen + len);

      if (opcode === 0x8) {
        closed = true;
        socket.end();
        for (const fn of closeListeners) fn();
        return;
      }
      if (opcode === 0x9) {
        sendFrame(0x0a, payload); // Pong
        continue;
      }
      if (opcode === 0x0a) continue;
      if (opcode === 0x1 || opcode === 0x0) {
        fragChunks.push(payload);
        if (fin) {
          const text = Buffer.concat(fragChunks).toString("utf8");
          fragChunks = [];
          for (const fn of messageListeners) fn(text);
        }
      }
    }
  }

  await new Promise((resolve, reject) => {
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!handshaked) {
        const sep = buf.indexOf("\r\n\r\n");
        if (sep === -1) {
          if (buf.length > 16384) {
            socket.destroy();
            reject(new Error("WebSocket handshake headers too large"));
          }
          return;
        }
        const head = buf.subarray(0, sep).toString("latin1");
        buf = buf.subarray(sep + 4);
        const lines = head.split("\r\n");
        if (!/^HTTP\/1\.1\s+101\b/i.test(lines[0] ?? "")) {
          socket.destroy();
          reject(new Error(`WebSocket upgrade failed: ${lines[0] ?? "unknown"}`));
          return;
        }
        const acceptLine = lines.find((l) => /^sec-websocket-accept:/i.test(l));
        const serverAccept = acceptLine ? acceptLine.split(":").slice(1).join(":").trim() : "";
        if (serverAccept !== acceptHash) {
          socket.destroy();
          reject(new Error("Invalid Sec-WebSocket-Accept from relay"));
          return;
        }
        handshaked = true;
        resolve();
        if (buf.length > 0) parseFrames();
        return;
      }
      try {
        parseFrames();
      } catch (err) {
        socket.destroy();
        for (const fn of closeListeners) fn(err);
      }
    };
    const onErr = (err) => {
      if (!handshaked) reject(err);
      else for (const fn of closeListeners) fn(err);
    };
    const onClose = () => {
      closed = true;
      if (!handshaked) reject(new Error("WebSocket closed during handshake"));
      else for (const fn of closeListeners) fn();
    };
    socket.on("data", onData);
    socket.on("error", onErr);
    socket.on("close", onClose);
    socket.resume();
  });

  return {
    send(text) {
      sendFrame(0x1, Buffer.from(String(text), "utf8"));
    },
    onMessage(fn) {
      messageListeners.add(fn);
    },
    onClose(fn) {
      closeListeners.add(fn);
    },
    close() {
      if (closed) return;
      closed = true;
      try {
        sendFrame(0x8, Buffer.alloc(0));
      } catch {
        /* ignore */
      }
      socket.end();
    },
  };
}

async function openNwcSocket(relayUrl, proxyUrl = "") {
  if (proxyUrl) {
    return openSocks5WebSocket(relayUrl, proxyUrl);
  }
  const ws = new WebSocket(relayUrl);
  const messageListeners = new Set();
  const closeListeners = new Set();

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
      reject(new Error("NWC relay connection timed out"));
    }, 15_000);
    ws.addEventListener("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.addEventListener("error", () => {
      clearTimeout(timer);
      reject(new Error(`Failed to connect to NWC relay ${relayUrl}`));
    });
  });

  ws.addEventListener("message", (ev) => {
    const data = typeof ev.data === "string" ? ev.data : String(ev.data ?? "");
    for (const fn of messageListeners) fn(data);
  });
  ws.addEventListener("close", () => {
    for (const fn of closeListeners) fn();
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

export async function nwcRpc(config, { method, params = {}, proxyUrl = "", timeoutMs = 20_000 }) {
  const ws = await openNwcSocket(config.relay, proxyUrl);
  const subId = `bc_${randomBytes(6).toString("hex")}`;
  const reqBody = JSON.stringify({ method, params });
  const encrypted = encryptNip04(reqBody, config.secret, config.walletPubkey);
  const reqEvent = signNostrEvent(
    {
      kind: 23194,
      content: encrypted,
      tags: [
        ["p", config.walletPubkey],
        ["encryption", "nip04"],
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
      if (
        ev.kind !== 23195 ||
        String(ev.pubkey ?? "").toLowerCase() !== config.walletPubkey ||
        !verifyNostrEvent(ev)
      ) {
        return;
      }
      const eTag = ev.tags.find((t) => Array.isArray(t) && t[0] === "e")?.[1];
      if (eTag && eTag.toLowerCase() !== reqEvent.id) return;

      let reply;
      try {
        const plain = decryptNip04(ev.content, config.secret, config.walletPubkey);
        reply = JSON.parse(plain);
      } catch {
        return;
      }
      if (reply?.result_type && reply.result_type !== method) return;
      if (reply?.error) {
        finish(new Error(reply.error.message || reply.error.code || "NWC wallet error"));
        return;
      }
      finish(null, reply?.result ?? {});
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
            since: Math.floor(Date.now() / 1000) - 30,
          },
        ]),
      );
      ws.send(JSON.stringify(["EVENT", reqEvent]));
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });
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

export async function getNwcBalance(config, { proxyUrl = "" } = {}) {
  const result = await nwcRpc(config, {
    method: "get_balance",
    params: {},
    proxyUrl,
    timeoutMs: 15_000,
  });
  const balanceMsats = Number(result?.balance ?? 0);
  if (!Number.isFinite(balanceMsats) || balanceMsats < 0) {
    throw new Error("Invalid balance returned by NWC wallet");
  }
  return {
    balanceMsats,
    balanceSats: Math.floor(balanceMsats / 1000),
  };
}

export async function payNwcInvoice(config, bolt11, { amountMsats, proxyUrl = "" } = {}) {
  const params = { invoice: String(bolt11).trim() };
  if (typeof amountMsats === "number" && Number.isSafeInteger(amountMsats) && amountMsats > 0) {
    params.amount = amountMsats;
  }
  const result = await nwcRpc(config, {
    method: "pay_invoice",
    params,
    proxyUrl,
    timeoutMs: 45_000,
  });
  const preimage = String(result?.preimage ?? "")
    .trim()
    .toLowerCase();
  if (!preimage) {
    throw new Error("NWC wallet did not return payment preimage");
  }
  const preimageHash = HEX64_RE.test(preimage)
    ? await sha256Hex(Buffer.from(preimage, "hex"))
    : await sha256Hex(preimage);
  return {
    preimage,
    preimageHash,
    feesPaidMsats: typeof result?.fees_paid === "number" ? result.fees_paid : null,
  };
}

export function getDefaultWalletPaths(vaultDir = path.join(os.homedir(), ".openbit")) {
  return {
    dir: vaultDir,
    walletFile: path.join(vaultDir, "wallet.enc"),
    keyFile: path.join(vaultDir, "wallet.key"),
  };
}

async function derivePinKeyHex(pin, saltBytes) {
  const base = await subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 310_000, hash: "SHA-256" },
    base,
    256,
  );
  return Buffer.from(bits).toString("hex");
}

export async function saveNwcVault(config, { unlockPin = "", vaultDir } = {}) {
  const parsed = parseNwcUri(config.uri ?? config);
  const paths = getDefaultWalletPaths(vaultDir);
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  const payloadStr = JSON.stringify({
    uri: parsed.uri,
    walletPubkey: parsed.walletPubkey,
    relay: parsed.relay,
    lud16: parsed.lud16,
  });

  const cleanPin = String(unlockPin ?? "").replace(/^[\r\n]+|[\r\n]+$/g, "");
  let record;
  if (cleanPin.length > 0) {
    const salt = randomBytes(16);
    const keyHex = await derivePinKeyHex(cleanPin, salt);
    const sealed = await encryptLocalSecret(payloadStr, keyHex);
    record = { v: 1, mode: "pin", salt: b64(salt), iv: sealed.iv, ct: sealed.ct };
    if (fs.existsSync(paths.keyFile)) {
      fs.unlinkSync(paths.keyFile);
    }
  } else {
    let keyHex = "";
    if (fs.existsSync(paths.keyFile)) {
      const candidate = fs.readFileSync(paths.keyFile, "utf8").trim();
      if (HEX64_RE.test(candidate)) keyHex = candidate;
    }
    if (!keyHex) {
      keyHex = randomBytes(32).toString("hex");
      fs.writeFileSync(paths.keyFile, keyHex, { mode: 0o600 });
    }
    const sealed = await encryptLocalSecret(payloadStr, keyHex);
    record = { v: 1, mode: "device", iv: sealed.iv, ct: sealed.ct };
  }

  fs.writeFileSync(paths.walletFile, JSON.stringify(record), { mode: 0o600 });
  return parsed;
}

export async function loadNwcVault({ unlockPin = "", vaultDir } = {}) {
  const paths = getDefaultWalletPaths(vaultDir);
  if (!fs.existsSync(paths.walletFile)) {
    return { exists: false, locked: false, mode: null, config: null };
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(paths.walletFile, "utf8"));
  } catch {
    return { exists: false, locked: false, mode: null, config: null };
  }
  if (!record || record.v !== 1) {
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
    const keyHex = await derivePinKeyHex(cleanPin, unb64(record.salt));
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
  const keyHex = fs.readFileSync(paths.keyFile, "utf8").trim();
  const plain = await decryptLocalSecret({ v: 1, iv: record.iv, ct: record.ct }, keyHex);
  if (!plain) {
    return { exists: false, locked: false, mode: null, config: null };
  }
  try {
    const parsed = parseNwcUri(JSON.parse(plain).uri);
    return { exists: true, locked: false, mode: "device", config: parsed };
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
