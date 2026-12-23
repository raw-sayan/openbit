/**
 * Privacy-Preserving Multi-Relay Nostr Mesh Transport for OpenBit CLI.
 *
 * Security & metadata properties:
 *  - Every outbound block uses a brand-new CSPRNG secp256k1 ephemeral keypair (immediately wiped).
 *  - Random ±300s `created_at` jitter defeats timing correlation across peers.
 *  - Blinded daily `#d` tag rotation: HMAC-SHA256(tagKey, "openbit:nostr:tag:v1:<dayBucket>").
 *  - Fail-closed Tor SOCKS5h routing for every WebSocket unless `--direct` is explicitly enabled.
 *  - Concurrent multi-relay publish (quorum K >= 2 of N >= 5) & parallel deduplicated fetch.
 */

import { createHash, createHmac, randomBytes, randomInt, webcrypto } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { schnorr } from "@noble/curves/secp256k1.js";
import { WebSocket } from "ws";
import { signSchnorr, verifyNostrEvent } from "./nwc.mjs";
import {
  getOpenBitConfigDir,
  isLoopbackEndpoint,
  isOnionEndpoint,
  openSocks5Socket,
  parseProxyUrl,
} from "./transport.mjs";

export const NOSTR_EVENT_KIND = 4004;
export const NOSTR_EPHEMERAL_KIND = 20004;
export const NOSTR_MAX_EVENT_BYTES = 256 * 1024;
export const DEFAULT_NOSTR_JITTER_SEC = 300;
export const DEFAULT_NOSTR_POW_BITS = 8;
export const DEFAULT_NOSTR_FANOUT = 8;
export const DEFAULT_NOSTR_MIN_ACKS = 2;

export const DEFAULT_NOSTR_RELAYS = Object.freeze([
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://relay.primal.net",
  "wss://relay.snort.social",
  "wss://nostr.mom",
  "wss://offchain.pub",
  "ws://gpatxsm6gqqehe4i7ibqihhtannmhzxrj3zcp7vxrresj4hpeypdrdyd.onion",
]);

const enc = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/i;

export function validateNostrRelayUrl(rawUrl, { hasProxy = false } = {}) {
  const clean = String(rawUrl ?? "")
    .trim()
    .replace(/\/+$/, "");
  if (!clean) return "";
  let u;
  try {
    u = new URL(clean);
  } catch {
    throw new Error(`Invalid Nostr relay URL: "${rawUrl}"`);
  }
  const proto = u.protocol.toLowerCase();
  const host = u.hostname.toLowerCase();
  if (!host) throw new Error(`Invalid Nostr relay host: "${rawUrl}"`);
  if (proto === "wss:") {
    if (host.endsWith(".onion") && !hasProxy) {
      throw new Error("Refusing .onion Nostr relay without active Tor proxy (fail-closed)");
    }
    return clean;
  }
  if (proto === "ws:") {
    if (isLoopbackEndpoint(clean)) return clean;
    if (host.endsWith(".onion")) {
      if (!hasProxy) {
        throw new Error("Refusing .onion Nostr relay without active Tor proxy (fail-closed)");
      }
      return clean;
    }
    throw new Error(`Refusing cleartext ws:// Nostr relay "${clean}" — wss:// or .onion required`);
  }
  throw new Error(`Unsupported Nostr relay scheme "${u.protocol}" — expected wss:// or .onion`);
}

function parseRelayListInput(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw.map((x) => String(x ?? "").trim()).filter(Boolean);
  }
  return String(raw)
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function loadNostrRelayPool({
  cliRelays = null,
  envRelays = process.env.OPENBIT_NOSTR_RELAYS ?? "",
  configDir = getOpenBitConfigDir(),
  hasProxy = false,
} = {}) {
  let candidates = parseRelayListInput(cliRelays);
  if (candidates.length === 0) {
    candidates = parseRelayListInput(envRelays);
  }
  if (candidates.length === 0) {
    const relaysFile = path.join(configDir, "relays.json");
    if (fs.existsSync(relaysFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(relaysFile, "utf8"));
        candidates = parseRelayListInput(Array.isArray(parsed) ? parsed : parsed?.relays);
      } catch {
        candidates = [];
      }
    }
  }
  if (candidates.length === 0) {
    candidates = [...DEFAULT_NOSTR_RELAYS];
  }

  const out = [];
  const seen = new Set();
  for (const raw of candidates) {
    if (isOnionEndpoint(raw) && !hasProxy) {
      continue;
    }
    const clean = validateNostrRelayUrl(raw, { hasProxy });
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  if (out.length === 0) {
    throw new Error("No usable Nostr relays configured");
  }
  return out;
}

export function getUtcDayBucket(nowMs = Date.now()) {
  return Math.floor(nowMs / 86_400_000);
}

export async function deriveNostrBlindedTag(tagKey, dayBucket = getUtcDayBucket()) {
  const msg = `openbit:nostr:tag:v1:${dayBucket}`;
  if (typeof tagKey === "string") {
    if (!HEX64_RE.test(tagKey)) throw new Error("Expected 64-hex tagKey");
    return createHmac("sha256", Buffer.from(tagKey, "hex")).update(msg, "utf8").digest("hex");
  }
  if (tagKey instanceof Uint8Array || Buffer.isBuffer(tagKey)) {
    return createHmac("sha256", tagKey).update(msg, "utf8").digest("hex");
  }
  const sig = await webcrypto.subtle.sign("HMAC", tagKey, enc.encode(msg));
  return Buffer.from(sig).toString("hex");
}

export async function getSubscriptionDayTags(tagKey, nowMs = Date.now()) {
  const today = getUtcDayBucket(nowMs);
  const buckets = [today - 1, today];
  // Within 15 minutes before UTC midnight, also include tomorrow for ±300s clock skew
  if (nowMs % 86_400_000 >= 85_500_000) {
    buckets.push(today + 1);
  }
  return Promise.all(buckets.map((b) => deriveNostrBlindedTag(tagKey, b)));
}

export function computeInnerPayloadHash(ciphertext, iv) {
  return createHash("sha256").update(`${ciphertext}|${iv}`, "utf8").digest("hex");
}

function countLeadingZeroBits(buf) {
  let bits = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(b) - 24;
      break;
    }
  }
  return bits;
}

function generateEphemeralPrivateKeyBytes() {
  for (let i = 0; i < 32; i++) {
    const candidate = randomBytes(32);
    try {
      schnorr.getPublicKey(candidate);
      return candidate;
    } catch {
      candidate.fill(0);
    }
  }
  throw new Error("Failed to generate valid secp256k1 ephemeral key");
}

export async function createEphemeralNostrEvent({
  ciphertext,
  iv,
  tagKey,
  nowMs = Date.now(),
  jitterWindowSec = DEFAULT_NOSTR_JITTER_SEC,
  powBits = DEFAULT_NOSTR_POW_BITS,
  kind = NOSTR_EVENT_KIND,
} = {}) {
  if (typeof ciphertext !== "string" || !ciphertext || typeof iv !== "string" || !iv) {
    throw new Error("Sealed ciphertext and iv are required");
  }
  const dayBucket = getUtcDayBucket(nowMs);
  const blindedTag = await deriveNostrBlindedTag(tagKey, dayBucket);
  const baseSec = Math.floor(nowMs / 1000);
  const jitter =
    jitterWindowSec > 0
      ? randomInt(-Math.trunc(jitterWindowSec), Math.trunc(jitterWindowSec) + 1)
      : 0;
  const createdAt = Math.max(0, baseSec + jitter);
  const content = JSON.stringify({ v: 1, ct: ciphertext, iv });

  const privBytes = generateEphemeralPrivateKeyBytes();
  try {
    const pubkey = Buffer.from(schnorr.getPublicKey(privBytes)).toString("hex");
    let tags = [["d", blindedTag]];
    let idBuf;

    if (powBits > 0) {
      let nonce = 0;
      const targetStr = String(powBits);
      while (true) {
        const candidateTags = [
          ["d", blindedTag],
          ["nonce", String(nonce), targetStr],
        ];
        const serialized = JSON.stringify([0, pubkey, createdAt, kind, candidateTags, content]);
        const digest = createHash("sha256").update(serialized, "utf8").digest();
        if (countLeadingZeroBits(digest) >= powBits) {
          tags = candidateTags;
          idBuf = digest;
          break;
        }
        nonce += 1;
        if (nonce > 2_000_000) {
          throw new Error("NIP-13 PoW exceeded safety bound");
        }
      }
    } else {
      const serialized = JSON.stringify([0, pubkey, createdAt, kind, tags, content]);
      idBuf = createHash("sha256").update(serialized, "utf8").digest();
    }

    const sigBuf = signSchnorr(idBuf, privBytes, randomBytes(32));
    return {
      id: idBuf.toString("hex"),
      pubkey,
      created_at: createdAt,
      kind,
      tags,
      content,
      sig: sigBuf.toString("hex"),
    };
  } finally {
    privBytes.fill(0);
  }
}

export function parseNostrWrappedBlock(event) {
  if (!verifyNostrEvent(event)) return null;
  if (event.kind !== NOSTR_EVENT_KIND && event.kind !== NOSTR_EPHEMERAL_KIND) return null;
  if (Buffer.byteLength(event.content, "utf8") > NOSTR_MAX_EVENT_BYTES) return null;
  let parsed;
  try {
    parsed = JSON.parse(event.content);
  } catch {
    return null;
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.v !== 1 ||
    typeof parsed.ct !== "string" ||
    typeof parsed.iv !== "string" ||
    parsed.ct.length === 0 ||
    parsed.iv.length === 0
  ) {
    return null;
  }
  const innerHash = computeInnerPayloadHash(parsed.ct, parsed.iv);
  return {
    innerHash,
    ciphertext: parsed.ct,
    iv: parsed.iv,
    createdAtSec: event.created_at,
    eventId: event.id.toLowerCase(),
    outerPubkey: event.pubkey.toLowerCase(),
  };
}

export class RelayHealthTracker {
  constructor(relays = []) {
    this.stats = new Map();
    for (const r of relays) {
      this.stats.set(r, {
        url: r,
        successes: 0,
        failures: 0,
        consecutiveFailures: 0,
        avgLatencyMs: 500,
        cooldownUntilMs: 0,
      });
    }
  }

  ensure(url) {
    if (!this.stats.has(url)) {
      this.stats.set(url, {
        url,
        successes: 0,
        failures: 0,
        consecutiveFailures: 0,
        avgLatencyMs: 500,
        cooldownUntilMs: 0,
      });
    }
    return this.stats.get(url);
  }

  recordSuccess(url, latencyMs = 200) {
    const s = this.ensure(url);
    s.successes += 1;
    s.consecutiveFailures = 0;
    s.cooldownUntilMs = 0;
    s.avgLatencyMs = Math.round(s.avgLatencyMs * 0.7 + Math.max(1, latencyMs) * 0.3);
  }

  recordFailure(url, nowMs = Date.now()) {
    const s = this.ensure(url);
    s.failures += 1;
    s.consecutiveFailures += 1;
    const backoff = Math.min(60_000, 5_000 * 2 ** (s.consecutiveFailures - 1));
    s.cooldownUntilMs = nowMs + backoff;
  }

  selectRelays(relays, { limit = relays.length, nowMs = Date.now(), hasProxy = false } = {}) {
    const eligible = relays.filter((url) => !(isOnionEndpoint(url) && !hasProxy));
    const scored = eligible.map((url) => {
      const s = this.ensure(url);
      const inCooldown = nowMs < s.cooldownUntilMs;
      const total = s.successes + s.failures;
      const reliability = total === 0 ? 0.8 : s.successes / total;
      const score =
        (inCooldown ? -1000 : 100) + reliability * 50 - Math.min(s.avgLatencyMs, 5000) / 100;
      return { url, score, inCooldown };
    });
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, Math.max(1, limit)).map((x) => x.url);
  }
}

function createTorWsAgent(relayUrl, proxyUrl) {
  const url = new URL(relayUrl);
  const isWss = url.protocol === "wss:";
  const port = Number(url.port || (isWss ? 443 : 80));
  const proxy = parseProxyUrl(proxyUrl);
  if (!proxy) throw new Error("Invalid SOCKS5h proxy URL");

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

function assertRelayRoutingAllowed(relayUrl, { proxyUrl = "", allowDirect = false } = {}) {
  const clean = validateNostrRelayUrl(relayUrl, { hasProxy: Boolean(proxyUrl) });
  if (isLoopbackEndpoint(clean)) return clean;
  if (isOnionEndpoint(clean) && !proxyUrl) {
    throw new Error("Refusing .onion Nostr relay without active Tor proxy (fail-closed)");
  }
  if (!proxyUrl && !allowDirect) {
    throw new Error(
      `Fail-closed: refusing direct WebSocket to ${clean} without active Tor proxy (pass --direct to override)`,
    );
  }
  return clean;
}

function openRelaySocket(
  relayUrl,
  { proxyUrl = "", allowDirect = false, timeoutMs = 10_000 } = {},
) {
  const cleanUrl = assertRelayRoutingAllowed(relayUrl, { proxyUrl, allowDirect });
  const useProxy = Boolean(proxyUrl) && !isLoopbackEndpoint(cleanUrl);
  const ws = new WebSocket(cleanUrl, {
    maxPayload: NOSTR_MAX_EVENT_BYTES * 2,
    handshakeTimeout: timeoutMs,
    perMessageDeflate: false,
    ...(useProxy ? { agent: createTorWsAgent(cleanUrl, proxyUrl) } : {}),
  });

  const messageListeners = new Set();
  const closeListeners = new Set();

  const readyPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try {
        ws.terminate();
      } catch {
        /* ignore */
      }
      reject(new Error(`Nostr relay connection timed out (${cleanUrl})`));
    }, timeoutMs);
    ws.once("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.once("error", (err) => {
      clearTimeout(timer);
      reject(err instanceof Error ? err : new Error(String(err)));
    });
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;
    const text = typeof data === "string" ? data : Buffer.from(data).toString("utf8");
    if (Buffer.byteLength(text, "utf8") > NOSTR_MAX_EVENT_BYTES * 2) return;
    for (const fn of messageListeners) fn(text);
  });
  ws.on("close", () => {
    for (const fn of closeListeners) fn();
  });
  ws.on("error", () => {
    for (const fn of closeListeners) fn();
  });

  return readyPromise.then(() => ({
    url: cleanUrl,
    isOpen: () => ws.readyState === WebSocket.OPEN,
    send(text) {
      if (ws.readyState !== WebSocket.OPEN) {
        throw new Error(`WebSocket closed (${cleanUrl})`);
      }
      ws.send(String(text));
    },
    onMessage(fn) {
      messageListeners.add(fn);
      return () => messageListeners.delete(fn);
    },
    onClose(fn) {
      closeListeners.add(fn);
      return () => closeListeners.delete(fn);
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
  }));
}

export function createNostrMeshTransport({
  relays = null,
  proxyUrl = "",
  allowDirect = false,
  minAcks = DEFAULT_NOSTR_MIN_ACKS,
  fanout = DEFAULT_NOSTR_FANOUT,
  powBits = DEFAULT_NOSTR_POW_BITS,
  jitterWindowSec = DEFAULT_NOSTR_JITTER_SEC,
  connectTimeoutMs = 10_000,
  opTimeoutMs = 8_000,
  configDir = getOpenBitConfigDir(),
} = {}) {
  const hasProxy = Boolean(proxyUrl);
  const pool = loadNostrRelayPool({
    cliRelays: relays,
    configDir,
    hasProxy,
  });

  // Fail-closed check up front when any non-loopback relay would be dialed without Tor
  for (const r of pool) {
    assertRelayRoutingAllowed(r, { proxyUrl, allowDirect });
  }

  const health = new RelayHealthTracker(pool);
  const sockets = new Map(); // url -> socket handle
  const connecting = new Map(); // url -> Promise

  async function getSocket(url) {
    const existing = sockets.get(url);
    if (existing && existing.isOpen()) return existing;
    sockets.delete(url);
    if (connecting.has(url)) return connecting.get(url);
    const p = openRelaySocket(url, { proxyUrl, allowDirect, timeoutMs: connectTimeoutMs })
      .then((sock) => {
        sock.onClose(() => {
          if (sockets.get(url) === sock) sockets.delete(url);
        });
        sockets.set(url, sock);
        connecting.delete(url);
        return sock;
      })
      .catch((err) => {
        connecting.delete(url);
        throw err;
      });
    connecting.set(url, p);
    return p;
  }

  async function publishToSingleRelay(url, event) {
    const startedAt = Date.now();
    const sock = await getSocket(url);
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        offMsg();
        offClose();
        if (err) {
          health.recordFailure(url);
          reject(err);
        } else {
          health.recordSuccess(url, Date.now() - startedAt);
          resolve(url);
        }
      };
      const timer = setTimeout(() => {
        const current = sockets.get(url);
        if (current === sock) {
          sockets.delete(url);
          sock.close();
        }
        finish(new Error(`Publish timeout on ${url}`));
      }, opTimeoutMs);
      const offClose = sock.onClose(() => finish(new Error(`Relay ${url} closed`)));
      const offMsg = sock.onMessage((raw) => {
        let msg;
        try {
          msg = JSON.parse(raw);
        } catch {
          return;
        }
        if (!Array.isArray(msg) || msg[0] !== "OK" || msg[1] !== event.id) return;
        if (msg[2] === true) {
          finish(null);
        } else {
          finish(new Error(`Relay ${url} rejected event: ${msg[3] ?? "rejected"}`));
        }
      });
      try {
        sock.send(JSON.stringify(["EVENT", event]));
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async function fetchFromSingleRelay(url, blindedTags, sinceSec) {
    const startedAt = Date.now();
    const sock = await getSocket(url);
    const subId = `ob_${randomBytes(6).toString("hex")}`;
    const collected = [];

    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        offMsg();
        offClose();
        try {
          if (sock.isOpen()) sock.send(JSON.stringify(["CLOSE", subId]));
        } catch {
          /* ignore */
        }
        if (err) {
          health.recordFailure(url);
          reject(err);
        } else {
          health.recordSuccess(url, Date.now() - startedAt);
          resolve(collected);
        }
      };
      const timer = setTimeout(() => {
        if (collected.length === 0) {
          const current = sockets.get(url);
          if (current === sock) {
            sockets.delete(url);
            sock.close();
          }
        }
        // If we already received events before timeout, keep them rather than dropping partial history
        if (collected.length > 0) finish(null);
        else finish(new Error(`Fetch timeout on ${url}`));
      }, opTimeoutMs);
      const offClose = sock.onClose(() => {
        if (collected.length > 0) finish(null);
        else finish(new Error(`Relay ${url} closed`));
      });
      const offMsg = sock.onMessage((raw) => {
        let msg;
        try {
          msg = JSON.parse(raw);
        } catch {
          return;
        }
        if (!Array.isArray(msg) || msg.length < 2) return;
        if (msg[0] === "EOSE" && msg[1] === subId) {
          finish(null);
          return;
        }
        if (msg[0] === "CLOSED" && msg[1] === subId) {
          if (collected.length > 0) finish(null);
          else finish(new Error(`Relay ${url} closed subscription: ${msg[2] ?? "closed"}`));
          return;
        }
        if (msg[0] === "EVENT" && msg[1] === subId && msg[2]) {
          const parsed = parseNostrWrappedBlock(msg[2]);
          if (parsed) {
            collected.push({ ...parsed, relay: url });
            if (collected.length >= 1000) finish(null);
          }
        }
      });

      const filter = {
        kinds: [NOSTR_EVENT_KIND, NOSTR_EPHEMERAL_KIND],
        "#d": blindedTags,
        limit: 500,
        ...(Number.isInteger(sinceSec) && sinceSec > 0 ? { since: sinceSec } : {}),
      };
      try {
        sock.send(JSON.stringify(["REQ", subId, filter]));
      } catch (err) {
        finish(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  return {
    mode: proxyUrl ? "nostr+tor" : "nostr-mesh",
    relays: pool,
    proxyUrl,
    allowDirect,
    health,

    async publishSealedBlock({ ciphertext, iv, tagKey, nowMs = Date.now() }) {
      const event = await createEphemeralNostrEvent({
        ciphertext,
        iv,
        tagKey,
        nowMs,
        jitterWindowSec,
        powBits,
      });
      const targetCount = Math.min(pool.length, Math.max(5, fanout));
      const targets = health.selectRelays(pool, { limit: targetCount, nowMs, hasProxy });
      const required = Math.min(minAcks, targets.length);
      const innerHash = computeInnerPayloadHash(ciphertext, iv);
      const blindedTag = event.tags.find((t) => t[0] === "d")?.[1] ?? "";

      const acked = [];
      const errors = [];

      await new Promise((resolve, reject) => {
        let settled = false;
        let remaining = targets.length;
        if (remaining === 0) {
          reject(new Error("No Nostr relays available"));
          return;
        }
        for (const url of targets) {
          publishToSingleRelay(url, event)
            .then((okUrl) => {
              acked.push(okUrl);
              if (!settled && acked.length >= required) {
                settled = true;
                resolve();
              }
            })
            .catch((err) => {
              errors.push(`${url}: ${err instanceof Error ? err.message : String(err)}`);
            })
            .finally(() => {
              remaining -= 1;
              if (!settled && remaining === 0) {
                if (acked.length >= required) {
                  settled = true;
                  resolve();
                } else {
                  settled = true;
                  reject(
                    new Error(
                      `Nostr quorum failed (${acked.length}/${required} ACKs): ${errors.join("; ")}`,
                    ),
                  );
                }
              }
            });
        }
      });

      return {
        eventId: event.id,
        outerPubkey: event.pubkey,
        createdAt: event.created_at,
        blindedTag,
        innerHash,
        ackedRelays: [...acked],
        attemptedRelays: targets,
      };
    },

    async fetchSealedBlocks({ tagKey, sinceSec = 0, nowMs = Date.now() }) {
      const blindedTags = await getSubscriptionDayTags(tagKey, nowMs);
      const targets = health.selectRelays(pool, {
        limit: Math.min(pool.length, 8),
        nowMs,
        hasProxy,
      });
      const results = await Promise.allSettled(
        targets.map((url) => fetchFromSingleRelay(url, blindedTags, sinceSec)),
      );
      const dedup = new Map();
      let healthyCount = 0;
      for (const r of results) {
        if (r.status === "fulfilled") {
          healthyCount += 1;
          for (const item of r.value) {
            const existing = dedup.get(item.innerHash);
            if (!existing) {
              dedup.set(item.innerHash, {
                innerHash: item.innerHash,
                ciphertext: item.ciphertext,
                iv: item.iv,
                createdAtSec: item.createdAtSec,
                eventId: item.eventId,
                relays: [item.relay],
              });
            } else if (!existing.relays.includes(item.relay)) {
              existing.relays.push(item.relay);
            }
          }
        }
      }
      const blocks = Array.from(dedup.values()).sort((a, b) => {
        if (a.createdAtSec !== b.createdAtSec) return a.createdAtSec - b.createdAtSec;
        return a.innerHash.localeCompare(b.innerHash);
      });
      return {
        blocks,
        queriedRelays: targets.length,
        healthyRelays: healthyCount,
        blindedTags,
      };
    },

    close() {
      for (const sock of sockets.values()) {
        sock.close();
      }
      sockets.clear();
      connecting.clear();
    },
  };
}
