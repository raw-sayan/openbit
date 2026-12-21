#!/usr/bin/env node
/**
 * OpenBit zero-cloud blind relay server (Node 22+, zero external dependencies).
 *
 * NOTE: This is a single untrusted/blind append-only storage relay — NOT a
 * decentralized consensus network. It stores ONLY opaque room fingerprints,
 * blinded per-block tags, and AES-256-GCM ciphertexts.
 *
 * Usage:
 *   node relay/server.mjs [--port 8787] [--host 127.0.0.1] [--ephemeral] [--data ./openbit-relay.json] [--trust-proxy 127.0.0.1]
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VALID_KINDS = new Set(["msg", "pay", "location", "event", "panic", "system", "rekey"]);
const DEFAULT_MAX_ROOMS = 2000;
const DEFAULT_MAX_BLOCKS_PER_ROOM = 10000;
const DEFAULT_MAX_TOTAL_BLOCKS = 50000;
const DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_CHARS = 32768;
const MAX_HTTP_BODY_BYTES = 65536;
const MAX_RATE_BUCKETS = 10000;
const MAX_POW_REPLAY = 20000;
const MAX_COMMIT_REPLAY = 10000;
const MIN_TTL_SEC = 1;
const MAX_TTL_SEC = 86400;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX32_RE = /^[0-9a-f]{32}$/i;

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

function hasForbiddenKeys(val, depth = 0) {
  if (depth > 8 || val === null || typeof val !== "object") return false;
  if (Array.isArray(val)) {
    return val.some((item) => hasForbiddenKeys(item, depth + 1));
  }
  for (const key of Object.getOwnPropertyNames(val)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasForbiddenKeys(val[key], depth + 1)) return true;
  }
  return false;
}

function normalizeIp(raw) {
  const s = String(raw ?? "").trim();
  if (s.startsWith("::ffff:")) return s.slice(7);
  return s || "unknown";
}

function blockByteEstimate(b) {
  if (!b || typeof b !== "object") return 0;
  return (
    String(b.ciphertext ?? "").length +
    String(b.iv ?? "").length +
    String(b.alias ?? "").length +
    256
  );
}

/**
 * Create an isolated in-memory/file-backed blind ledger engine.
 * Exported for unit testing and standalone execution.
 */
export function createBlindRelay({
  dataFile = null,
  powDifficulty = 4,
  rateLimits = {},
  quotas = {},
  trustedProxies = [],
} = {}) {
  const limits = {
    probePerIpPerMin: rateLimits.probePerIpPerMin ?? 12,
    probeGlobalPerMin: rateLimits.probeGlobalPerMin ?? 60,
    createPerIpPerMin: rateLimits.createPerIpPerMin ?? 5,
    createGlobalPerMin: rateLimits.createGlobalPerMin ?? 30,
    verifyPerIpPerMin: rateLimits.verifyPerIpPerMin ?? 10,
    verifyGlobalPerMin: rateLimits.verifyGlobalPerMin ?? 120,
    fetchPerIpPerMin: rateLimits.fetchPerIpPerMin ?? 180,
    fetchGlobalPerMin: rateLimits.fetchGlobalPerMin ?? 1000,
    commitPerIpPerMin: rateLimits.commitPerIpPerMin ?? 60,
    commitPerRoomPerMin: rateLimits.commitPerRoomPerMin ?? 120,
    commitGlobalPerMin: rateLimits.commitGlobalPerMin ?? 600,
    verifyChainPerIpPerMin: rateLimits.verifyChainPerIpPerMin ?? 30,
    rpcPerIpPerMin: rateLimits.rpcPerIpPerMin ?? 240,
  };

  const quota = {
    maxRooms: quotas.maxRooms ?? DEFAULT_MAX_ROOMS,
    maxBlocksPerRoom: quotas.maxBlocksPerRoom ?? DEFAULT_MAX_BLOCKS_PER_ROOM,
    maxTotalBlocks: quotas.maxTotalBlocks ?? DEFAULT_MAX_TOTAL_BLOCKS,
    maxTotalBytes: quotas.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES,
  };

  const trustedProxySet = new Set(trustedProxies.map((ip) => normalizeIp(ip)).filter(Boolean));

  /** @type {Map<string, { id: string, code_hash: string, label: string, genesis_hash: string, created_at: string }>} */
  const rooms = new Map();
  /** @type {Map<string, Array<any>>} */
  const blocksByRoom = new Map();
  /** @type {Map<string, { verifierHash: string, decoyVerifierHash: string | null, primaryCodeHash: string | null, decoyCodeHash: string | null, kdfVersion: number, kdfSalt: string | null, failCount: number, lockCount: number, lockedUntilMs: number | null, createdAt: string }>} */
  const gates = new Map();
  /** @type {Set<string>} */
  const gatedCodeHashes = new Set();
  /** @type {Map<string, number[]>} */
  const rateWindows = new Map();
  /** @type {Map<string, number>} */
  const powReplay = new Map();
  /** @type {Map<string, number>} */
  const commitReplay = new Map();

  let totalBlocks = 0;
  let totalBytes = 0;

  function rpcError(message, statusCode = 400) {
    const err = new Error(message);
    err.statusCode = statusCode;
    return err;
  }

  function pruneBoundedMap(map, nowMs, maxSize) {
    for (const [k, exp] of map.entries()) {
      if (exp <= nowMs) map.delete(k);
    }
    while (map.size >= maxSize) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  function consumeRateLimit(bucket, maxHits, windowMs = 60_000, nowMs = Date.now()) {
    if (!Number.isFinite(maxHits) || maxHits <= 0) return;
    const cutoff = nowMs - windowMs;
    if (!rateWindows.has(bucket) && rateWindows.size >= MAX_RATE_BUCKETS) {
      for (const [k, timestamps] of rateWindows.entries()) {
        const freshList = timestamps.filter((t) => t > cutoff);
        if (freshList.length === 0) rateWindows.delete(k);
        else rateWindows.set(k, freshList);
        if (rateWindows.size < MAX_RATE_BUCKETS) break;
      }
      if (rateWindows.size >= MAX_RATE_BUCKETS) {
        const oldestKey = rateWindows.keys().next().value;
        if (oldestKey !== undefined) rateWindows.delete(oldestKey);
      }
    }
    const arr = rateWindows.get(bucket) ?? [];
    const fresh = arr.filter((t) => t > cutoff);
    if (fresh.length >= maxHits) {
      rateWindows.set(bucket, fresh);
      throw rpcError("Rate limit exceeded — retry shortly", 429);
    }
    fresh.push(nowMs);
    rateWindows.set(bucket, fresh);
  }

  function assertValidPow(op, targetId, powTs, powNonce, nowMs = Date.now()) {
    if (powDifficulty <= 0) return;
    const ts = Number(powTs);
    const nonce = Number(powNonce);
    if (!Number.isInteger(ts) || !Number.isInteger(nonce) || nonce < 0) {
      throw rpcError("Valid client proof-of-work (p_pow_ts, p_pow_nonce) required", 400);
    }
    const nowSec = Math.floor(nowMs / 1000);
    if (Math.abs(nowSec - ts) > 180) {
      throw rpcError("Client proof-of-work expired", 400);
    }
    const cleanTarget = String(targetId ?? "").toLowerCase();
    const digest = sha256(`openbit:pow:v1|${op}|${cleanTarget}|${ts}|${nonce}`);
    if (!digest.startsWith("0".repeat(powDifficulty))) {
      throw rpcError("Invalid client proof-of-work", 400);
    }
    pruneBoundedMap(powReplay, nowMs, MAX_POW_REPLAY);
    const replayKey = `${op}|${cleanTarget}|${ts}|${nonce}`;
    if (powReplay.has(replayKey)) {
      throw rpcError("Proof-of-work already redeemed", 429);
    }
    powReplay.set(replayKey, nowMs + 240_000);
  }

  function recomputeStorageAccounting() {
    let blocks = 0;
    let bytes = 0;
    for (const list of blocksByRoom.values()) {
      blocks += list.length;
      for (const b of list) {
        bytes += blockByteEstimate(b);
      }
    }
    totalBlocks = blocks;
    totalBytes = bytes;
  }

  function evictStaleRooms(nowMs = Date.now()) {
    const staleCutoff = nowMs - 24 * 60 * 60 * 1000;
    let evicted = 0;
    for (const [fp, room] of rooms.entries()) {
      const list = blocksByRoom.get(room.id) ?? [];
      const hasLiveBlock = list.some(
        (b) => b.ciphertext !== "__shredded__" && (b.expires_at === null || b.expires_at > nowMs),
      );
      const createdMs = Date.parse(room.created_at);
      if (!hasLiveBlock && Number.isFinite(createdMs) && createdMs < staleCutoff) {
        if (gatedCodeHashes.has(fp)) {
          for (const [gid, g] of gates.entries()) {
            if (g.primaryCodeHash === fp || g.decoyCodeHash === fp) {
              const gCreated = Date.parse(g.createdAt);
              if (Number.isFinite(gCreated) && gCreated < staleCutoff) {
                for (const branchFp of [g.primaryCodeHash, g.decoyCodeHash]) {
                  if (!branchFp) continue;
                  const branchRoom = rooms.get(branchFp);
                  if (branchRoom) blocksByRoom.delete(branchRoom.id);
                  rooms.delete(branchFp);
                  gatedCodeHashes.delete(branchFp);
                }
                gates.delete(gid);
                evicted += 1;
              }
              break;
            }
          }
        } else {
          rooms.delete(fp);
          blocksByRoom.delete(room.id);
          evicted += 1;
        }
        if (rooms.size < quota.maxRooms) break;
      }
    }
    if (gates.size >= quota.maxRooms) {
      for (const [gid, g] of gates.entries()) {
        const createdMs = Date.parse(g.createdAt);
        if (Number.isFinite(createdMs) && createdMs < staleCutoff) {
          for (const branchFp of [g.primaryCodeHash, g.decoyCodeHash]) {
            if (!branchFp) continue;
            const branchRoom = rooms.get(branchFp);
            if (branchRoom) blocksByRoom.delete(branchRoom.id);
            rooms.delete(branchFp);
            gatedCodeHashes.delete(branchFp);
          }
          gates.delete(gid);
          evicted += 1;
          if (gates.size < quota.maxRooms) break;
        }
      }
    }
    if (evicted > 0) recomputeStorageAccounting();
    return evicted;
  }

  function load() {
    if (!dataFile || !fs.existsSync(dataFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(dataFile, "utf8"));
      if (hasForbiddenKeys(parsed)) return;
      if (Array.isArray(parsed?.rooms)) {
        for (const r of parsed.rooms) {
          if (
            r &&
            typeof r === "object" &&
            typeof r.code_hash === "string" &&
            HEX64_RE.test(r.code_hash) &&
            typeof r.id === "string" &&
            UUID_RE.test(r.id) &&
            typeof r.genesis_hash === "string" &&
            HEX64_RE.test(r.genesis_hash) &&
            rooms.size < quota.maxRooms
          ) {
            rooms.set(r.code_hash.toLowerCase(), {
              id: r.id,
              code_hash: r.code_hash.toLowerCase(),
              label: "sealed",
              genesis_hash: r.genesis_hash.toLowerCase(),
              created_at:
                typeof r.created_at === "string" ? r.created_at : new Date().toISOString(),
            });
          }
        }
      }
      if (parsed?.blocks && typeof parsed.blocks === "object" && !Array.isArray(parsed.blocks)) {
        for (const [k, list] of Object.entries(parsed.blocks)) {
          if (FORBIDDEN_KEYS.has(k) || !UUID_RE.test(k) || !Array.isArray(list)) continue;
          const sanitized = [];
          for (const b of list.slice(0, quota.maxBlocksPerRoom)) {
            if (!b || typeof b !== "object") continue;
            if (totalBlocks >= quota.maxTotalBlocks || totalBytes >= quota.maxTotalBytes) break;
            const copy = {
              id: typeof b.id === "string" ? b.id : randomUUID(),
              height: Number.isInteger(b.height) ? b.height : sanitized.length + 1,
              alias: typeof b.alias === "string" ? b.alias.slice(0, 32) : "sealed",
              kind: typeof b.kind === "string" && VALID_KINDS.has(b.kind) ? b.kind : "msg",
              ciphertext: typeof b.ciphertext === "string" ? b.ciphertext : "",
              iv: typeof b.iv === "string" ? b.iv : "",
              prev_hash: typeof b.prev_hash === "string" ? b.prev_hash : "",
              hash: typeof b.hash === "string" ? b.hash : "",
              nonce: Number.isInteger(b.nonce) ? b.nonce : 0,
              created_at:
                typeof b.created_at === "string" ? b.created_at : new Date().toISOString(),
              expires_at:
                typeof b.expires_at === "number" && Number.isFinite(b.expires_at)
                  ? b.expires_at
                  : null,
              hash_version: Number.isInteger(b.hash_version) ? b.hash_version : 1,
              ...(typeof b._ts === "string" ? { _ts: b._ts } : {}),
              ...(typeof b._ts_ms === "number" ? { _ts_ms: b._ts_ms } : {}),
            };
            totalBlocks += 1;
            totalBytes += blockByteEstimate(copy);
            sanitized.push(copy);
          }
          blocksByRoom.set(k, sanitized);
        }
      }
      if (Array.isArray(parsed?.gates)) {
        for (const g of parsed.gates) {
          if (
            g &&
            typeof g === "object" &&
            typeof g.gate_id === "string" &&
            HEX64_RE.test(g.gate_id) &&
            typeof g.verifierHash === "string" &&
            HEX64_RE.test(g.verifierHash) &&
            gates.size < quota.maxRooms
          ) {
            const pHash =
              typeof g.primaryCodeHash === "string" && HEX64_RE.test(g.primaryCodeHash)
                ? g.primaryCodeHash.toLowerCase()
                : null;
            const dHash =
              typeof g.decoyCodeHash === "string" && HEX64_RE.test(g.decoyCodeHash)
                ? g.decoyCodeHash.toLowerCase()
                : null;
            if (pHash) gatedCodeHashes.add(pHash);
            if (dHash) gatedCodeHashes.add(dHash);
            gates.set(g.gate_id.toLowerCase(), {
              verifierHash: g.verifierHash.toLowerCase(),
              decoyVerifierHash:
                typeof g.decoyVerifierHash === "string" && HEX64_RE.test(g.decoyVerifierHash)
                  ? g.decoyVerifierHash.toLowerCase()
                  : null,
              primaryCodeHash: pHash,
              decoyCodeHash: dHash,
              kdfVersion: Number.isInteger(g.kdfVersion) ? g.kdfVersion : 3,
              kdfSalt: typeof g.kdfSalt === "string" && HEX32_RE.test(g.kdfSalt) ? g.kdfSalt : null,
              failCount: Number.isInteger(g.failCount) && g.failCount >= 0 ? g.failCount : 0,
              lockCount: Number.isInteger(g.lockCount) && g.lockCount >= 0 ? g.lockCount : 0,
              lockedUntilMs:
                typeof g.lockedUntilMs === "number" && Number.isFinite(g.lockedUntilMs)
                  ? g.lockedUntilMs
                  : null,
              createdAt: typeof g.createdAt === "string" ? g.createdAt : new Date().toISOString(),
            });
          }
        }
      }
    } catch {
      /* ignore corrupt snapshot */
    }
  }

  function persist() {
    if (!dataFile) return;
    const dir = path.dirname(dataFile);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const obj = {
      v: 2,
      rooms: Array.from(rooms.values()),
      blocks: Object.fromEntries(blocksByRoom.entries()),
      gates: Array.from(gates.entries()).map(([gate_id, g]) => ({ gate_id, ...g })),
    };
    const tmpFile = `${dataFile}.tmp.${process.pid}.${Date.now()}`;
    const fd = fs.openSync(tmpFile, "w", 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(obj), "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpFile, dataFile);
  }

  function purgeExpired(nowMs = Date.now()) {
    let removed = 0;
    for (const [roomId, list] of blocksByRoom.entries()) {
      for (const b of list) {
        if (b.expires_at !== null && b.expires_at <= nowMs && b.ciphertext !== "__shredded__") {
          const oldBytes = blockByteEstimate(b);
          b.ciphertext = "__shredded__";
          b.iv = "";
          b.alias = "shredded";
          delete b._seed;
          totalBytes = Math.max(0, totalBytes - oldBytes + blockByteEstimate(b));
          removed += 1;
        }
      }
      blocksByRoom.set(roomId, list);
    }
    if (removed > 0) persist();
    return removed;
  }

  function createOrLoadRoom(fp) {
    let room = rooms.get(fp);
    if (!room) {
      if (rooms.size >= quota.maxRooms) {
        evictStaleRooms();
      }
      if (rooms.size >= quota.maxRooms) {
        throw rpcError("relay room capacity reached", 429);
      }
      room = {
        id: randomUUID(),
        code_hash: fp,
        label: "sealed",
        genesis_hash: sha256(`genesis:${fp}`),
        created_at: new Date().toISOString(),
      };
      rooms.set(fp, room);
      blocksByRoom.set(room.id, []);
      persist();
    }
    const list = blocksByRoom.get(room.id) ?? [];
    const height = list.length > 0 ? list[list.length - 1].height : 0;
    return [
      {
        id: room.id,
        label: room.label,
        genesis_hash: room.genesis_hash,
        created_at: room.created_at,
        height,
      },
    ];
  }

  function joinRoom({ p_code_hash, p_pow_ts, p_pow_nonce }, clientKey = "local") {
    if (typeof p_code_hash !== "string" || !HEX64_RE.test(p_code_hash)) {
      throw rpcError("invalid room fingerprint", 400);
    }
    const fp = p_code_hash.toLowerCase();
    assertValidPow("join_room", fp, p_pow_ts, p_pow_nonce);
    if (gatedCodeHashes.has(fp)) {
      throw rpcError("Channel is passcode-protected — use verify_gate_and_join", 403);
    }
    if (!rooms.has(fp)) {
      consumeRateLimit(`create:ip:${clientKey}`, limits.createPerIpPerMin);
      consumeRateLimit("create:global", limits.createGlobalPerMin);
    }
    return createOrLoadRoom(fp);
  }

  function probeGate({ p_gate_id, p_pow_ts, p_pow_nonce }, clientKey = "local") {
    if (typeof p_gate_id !== "string" || !HEX64_RE.test(p_gate_id)) {
      throw rpcError("invalid gate id", 400);
    }
    const gateId = p_gate_id.toLowerCase();
    consumeRateLimit(`probe:ip:${clientKey}`, limits.probePerIpPerMin);
    consumeRateLimit("probe:global", limits.probeGlobalPerMin);
    assertValidPow("probe_gate", gateId, p_pow_ts, p_pow_nonce);

    const gate = gates.get(gateId);
    if (!gate) {
      return [{ exists: false, locked_seconds: 0, kdf_version: 4, kdf_salt: null }];
    }
    const now = Date.now();
    const lockedSeconds =
      gate.lockedUntilMs && gate.lockedUntilMs > now
        ? Math.ceil((gate.lockedUntilMs - now) / 1000)
        : 0;
    return [
      {
        exists: true,
        locked_seconds: lockedSeconds,
        kdf_version: gate.kdfVersion ?? 3,
        kdf_salt: gate.kdfSalt ?? null,
      },
    ];
  }

  function claimGateAndJoin(
    {
      p_gate_id,
      p_verifier,
      p_code_hash,
      p_decoy_verifier = null,
      p_decoy_code_hash = null,
      p_kdf_version = 3,
      p_kdf_salt = null,
      p_pow_ts,
      p_pow_nonce,
    },
    clientKey = "local",
  ) {
    if (typeof p_gate_id !== "string" || !HEX64_RE.test(p_gate_id)) {
      throw rpcError("invalid gate id", 400);
    }
    if (typeof p_verifier !== "string" || !HEX64_RE.test(p_verifier)) {
      throw rpcError("invalid gate verifier", 400);
    }
    if (typeof p_code_hash !== "string" || !HEX64_RE.test(p_code_hash)) {
      throw rpcError("invalid room fingerprint", 400);
    }
    const kdfVersion = p_kdf_version === 4 ? 4 : 3;
    const kdfSalt =
      kdfVersion === 4
        ? typeof p_kdf_salt === "string" && HEX32_RE.test(p_kdf_salt)
          ? p_kdf_salt.toLowerCase()
          : (() => {
              throw rpcError("invalid kdf salt for v4 gate", 400);
            })()
        : null;

    const hasDecoy = p_decoy_verifier !== null && p_decoy_verifier !== undefined;
    if (hasDecoy) {
      if (typeof p_decoy_verifier !== "string" || !HEX64_RE.test(p_decoy_verifier)) {
        throw rpcError("invalid decoy gate verifier", 400);
      }
      if (typeof p_decoy_code_hash !== "string" || !HEX64_RE.test(p_decoy_code_hash)) {
        throw rpcError("invalid decoy room fingerprint", 400);
      }
      if (p_decoy_verifier.toLowerCase() === p_verifier.toLowerCase()) {
        throw rpcError("decoy passcode must differ from primary passcode", 400);
      }
      if (p_decoy_code_hash.toLowerCase() === p_code_hash.toLowerCase()) {
        throw rpcError("decoy room fingerprint must differ from primary", 400);
      }
    }

    const gateId = p_gate_id.toLowerCase();
    const primaryFp = p_code_hash.toLowerCase();
    const decoyFp = hasDecoy ? p_decoy_code_hash.toLowerCase() : null;

    consumeRateLimit(`create:ip:${clientKey}`, limits.createPerIpPerMin);
    consumeRateLimit("create:global", limits.createGlobalPerMin);
    assertValidPow("claim_gate_and_join", gateId, p_pow_ts, p_pow_nonce);

    if (gates.has(gateId)) {
      throw rpcError("channel already exists — enter creator passcode", 409);
    }
    if (rooms.has(primaryFp) || (decoyFp && rooms.has(decoyFp))) {
      throw rpcError("room fingerprint already bound", 409);
    }
    if (gates.size >= quota.maxRooms) {
      evictStaleRooms();
    }
    if (gates.size >= quota.maxRooms) {
      throw rpcError("relay room capacity reached", 429);
    }

    const joined = createOrLoadRoom(primaryFp);
    gatedCodeHashes.add(primaryFp);
    if (decoyFp) {
      createOrLoadRoom(decoyFp);
      gatedCodeHashes.add(decoyFp);
    }
    gates.set(gateId, {
      verifierHash: sha256(`bitchain-gate:${p_verifier.toLowerCase()}`),
      decoyVerifierHash: hasDecoy
        ? sha256(`bitchain-gate:${p_decoy_verifier.toLowerCase()}`)
        : null,
      primaryCodeHash: primaryFp,
      decoyCodeHash: decoyFp,
      kdfVersion,
      kdfSalt,
      failCount: 0,
      lockCount: 0,
      lockedUntilMs: null,
      createdAt: new Date().toISOString(),
    });
    persist();
    return joined;
  }

  function verifyGateAndJoin(
    { p_gate_id, p_verifier, p_code_hash, p_pow_ts, p_pow_nonce },
    clientKey = "local",
  ) {
    if (typeof p_gate_id !== "string" || !HEX64_RE.test(p_gate_id)) {
      throw rpcError("invalid gate id", 400);
    }
    if (typeof p_verifier !== "string" || !HEX64_RE.test(p_verifier)) {
      throw rpcError("invalid gate verifier", 400);
    }
    if (typeof p_code_hash !== "string" || !HEX64_RE.test(p_code_hash)) {
      throw rpcError("invalid room fingerprint", 400);
    }
    const gateId = p_gate_id.toLowerCase();
    const candidateFp = p_code_hash.toLowerCase();
    consumeRateLimit(`verify:ip:${clientKey}`, limits.verifyPerIpPerMin);
    consumeRateLimit("verify:global", limits.verifyGlobalPerMin);
    assertValidPow("verify_gate_and_join", gateId, p_pow_ts, p_pow_nonce);

    const gate = gates.get(gateId);
    if (!gate) {
      // Uniform auth failure so callers cannot distinguish unclaimed vs wrong passcode via verify endpoint
      throw rpcError("Wrong channel passcode — access denied", 403);
    }
    const now = Date.now();
    if (gate.lockedUntilMs && gate.lockedUntilMs > now) {
      const waitSec = Math.ceil((gate.lockedUntilMs - now) / 1000);
      throw rpcError(`Too many wrong passcodes — retry in ${waitSec}s`, 429);
    }

    const candBuf = Buffer.from(sha256(`bitchain-gate:${p_verifier.toLowerCase()}`), "hex");
    const primaryMatch = timingSafeEqual(candBuf, Buffer.from(gate.verifierHash, "hex"));
    const decoyMatch = gate.decoyVerifierHash
      ? timingSafeEqual(candBuf, Buffer.from(gate.decoyVerifierHash, "hex"))
      : false;

    // Server-enforced gate-to-room binding: client cannot inject arbitrary p_code_hash
    const boundPrimaryOk = !gate.primaryCodeHash || candidateFp === gate.primaryCodeHash;
    const boundDecoyOk = !gate.decoyCodeHash || candidateFp === gate.decoyCodeHash;
    const validBranch = (primaryMatch && boundPrimaryOk) || (decoyMatch && boundDecoyOk);

    if (!validBranch) {
      gate.failCount = (gate.failCount || 0) + 1;
      if (gate.failCount % 5 === 0) {
        gate.lockCount = (gate.lockCount || 0) + 1;
        const lockSec = Math.min(60 * 2 ** (gate.lockCount - 1), 3600);
        gate.lockedUntilMs = now + lockSec * 1000;
      }
      persist();
      if (gate.lockedUntilMs && gate.lockedUntilMs > now) {
        const waitSec = Math.ceil((gate.lockedUntilMs - now) / 1000);
        throw rpcError(`Wrong channel passcode — locked for ${waitSec}s`, 429);
      }
      throw rpcError("Wrong channel passcode — access denied", 403);
    }

    gate.failCount = 0;
    gate.lockCount = 0;
    gate.lockedUntilMs = null;
    persist();

    const targetFp = primaryMatch
      ? (gate.primaryCodeHash ?? candidateFp)
      : (gate.decoyCodeHash ?? candidateFp);
    return createOrLoadRoom(targetFp);
  }

  function fetchBlocks({ p_code_hash, p_after = 0 }, clientKey = "local") {
    consumeRateLimit(`fetch:ip:${clientKey}`, limits.fetchPerIpPerMin);
    consumeRateLimit("fetch:global", limits.fetchGlobalPerMin);
    purgeExpired();
    const fp = String(p_code_hash ?? "").toLowerCase();
    if (!HEX64_RE.test(fp)) throw rpcError("invalid room fingerprint", 400);
    const room = rooms.get(fp);
    if (!room) throw rpcError("room not found", 404);
    const parsedAfter = Number(p_after ?? 0);
    const after = Number.isFinite(parsedAfter) && parsedAfter >= 0 ? Math.floor(parsedAfter) : 0;
    const list = blocksByRoom.get(room.id) ?? [];
    return list
      .filter((b) => b.height > after)
      .slice(0, 500)
      .map((b) => ({
        id: b.id,
        height: b.height,
        alias: b.alias,
        kind: b.kind,
        ciphertext: b.ciphertext,
        iv: b.iv,
        prev_hash: b.prev_hash,
        hash: b.hash,
        nonce: b.nonce,
        created_at: b.created_at,
        hash_version: b.hash_version ?? 1,
        shredded: b.ciphertext === "__shredded__",
      }));
  }

  function commitBlock(
    {
      p_code_hash,
      p_alias,
      p_ciphertext,
      p_iv,
      p_kind = "msg",
      p_ttl_seconds = null,
      p_expected_height = null,
    },
    clientKey = "local",
  ) {
    const fp = String(p_code_hash ?? "").toLowerCase();
    if (!HEX64_RE.test(fp)) {
      throw rpcError("invalid room fingerprint", 400);
    }
    consumeRateLimit(`commit:ip:${clientKey}`, limits.commitPerIpPerMin);
    consumeRateLimit(`commit:room:${fp}`, limits.commitPerRoomPerMin);
    consumeRateLimit("commit:global", limits.commitGlobalPerMin);

    if (
      typeof p_ciphertext !== "string" ||
      p_ciphertext.length === 0 ||
      p_ciphertext.length > MAX_CIPHERTEXT_CHARS ||
      p_ciphertext === "__shredded__"
    ) {
      throw rpcError("invalid payload", 400);
    }
    if (typeof p_alias !== "string" || p_alias.length === 0 || p_alias.length > 32) {
      throw rpcError("invalid alias", 400);
    }
    if (!VALID_KINDS.has(p_kind)) {
      throw rpcError("invalid block kind", 400);
    }
    if (
      typeof p_iv !== "string" ||
      p_iv.length === 0 ||
      p_iv.length > 128 ||
      !/^[A-Za-z0-9+/=_-]+$/.test(p_iv)
    ) {
      throw rpcError("invalid iv", 400);
    }
    if (p_ttl_seconds !== null && p_ttl_seconds !== undefined) {
      if (
        typeof p_ttl_seconds !== "number" ||
        !Number.isFinite(p_ttl_seconds) ||
        p_ttl_seconds < MIN_TTL_SEC ||
        p_ttl_seconds > MAX_TTL_SEC
      ) {
        throw rpcError("invalid ttl", 400);
      }
    }

    const room = rooms.get(fp);
    if (!room) throw rpcError("room not found", 404);

    const nowMs = Date.now();
    purgeExpired(nowMs);
    pruneBoundedMap(commitReplay, nowMs, MAX_COMMIT_REPLAY);
    const replayHash = sha256(`${fp}|${p_ciphertext}|${p_iv}`);
    if (commitReplay.has(replayHash)) {
      throw rpcError("duplicate block commit rejected", 409);
    }

    const list = blocksByRoom.get(room.id) ?? [];
    if (list.length >= quota.maxBlocksPerRoom) {
      throw rpcError("room block limit reached", 429);
    }
    if (totalBlocks >= quota.maxTotalBlocks || totalBytes >= quota.maxTotalBytes) {
      evictStaleRooms(nowMs);
      if (totalBlocks >= quota.maxTotalBlocks || totalBytes >= quota.maxTotalBytes) {
        throw rpcError("relay storage quota reached", 429);
      }
    }

    const prev = list.length > 0 ? list[list.length - 1] : null;
    const currentHeight = prev ? prev.height : 0;
    if (p_expected_height !== null && p_expected_height !== undefined) {
      if (!Number.isInteger(p_expected_height) || p_expected_height !== currentHeight) {
        throw rpcError("chain height conflict — refresh before committing", 409);
      }
    }

    const height = currentHeight + 1;
    const prevHash = prev ? prev.hash : room.genesis_hash;
    const createdMs = nowMs;
    const createdAt = new Date(createdMs).toISOString();
    const seed = `openbit:block:v2|${prevHash}|${height}|${p_alias}|${p_kind}|${p_ciphertext}|${p_iv}|${createdMs}`;

    let nonce = 0;
    let hash = "";
    while (nonce <= 65536) {
      hash = sha256(`${seed}|${nonce}`);
      if (hash.startsWith("00")) break;
      nonce += 1;
    }

    const ttlSec =
      typeof p_ttl_seconds === "number" && Number.isFinite(p_ttl_seconds) && p_ttl_seconds > 0
        ? Math.min(Math.max(Math.round(p_ttl_seconds), MIN_TTL_SEC), MAX_TTL_SEC)
        : null;

    const row = {
      id: randomUUID(),
      height,
      alias: p_alias,
      kind: p_kind,
      ciphertext: p_ciphertext,
      iv: p_iv,
      prev_hash: prevHash,
      hash,
      nonce,
      created_at: createdAt,
      expires_at: ttlSec ? createdMs + ttlSec * 1000 : null,
      hash_version: 2,
      _ts_ms: createdMs,
    };
    list.push(row);
    blocksByRoom.set(room.id, list);
    totalBlocks += 1;
    totalBytes += blockByteEstimate(row);
    commitReplay.set(replayHash, nowMs + 60_000);
    persist();
    return [{ id: row.id, height, hash, prev_hash: prevHash, nonce, created_at: createdAt }];
  }

  function verifyChain({ p_code_hash }, clientKey = "local") {
    consumeRateLimit(`verify_chain:ip:${clientKey}`, limits.verifyChainPerIpPerMin);
    const fp = String(p_code_hash ?? "").toLowerCase();
    if (!HEX64_RE.test(fp)) throw rpcError("invalid room fingerprint", 400);
    const room = rooms.get(fp);
    if (!room) throw rpcError("room not found", 404);
    const list = blocksByRoom.get(room.id) ?? [];
    let prev = room.genesis_hash;
    let count = 0;
    for (const b of list) {
      count += 1;
      if (b.prev_hash !== prev || b.height !== count) {
        return [{ valid: false, blocks: count, broken_at: b.height }];
      }
      if (b.ciphertext === "__shredded__" || !b.ciphertext) {
        if (!HEX64_RE.test(String(b.hash ?? ""))) {
          return [{ valid: false, blocks: count, broken_at: b.height }];
        }
      } else if ((b.hash_version ?? 1) === 2) {
        const tsMs = Number.isFinite(b._ts_ms) ? b._ts_ms : Date.parse(b.created_at);
        const seed = `openbit:block:v2|${b.prev_hash}|${b.height}|${b.alias}|${b.kind}|${b.ciphertext}|${b.iv}|${tsMs}|${b.nonce}`;
        if (sha256(seed) !== b.hash) {
          return [{ valid: false, blocks: count, broken_at: b.height }];
        }
      } else if (typeof b._ts === "string") {
        const seed = `${b.prev_hash}|${b.height}|${b.alias}|${b.kind}|${b.ciphertext}|${b.iv}|${b._ts}|${b.nonce}`;
        if (sha256(seed) !== b.hash) {
          return [{ valid: false, blocks: count, broken_at: b.height }];
        }
      }
      prev = b.hash;
    }
    return [{ valid: true, blocks: count, broken_at: null }];
  }

  function resolveClientIp(req) {
    const remoteIp = normalizeIp(req.socket?.remoteAddress);
    if (trustedProxySet.size > 0 && trustedProxySet.has(remoteIp)) {
      const xff = req.headers["x-forwarded-for"];
      const xffStr = Array.isArray(xff) ? xff[0] : xff;
      if (typeof xffStr === "string" && xffStr.trim()) {
        const hops = xffStr
          .split(",")
          .map((s) => normalizeIp(s))
          .filter(Boolean);
        for (let i = hops.length - 1; i >= 0; i--) {
          if (!trustedProxySet.has(hops[i])) {
            return hops[i];
          }
        }
        return hops[0] || remoteIp;
      }
    }
    return remoteIp;
  }

  load();

  async function handleHttp(req, res) {
    let url;
    try {
      url = new URL(req.url ?? "/", "http://localhost");
    } catch {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid request URL" }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, rooms: rooms.size, blocks: totalBlocks }));
      return;
    }
    if (req.method !== "POST" || !url.pathname.startsWith("/rpc/")) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }

    const op = url.pathname.slice("/rpc/".length);
    const chunks = [];
    let size = 0;
    const bodyTimer = setTimeout(() => {
      try {
        req.destroy(new Error("Request body timeout"));
      } catch {
        /* ignore */
      }
    }, 10_000);

    try {
      for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_HTTP_BODY_BYTES) {
          clearTimeout(bodyTimer);
          res.writeHead(413, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Payload too large" }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      }
      clearTimeout(bodyTimer);
    } catch {
      clearTimeout(bodyTimer);
      if (!res.headersSent) {
        res.writeHead(408, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Request timeout" }));
      }
      return;
    }

    try {
      const clientKey = resolveClientIp(req);
      consumeRateLimit(`rpc:ip:${clientKey}`, limits.rpcPerIpPerMin);
      const rawBody = Buffer.concat(chunks).toString("utf8") || "{}";
      const body = JSON.parse(rawBody);
      if (!body || typeof body !== "object" || Array.isArray(body) || hasForbiddenKeys(body)) {
        throw rpcError("Invalid JSON request body", 400);
      }

      let out;
      if (op === "join_room") out = joinRoom(body, clientKey);
      else if (op === "probe_gate") out = probeGate(body, clientKey);
      else if (op === "claim_gate_and_join") out = claimGateAndJoin(body, clientKey);
      else if (op === "verify_gate_and_join") out = verifyGateAndJoin(body, clientKey);
      else if (op === "fetch_blocks") out = fetchBlocks(body, clientKey);
      else if (op === "commit_block") out = commitBlock(body, clientKey);
      else if (op === "verify_chain") out = verifyChain(body, clientKey);
      else {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: `Unknown RPC: ${op}` }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(out));
    } catch (err) {
      const isControlled =
        err && typeof err === "object" && "statusCode" in err && Number.isInteger(err.statusCode);
      const status = isControlled ? err.statusCode : err instanceof SyntaxError ? 400 : 500;
      const msg = isControlled
        ? err.message
        : err instanceof SyntaxError
          ? "Malformed JSON body"
          : "Internal server error";
      if (!res.headersSent) {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: msg }));
      }
    }
  }

  return {
    joinRoom,
    probeGate,
    claimGateAndJoin,
    verifyGateAndJoin,
    fetchBlocks,
    commitBlock,
    verifyChain,
    purgeExpired,
    persist,
    resolveClientIp,
    getStats: () => ({ rooms: rooms.size, totalBlocks, totalBytes, gates: gates.size }),
    handleHttp,
  };
}

const isDirectEntry =
  Boolean(process.argv[1]) &&
  path.basename(process.argv[1]) === "server.mjs" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectEntry) {
  const args = process.argv.slice(2);
  let port = 8787;
  let host = "127.0.0.1";
  let ephemeral = false;
  let dataFile = "./openbit-relay.json";
  const trustedProxies = (process.env.OPENBIT_TRUSTED_PROXIES ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--port" && args[i + 1]) port = Number(args[++i]);
    else if (args[i] === "--host" && args[i + 1]) host = args[++i];
    else if (args[i] === "--ephemeral") ephemeral = true;
    else if (args[i] === "--data" && args[i + 1]) dataFile = args[++i];
    else if (args[i] === "--trust-proxy" && args[i + 1]) trustedProxies.push(args[++i]);
  }

  const relay = createBlindRelay({
    dataFile: ephemeral ? null : dataFile,
    trustedProxies,
  });
  const purgeTimer = setInterval(() => relay.purgeExpired(), 30_000);
  purgeTimer.unref();

  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  server.requestTimeout = 10_000;
  server.headersTimeout = 5_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 40;
  server.maxConnections = 256;

  const shutdown = () => {
    clearInterval(purgeTimer);
    try {
      relay.persist();
    } catch {
      /* ignore */
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  server.listen(port, host, () => {
    console.log(
      `openbit blind relay listening on http://${host}:${port} (${ephemeral ? "RAM-only" : dataFile})`,
    );
  });
}
