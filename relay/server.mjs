#!/usr/bin/env node
/**
 * OpenBit zero-cloud blind relay server (Node 22, zero dependencies).
 *
 * Stores ONLY opaque room fingerprints, blinded per-block tags, and
 * AES-256-GCM ciphertexts. Ideal for self-hosting on a VPS or Tor .onion
 * hidden service with `--ephemeral` (RAM-only) or JSON file persistence.
 *
 * Usage:
 *   node relay/server.mjs [--port 8787] [--host 127.0.0.1] [--ephemeral] [--data ./openbit-relay.json]
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const VALID_KINDS = new Set(["msg", "pay", "location", "event", "panic", "system"]);
const MAX_ROOMS = 2000;
const MAX_BLOCKS_PER_ROOM = 10000;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

/**
 * Create an isolated in-memory/file-backed blind ledger engine.
 * Exported for unit testing and standalone execution.
 */
export function createBlindRelay({ dataFile = null, powDifficulty = 4, rateLimits = {} } = {}) {
  const limits = {
    probePerIpPerMin: rateLimits.probePerIpPerMin ?? 12,
    probeGlobalPerMin: rateLimits.probeGlobalPerMin ?? 60,
    createPerIpPerMin: rateLimits.createPerIpPerMin ?? 5,
    createGlobalPerMin: rateLimits.createGlobalPerMin ?? 30,
    verifyPerIpPerMin: rateLimits.verifyPerIpPerMin ?? 10,
    rpcPerIpPerMin: rateLimits.rpcPerIpPerMin ?? 240,
  };

  /** @type {Map<string, { id: string, code_hash: string, label: string, genesis_hash: string, created_at: string }>} */
  const rooms = new Map();
  /** @type {Map<string, Array<{ id: string, height: number, alias: string, kind: string, ciphertext: string, iv: string, prev_hash: string, hash: string, nonce: number, created_at: string, expires_at: number | null }>>} */
  const blocksByRoom = new Map();
  /** @type {Map<string, { verifierHash: string, decoyVerifierHash: string | null, failCount: number, lockCount: number, lockedUntilMs: number | null, createdAt: string }>} */
  const gates = new Map();
  /** @type {Map<string, number[]>} */
  const rateWindows = new Map();
  /** @type {Map<string, number>} */
  const powReplay = new Map();

  function rpcError(message, statusCode = 400) {
    const err = new Error(message);
    err.statusCode = statusCode;
    return err;
  }

  function consumeRateLimit(bucket, maxHits, windowMs = 60_000, nowMs = Date.now()) {
    if (!Number.isFinite(maxHits) || maxHits <= 0) return;
    const cutoff = nowMs - windowMs;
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
    for (const [k, exp] of powReplay.entries()) {
      if (exp <= nowMs) powReplay.delete(k);
    }
    const replayKey = `${op}|${cleanTarget}|${ts}|${nonce}`;
    if (powReplay.has(replayKey)) {
      throw rpcError("Proof-of-work already redeemed", 429);
    }
    powReplay.set(replayKey, nowMs + 240_000);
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
        rooms.delete(fp);
        blocksByRoom.delete(room.id);
        evicted += 1;
        if (rooms.size < MAX_ROOMS) break;
      }
    }
    if (gates.size >= MAX_ROOMS) {
      for (const [gid, g] of gates.entries()) {
        const createdMs = Date.parse(g.createdAt);
        if (Number.isFinite(createdMs) && createdMs < staleCutoff) {
          gates.delete(gid);
          if (gates.size < MAX_ROOMS) break;
        }
      }
    }
    return evicted;
  }

  function load() {
    if (!dataFile || !fs.existsSync(dataFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(dataFile, "utf8"));
      if (Array.isArray(parsed?.rooms)) {
        for (const r of parsed.rooms) {
          if (
            r &&
            typeof r === "object" &&
            typeof r.code_hash === "string" &&
            HEX64_RE.test(r.code_hash) &&
            typeof r.id === "string" &&
            UUID_RE.test(r.id) &&
            rooms.size < MAX_ROOMS
          ) {
            rooms.set(r.code_hash.toLowerCase(), {
              ...r,
              code_hash: r.code_hash.toLowerCase(),
              label: "sealed",
            });
          }
        }
      }
      if (parsed?.blocks && typeof parsed.blocks === "object" && !Array.isArray(parsed.blocks)) {
        for (const [k, list] of Object.entries(parsed.blocks)) {
          if (FORBIDDEN_KEYS.has(k) || !UUID_RE.test(k) || !Array.isArray(list)) continue;
          const sanitized = list.slice(0, MAX_BLOCKS_PER_ROOM).map((b) => {
            if (!b || typeof b !== "object") return b;
            const copy = { ...b };
            // Strip legacy _seed fields from pre-patch snapshots so shredded ciphertexts cannot linger
            delete copy._seed;
            return copy;
          });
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
            gates.size < MAX_ROOMS
          ) {
            gates.set(g.gate_id.toLowerCase(), {
              verifierHash: g.verifierHash.toLowerCase(),
              decoyVerifierHash:
                typeof g.decoyVerifierHash === "string" && HEX64_RE.test(g.decoyVerifierHash)
                  ? g.decoyVerifierHash.toLowerCase()
                  : null,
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
    const obj = {
      rooms: Array.from(rooms.values()),
      blocks: Object.fromEntries(blocksByRoom.entries()),
      gates: Array.from(gates.entries()).map(([gate_id, g]) => ({ gate_id, ...g })),
    };
    fs.writeFileSync(dataFile, JSON.stringify(obj), { mode: 0o600 });
  }

  function purgeExpired(nowMs = Date.now()) {
    let removed = 0;
    for (const [roomId, list] of blocksByRoom.entries()) {
      for (const b of list) {
        if (b.expires_at !== null && b.expires_at <= nowMs && b.ciphertext !== "__shredded__") {
          b.ciphertext = "__shredded__";
          b.iv = "";
          delete b._seed;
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
      if (rooms.size >= MAX_ROOMS) {
        evictStaleRooms();
      }
      if (rooms.size >= MAX_ROOMS) {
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
      return [{ exists: false, locked_seconds: 0 }];
    }
    const now = Date.now();
    const lockedSeconds =
      gate.lockedUntilMs && gate.lockedUntilMs > now
        ? Math.ceil((gate.lockedUntilMs - now) / 1000)
        : 0;
    return [{ exists: true, locked_seconds: lockedSeconds }];
  }

  function claimGateAndJoin(
    {
      p_gate_id,
      p_verifier,
      p_code_hash,
      p_decoy_verifier = null,
      p_decoy_code_hash = null,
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
    consumeRateLimit(`create:ip:${clientKey}`, limits.createPerIpPerMin);
    consumeRateLimit("create:global", limits.createGlobalPerMin);
    assertValidPow("claim_gate_and_join", gateId, p_pow_ts, p_pow_nonce);

    if (gates.has(gateId)) {
      throw rpcError("channel already exists — enter creator passcode", 409);
    }
    if (gates.size >= MAX_ROOMS) {
      evictStaleRooms();
    }
    if (gates.size >= MAX_ROOMS) {
      throw rpcError("relay room capacity reached", 429);
    }

    const joined = createOrLoadRoom(p_code_hash.toLowerCase());
    if (hasDecoy) {
      createOrLoadRoom(p_decoy_code_hash.toLowerCase());
    }
    gates.set(gateId, {
      verifierHash: sha256(`bitchain-gate:${p_verifier.toLowerCase()}`),
      decoyVerifierHash: hasDecoy
        ? sha256(`bitchain-gate:${p_decoy_verifier.toLowerCase()}`)
        : null,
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
    consumeRateLimit(`verify:ip:${clientKey}`, limits.verifyPerIpPerMin);
    assertValidPow("verify_gate_and_join", gateId, p_pow_ts, p_pow_nonce);

    const gate = gates.get(gateId);
    if (!gate) {
      throw rpcError("channel not claimed yet", 404);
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
    if (!primaryMatch && !decoyMatch) {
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
    return createOrLoadRoom(p_code_hash.toLowerCase());
  }

  function fetchBlocks({ p_code_hash, p_after = 0 }) {
    purgeExpired();
    const fp = String(p_code_hash ?? "").toLowerCase();
    const room = rooms.get(fp);
    if (!room) throw new Error("room not found");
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
        shredded: b.ciphertext === "__shredded__",
      }));
  }

  function commitBlock({
    p_code_hash,
    p_alias,
    p_ciphertext,
    p_iv,
    p_kind = "msg",
    p_ttl_seconds = null,
  }) {
    if (
      typeof p_ciphertext !== "string" ||
      p_ciphertext.length === 0 ||
      p_ciphertext.length > 32768
    ) {
      throw new Error("invalid payload");
    }
    if (typeof p_alias !== "string" || p_alias.length === 0 || p_alias.length > 32) {
      throw new Error("invalid alias");
    }
    if (!VALID_KINDS.has(p_kind)) {
      throw new Error("invalid block kind");
    }
    if (
      typeof p_iv !== "string" ||
      p_iv.length === 0 ||
      p_iv.length > 128 ||
      !/^[A-Za-z0-9+/=_-]+$/.test(p_iv)
    ) {
      throw new Error("invalid iv");
    }
    if (
      p_ttl_seconds !== null &&
      p_ttl_seconds !== undefined &&
      typeof p_ttl_seconds !== "number"
    ) {
      throw new Error("invalid ttl");
    }
    const fp = String(p_code_hash ?? "").toLowerCase();
    const room = rooms.get(fp);
    if (!room) throw new Error("room not found");

    const list = blocksByRoom.get(room.id) ?? [];
    if (list.length >= MAX_BLOCKS_PER_ROOM) {
      throw new Error("room block limit reached");
    }
    const prev = list.length > 0 ? list[list.length - 1] : null;
    const height = prev ? prev.height + 1 : 1;
    const prevHash = prev ? prev.hash : room.genesis_hash;
    const createdAt = new Date().toISOString();
    const epochSec = (Date.parse(createdAt) / 1000).toFixed(3);
    const seed = `${prevHash}|${height}|${p_alias}|${p_kind}|${p_ciphertext}|${p_iv}|${epochSec}`;

    let nonce = 0;
    let hash = "";
    while (nonce <= 65536) {
      hash = sha256(`${seed}|${nonce}`);
      if (hash.startsWith("00")) break;
      nonce += 1;
    }

    const ttlSec =
      typeof p_ttl_seconds === "number" && Number.isFinite(p_ttl_seconds) && p_ttl_seconds > 0
        ? Math.min(Math.round(p_ttl_seconds), 86400)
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
      expires_at: ttlSec ? Date.now() + ttlSec * 1000 : null,
      _ts: epochSec,
    };
    list.push(row);
    blocksByRoom.set(room.id, list);
    persist();
    return [{ id: row.id, height, hash, prev_hash: prevHash, nonce, created_at: createdAt }];
  }

  function verifyChain({ p_code_hash }) {
    const fp = String(p_code_hash ?? "").toLowerCase();
    const room = rooms.get(fp);
    if (!room) throw new Error("room not found");
    const list = blocksByRoom.get(room.id) ?? [];
    let prev = room.genesis_hash;
    let count = 0;
    for (const b of list) {
      count += 1;
      if (b.prev_hash !== prev) {
        return [{ valid: false, blocks: count, broken_at: b.height }];
      }
      if (b.ciphertext === "__shredded__") {
        if (!HEX64_RE.test(String(b.hash ?? ""))) {
          return [{ valid: false, blocks: count, broken_at: b.height }];
        }
      } else if (typeof b._ts === "string") {
        const seed = `${b.prev_hash}|${b.height}|${b.alias}|${b.kind}|${b.ciphertext}|${b.iv}|${b._ts}`;
        const expected = sha256(`${seed}|${b.nonce}`);
        if (expected !== b.hash) {
          return [{ valid: false, blocks: count, broken_at: b.height }];
        }
      }
      prev = b.hash;
    }
    return [{ valid: true, blocks: count, broken_at: null }];
  }

  load();

  async function handleHttp(req, res) {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (req.method === "GET" && url.pathname === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, rooms: rooms.size }));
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
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 65536) {
        res.writeHead(413, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Payload too large" }));
        return;
      }
      chunks.push(chunk);
    }
    try {
      const clientKey = req.socket?.remoteAddress || "unknown";
      consumeRateLimit(`rpc:ip:${clientKey}`, limits.rpcPerIpPerMin);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      let out;
      if (op === "join_room") out = joinRoom(body, clientKey);
      else if (op === "probe_gate") out = probeGate(body, clientKey);
      else if (op === "claim_gate_and_join") out = claimGateAndJoin(body, clientKey);
      else if (op === "verify_gate_and_join") out = verifyGateAndJoin(body, clientKey);
      else if (op === "fetch_blocks") out = fetchBlocks(body);
      else if (op === "commit_block") out = commitBlock(body);
      else if (op === "verify_chain") out = verifyChain(body);
      else {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: `Unknown RPC: ${op}` }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(out));
    } catch (err) {
      const status =
        err && typeof err === "object" && "statusCode" in err && Number.isInteger(err.statusCode)
          ? err.statusCode
          : 400;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : "Bad request" }));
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

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--port" && args[i + 1]) port = Number(args[++i]);
    else if (args[i] === "--host" && args[i + 1]) host = args[++i];
    else if (args[i] === "--ephemeral") ephemeral = true;
    else if (args[i] === "--data" && args[i + 1]) dataFile = args[++i];
  }

  const relay = createBlindRelay({ dataFile: ephemeral ? null : dataFile });
  setInterval(() => relay.purgeExpired(), 30_000).unref();
  const server = http.createServer((req, res) => void relay.handleHttp(req, res));
  server.listen(port, host, () => {
    console.log(
      `openbit blind relay listening on http://${host}:${port} (${ephemeral ? "RAM-only" : dataFile})`,
    );
  });
}
