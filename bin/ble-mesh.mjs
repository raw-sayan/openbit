/**
 * OpenBit BLE Multi-Hop Gossip Mesh Protocol & Router (Node reference / parity).
 * Wire-identical with Android BleMeshTransport.kt (BleMeshProtocol & BleGossipEngine).
 *
 * Security & metadata properties:
 *  - Daily rotated 128-bit BLE Service UUID derived via HMAC-SHA256(tagKey, "openbit:ble:service:v1:<dayBucket>").
 *  - Splits AES-256-GCM sealed PayloadV4/V3 envelopes into MTU-safe (<= 512B) HMAC-SHA256-authenticated chunks.
 *  - Hop-bounded flooding (maxHops = 5) with duplicate Bloom + hash cache.
 *  - Strict anti-/drop-resurrection: authenticated expiresAtMs drops & tombstones expired chunks at every hop.
 */

import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { getUtcDayBucket } from "./nostr-transport.mjs";

export const BLE_CHUNK_VERSION = 1;
export const BLE_HEADER_BYTES = 32;
export const BLE_MAC_BYTES = 32;
export const BLE_MAX_FRAME_BYTES = 512;
export const BLE_MAX_PAYLOAD_BYTES = BLE_MAX_FRAME_BYTES - BLE_HEADER_BYTES - BLE_MAC_BYTES; // 448
export const BLE_DEFAULT_MAX_HOPS = 5;
export const BLE_MAX_CHUNKS = 1024;
export const BLE_FLAG_HAS_EXPIRY = 0x01;

const HEX64_RE = /^[0-9a-f]{64}$/i;

function toKeyBuffer(tagKey) {
  if (typeof tagKey === "string") {
    if (!HEX64_RE.test(tagKey)) throw new Error("Expected 64-hex tagKey");
    return Buffer.from(tagKey, "hex");
  }
  if (Buffer.isBuffer(tagKey)) return tagKey;
  if (tagKey instanceof Uint8Array) return Buffer.from(tagKey);
  throw new Error("Unsupported tagKey type for BLE mesh");
}

function formatUuidBytes(bytes16) {
  const b = Buffer.from(bytes16.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function deriveBleServiceUuid(tagKey, dayBucket = getUtcDayBucket()) {
  const keyBuf = toKeyBuffer(tagKey);
  const digest = createHmac("sha256", keyBuf)
    .update(`openbit:ble:service:v1:${dayBucket}`, "utf8")
    .digest();
  return formatUuidBytes(digest);
}

export function getBleSubscriptionServiceUuids(tagKey, nowMs = Date.now()) {
  const today = getUtcDayBucket(nowMs);
  const buckets = [today - 1, today];
  if (nowMs % 86_400_000 >= 85_500_000) {
    buckets.push(today + 1);
  }
  return buckets.map((b) => deriveBleServiceUuid(tagKey, b));
}

export function computeBlePacketId(ciphertext, iv) {
  return createHash("sha256").update(`${ciphertext}|${iv}`, "utf8").digest().subarray(0, 16);
}

function computeChunkMac(tagKeyBuf, headerWithHopZero, payloadBuf) {
  return createHmac("sha256", tagKeyBuf)
    .update("openbit:ble:chunk:v1|", "utf8")
    .update(headerWithHopZero)
    .update(payloadBuf)
    .digest();
}

/**
 * Split an encrypted OpenBit block ({ ciphertext, iv }) into MTU-safe signed BLE chunks (<= 512 bytes).
 */
export function chunkBlePacket({
  ciphertext,
  iv,
  tagKey,
  expiresAtMs = null,
  maxHops = BLE_DEFAULT_MAX_HOPS,
  maxFrameBytes = BLE_MAX_FRAME_BYTES,
} = {}) {
  if (typeof ciphertext !== "string" || !ciphertext || typeof iv !== "string" || !iv) {
    throw new Error("Sealed ciphertext and iv are required for BLE chunking");
  }
  const keyBuf = toKeyBuffer(tagKey);
  if (!Number.isInteger(maxHops) || maxHops < 1 || maxHops > BLE_DEFAULT_MAX_HOPS) {
    throw new Error(`maxHops must be 1..${BLE_DEFAULT_MAX_HOPS}`);
  }
  const frameCap = Math.min(BLE_MAX_FRAME_BYTES, Math.max(96, Math.trunc(maxFrameBytes)));
  const maxPayload = frameCap - BLE_HEADER_BYTES - BLE_MAC_BYTES;

  const envelopeBytes = Buffer.from(JSON.stringify({ v: 1, ct: ciphertext, iv }), "utf8");
  const totalChunks = Math.ceil(envelopeBytes.length / maxPayload);
  if (totalChunks < 1 || totalChunks > BLE_MAX_CHUNKS) {
    throw new Error(`BLE payload chunk count out of bounds (${totalChunks})`);
  }

  const packetId = computeBlePacketId(ciphertext, iv);
  const expBig =
    typeof expiresAtMs === "number" && Number.isFinite(expiresAtMs) && expiresAtMs > 0
      ? BigInt(Math.trunc(expiresAtMs))
      : 0n;
  const flags = expBig > 0n ? BLE_FLAG_HAS_EXPIRY : 0x00;

  const chunks = [];
  for (let i = 0; i < totalChunks; i++) {
    const slice = envelopeBytes.subarray(i * maxPayload, (i + 1) * maxPayload);
    const header = Buffer.alloc(BLE_HEADER_BYTES);
    header[0] = BLE_CHUNK_VERSION;
    header[1] = flags;
    header[2] = 0; // hopCount starts at 0
    header[3] = maxHops;
    packetId.copy(header, 4);
    header.writeUInt16BE(i, 20);
    header.writeUInt16BE(totalChunks, 22);
    header.writeBigInt64BE(expBig, 24);

    const mac = computeChunkMac(keyBuf, header, slice);
    chunks.push(Buffer.concat([header, slice, mac]));
  }
  return chunks;
}

/**
 * Decode & authenticate a single BLE chunk frame against tagKey.
 */
export function decodeBleChunk(frameInput, tagKey, { nowMs = Date.now() } = {}) {
  const frame = Buffer.isBuffer(frameInput) ? frameInput : Buffer.from(frameInput);
  if (frame.length <= BLE_HEADER_BYTES + BLE_MAC_BYTES || frame.length > BLE_MAX_FRAME_BYTES) {
    return { valid: false, reason: "invalid_frame_size" };
  }
  const keyBuf = toKeyBuffer(tagKey);
  const version = frame[0];
  if (version !== BLE_CHUNK_VERSION) {
    return { valid: false, reason: "unsupported_version" };
  }
  const flags = frame[1];
  const hopCount = frame[2];
  const maxHops = frame[3];
  if (maxHops < 1 || maxHops > BLE_DEFAULT_MAX_HOPS || hopCount > maxHops) {
    return { valid: false, reason: "invalid_hop_bounds" };
  }

  const packetId = frame.subarray(4, 20);
  const packetIdHex = packetId.toString("hex");
  const chunkIndex = frame.readUInt16BE(20);
  const totalChunks = frame.readUInt16BE(22);
  if (totalChunks < 1 || totalChunks > BLE_MAX_CHUNKS || chunkIndex >= totalChunks) {
    return { valid: false, reason: "invalid_chunk_index" };
  }
  const expBig = frame.readBigInt64BE(24);
  if (expBig < 0n) {
    return { valid: false, reason: "invalid_expiry" };
  }
  const expiresAtMs = expBig > 0n ? Number(expBig) : null;
  const hasExpiryFlag = (flags & BLE_FLAG_HAS_EXPIRY) !== 0;
  if (hasExpiryFlag !== (expiresAtMs !== null)) {
    return { valid: false, reason: "flag_expiry_mismatch" };
  }

  const payload = frame.subarray(BLE_HEADER_BYTES, frame.length - BLE_MAC_BYTES);
  const actualMac = frame.subarray(frame.length - BLE_MAC_BYTES);
  const headerZeroHop = Buffer.from(frame.subarray(0, BLE_HEADER_BYTES));
  headerZeroHop[2] = 0;
  const expectedMac = computeChunkMac(keyBuf, headerZeroHop, payload);
  if (!timingSafeEqual(actualMac, expectedMac)) {
    return { valid: false, reason: "invalid_mac" };
  }

  if (expiresAtMs !== null && nowMs >= expiresAtMs) {
    return {
      valid: false,
      expired: true,
      packetIdHex,
      expiresAtMs,
      reason: "expired",
    };
  }

  return {
    valid: true,
    version,
    flags,
    hopCount,
    maxHops,
    packetIdHex,
    chunkIndex,
    totalChunks,
    expiresAtMs,
    payload: Buffer.from(payload),
  };
}

/**
 * Prepare a verified chunk for next-hop relay (increments hopCount while preserving HMAC).
 * Returns null if hopCount >= maxHops or the packet has expired.
 */
export function prepareBleRelayFrame(frameInput, { nowMs = Date.now() } = {}) {
  const frame = Buffer.isBuffer(frameInput) ? Buffer.from(frameInput) : Buffer.from(frameInput);
  if (frame.length <= BLE_HEADER_BYTES + BLE_MAC_BYTES || frame.length > BLE_MAX_FRAME_BYTES) {
    return null;
  }
  const hopCount = frame[2];
  const maxHops = frame[3];
  if (maxHops < 1 || maxHops > BLE_DEFAULT_MAX_HOPS || hopCount >= maxHops) {
    return null;
  }
  const expBig = frame.readBigInt64BE(24);
  if (expBig > 0n && Number(expBig) <= nowMs) {
    return null;
  }
  frame[2] = hopCount + 1;
  return frame;
}

class CompactBloomFilter {
  constructor(bits = 4096) {
    this.bits = bits;
    this.bytes = new Uint8Array(bits >>> 3);
  }

  _indexes(keyStr) {
    const h = createHash("sha256").update(keyStr, "utf8").digest();
    const i1 = h.readUInt32BE(0) % this.bits;
    const i2 = h.readUInt32BE(4) % this.bits;
    const i3 = h.readUInt32BE(8) % this.bits;
    return [i1, i2, i3];
  }

  mightContain(keyStr) {
    for (const bit of this._indexes(keyStr)) {
      if ((this.bytes[bit >>> 3] & (1 << (bit & 7))) === 0) return false;
    }
    return true;
  }

  add(keyStr) {
    for (const bit of this._indexes(keyStr)) {
      this.bytes[bit >>> 3] |= 1 << (bit & 7);
    }
  }

  clear() {
    this.bytes.fill(0);
  }
}

/**
 * Stateful BLE gossip router with Bloom + bounded LRU dedup, reassembly,
 * hop-limited forwarding, and anti-/drop-resurrection tombstones.
 */
export function createBleGossipMesh({ tagKey, maxSeen = 2048, maxAssemblies = 64 } = {}) {
  const keyBuf = toKeyBuffer(tagKey);
  const bloom = new CompactBloomFilter(4096);
  const seenChunks = new Set();
  const seenPackets = new Set();
  const burnedPackets = new Map(); // packetIdHex -> expiresAtMs
  const assemblies = new Map(); // packetIdHex -> { totalChunks, expiresAtMs, parts: Map<idx, Buffer> }

  function recordSeenChunk(chunkKey) {
    if (seenChunks.size >= maxSeen) {
      const oldest = seenChunks.values().next().value;
      if (oldest !== undefined) seenChunks.delete(oldest);
    }
    seenChunks.add(chunkKey);
    bloom.add(chunkKey);
  }

  function recordSeenPacket(packetIdHex) {
    if (seenPackets.size >= maxSeen) {
      const oldest = seenPackets.values().next().value;
      if (oldest !== undefined) seenPackets.delete(oldest);
    }
    seenPackets.add(packetIdHex);
  }

  function ingestChunk(frameInput, { fromPeer = "", nowMs = Date.now() } = {}) {
    const decoded = decodeBleChunk(frameInput, keyBuf, { nowMs });
    if (!decoded.valid) {
      if (decoded.expired && decoded.packetIdHex) {
        burnedPackets.set(decoded.packetIdHex, decoded.expiresAtMs ?? nowMs);
        assemblies.delete(decoded.packetIdHex);
      }
      return {
        accepted: false,
        reason: decoded.reason,
        relayFrame: null,
        assembled: null,
      };
    }

    if (burnedPackets.has(decoded.packetIdHex)) {
      return {
        accepted: false,
        reason: "burned",
        relayFrame: null,
        assembled: null,
      };
    }

    const chunkKey = `${decoded.packetIdHex}:${decoded.chunkIndex}`;
    if (bloom.mightContain(chunkKey) && seenChunks.has(chunkKey)) {
      return {
        accepted: false,
        reason: "duplicate_chunk",
        relayFrame: null,
        assembled: null,
      };
    }
    recordSeenChunk(chunkKey);

    const relayFrame = prepareBleRelayFrame(frameInput, { nowMs });

    if (seenPackets.has(decoded.packetIdHex)) {
      return {
        accepted: true,
        reason: "already_assembled",
        fromPeer,
        relayFrame,
        assembled: null,
      };
    }

    let asm = assemblies.get(decoded.packetIdHex);
    if (!asm) {
      if (assemblies.size >= maxAssemblies) {
        const oldestKey = assemblies.keys().next().value;
        if (oldestKey !== undefined) assemblies.delete(oldestKey);
      }
      asm = {
        totalChunks: decoded.totalChunks,
        expiresAtMs: decoded.expiresAtMs,
        parts: new Map(),
      };
      assemblies.set(decoded.packetIdHex, asm);
    } else if (asm.totalChunks !== decoded.totalChunks) {
      assemblies.delete(decoded.packetIdHex);
      return {
        accepted: false,
        reason: "chunk_count_mismatch",
        relayFrame: null,
        assembled: null,
      };
    }

    asm.parts.set(decoded.chunkIndex, decoded.payload);
    if (asm.parts.size < asm.totalChunks) {
      return {
        accepted: true,
        reason: "buffered",
        fromPeer,
        relayFrame,
        assembled: null,
      };
    }

    const orderedParts = [];
    for (let i = 0; i < asm.totalChunks; i++) {
      const part = asm.parts.get(i);
      if (!part) {
        return {
          accepted: false,
          reason: "missing_chunk",
          relayFrame: null,
          assembled: null,
        };
      }
      orderedParts.push(part);
    }
    assemblies.delete(decoded.packetIdHex);

    const fullBytes = Buffer.concat(orderedParts);
    let parsed;
    try {
      parsed = JSON.parse(fullBytes.toString("utf8"));
    } catch {
      return {
        accepted: false,
        reason: "malformed_envelope",
        relayFrame: null,
        assembled: null,
      };
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      parsed.v !== 1 ||
      typeof parsed.ct !== "string" ||
      typeof parsed.iv !== "string" ||
      !parsed.ct ||
      !parsed.iv
    ) {
      return {
        accepted: false,
        reason: "invalid_envelope_fields",
        relayFrame: null,
        assembled: null,
      };
    }

    const expectedPacketId = computeBlePacketId(parsed.ct, parsed.iv).toString("hex");
    if (expectedPacketId !== decoded.packetIdHex) {
      return {
        accepted: false,
        reason: "packet_id_mismatch",
        relayFrame: null,
        assembled: null,
      };
    }

    recordSeenPacket(decoded.packetIdHex);
    return {
      accepted: true,
      reason: "assembled",
      fromPeer,
      relayFrame,
      assembled: {
        packetIdHex: decoded.packetIdHex,
        innerHash: createHash("sha256").update(`${parsed.ct}|${parsed.iv}`, "utf8").digest("hex"),
        ciphertext: parsed.ct,
        iv: parsed.iv,
        expiresAtMs: decoded.expiresAtMs,
        hopCount: decoded.hopCount,
      },
    };
  }

  function wipe() {
    keyBuf.fill(0);
    bloom.clear();
    seenChunks.clear();
    seenPackets.clear();
    burnedPackets.clear();
    assemblies.clear();
  }

  return {
    ingestChunk,
    seenPackets,
    burnedPackets,
    wipe,
  };
}
