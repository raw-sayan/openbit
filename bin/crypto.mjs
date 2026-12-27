/**
 * Shared PayloadV2/V3, Argon2id (v4) & Dial-Code Cryptography for OpenBit CLI.
 * Wire-compatible with openbit-android (CryptoEngine.kt).
 */

import * as nodeCrypto from "node:crypto";
import { promisify } from "node:util";
import { argon2idAsync as nobleArgon2idAsync } from "@noble/hashes/argon2.js";

const { createHash, diffieHellman, generateKeyPairSync, webcrypto } = nodeCrypto;
const subtle = webcrypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const nativeArgon2Async =
  typeof nodeCrypto.argon2 === "function" ? promisify(nodeCrypto.argon2) : null;

export const MIN_TTL_SEC = 1;
export const MAX_TTL_SEC = 86_400;
export const ARGON2_V4_PARAMS = Object.freeze({ m: 32768, t: 2, p: 1, dkLen: 32 });
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

export const DIAL_WORDS = [
  "amber",
  "anchor",
  "apex",
  "argon",
  "atlas",
  "aura",
  "azure",
  "beacon",
  "binary",
  "blade",
  "blaze",
  "bolt",
  "breeze",
  "bronze",
  "byte",
  "cairn",
  "carbon",
  "cipher",
  "circuit",
  "citadel",
  "cobalt",
  "codec",
  "comet",
  "copper",
  "coral",
  "core",
  "cosmos",
  "crest",
  "crimson",
  "crypt",
  "delta",
  "drift",
  "drone",
  "dynamo",
  "echo",
  "eclipse",
  "ember",
  "enigma",
  "epoch",
  "ether",
  "falcon",
  "fiber",
  "flame",
  "flare",
  "flash",
  "flint",
  "flux",
  "forge",
  "frost",
  "fusion",
  "galaxy",
  "gamma",
  "gate",
  "ghost",
  "glacier",
  "globe",
  "glyph",
  "grid",
  "halo",
  "harbor",
  "haven",
  "helix",
  "horizon",
  "hyper",
];

export const CIPHER_BUCKETS = [1024, 4096, 14400];

const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX32_RE = /^[0-9a-f]{32}$/i;

export function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new Error("Invalid hex string");
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}

export function b64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

export function unb64(str) {
  return new Uint8Array(Buffer.from(str, "base64"));
}

export function b64Url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function unb64Url(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  return new Uint8Array(Buffer.from(str, "base64url"));
}

export function encodeV4Invite(secretHex, saltHex) {
  const cleanSecret = String(secretHex ?? "")
    .trim()
    .toLowerCase();
  const cleanSalt = String(saltHex ?? "")
    .trim()
    .toLowerCase();
  if (!HEX64_RE.test(cleanSecret)) {
    throw new Error("v4-invite requires 64-hex (256-bit) room secret");
  }
  if (!HEX32_RE.test(cleanSalt)) {
    throw new Error("v4-invite requires 32-hex (128-bit) KDF salt");
  }
  const payload = new Uint8Array(53);
  payload[0] = 0x04;
  payload.set(fromHex(cleanSecret), 1);
  payload.set(fromHex(cleanSalt), 33);
  const checksum = createHash("sha256")
    .update("openbit:invite:v4|", "utf8")
    .update(payload.subarray(0, 49))
    .digest();
  payload.set(checksum.subarray(0, 4), 49);
  const uri = `openbit://${b64Url(payload)}`;
  payload.fill(0);
  return uri;
}

export function createV4Invite() {
  const secretBytes = webcrypto.getRandomValues(new Uint8Array(32));
  const saltBytes = webcrypto.getRandomValues(new Uint8Array(16));
  try {
    const secretHex = toHex(secretBytes);
    const saltHex = toHex(saltBytes);
    return {
      version: 4,
      secretHex,
      saltHex,
      inviteUri: encodeV4Invite(secretHex, saltHex),
    };
  } finally {
    secretBytes.fill(0);
    saltBytes.fill(0);
  }
}

export function parseV4Invite(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!/^openbit:\/\//i.test(trimmed)) return null;
  const encoded = trimmed.slice("openbit://".length).trim().replace(/=+$/, "");
  if (!encoded) return null;
  let bytes;
  try {
    bytes = unb64Url(encoded);
  } catch {
    return null;
  }
  if (bytes.length !== 53 || bytes[0] !== 0x04) {
    bytes.fill(0);
    return null;
  }
  if (b64Url(bytes) !== encoded) {
    bytes.fill(0);
    return null;
  }
  const expectedChecksum = createHash("sha256")
    .update("openbit:invite:v4|", "utf8")
    .update(bytes.subarray(0, 49))
    .digest();
  const actualChecksum = bytes.subarray(49, 53);
  if (!nodeCrypto.timingSafeEqual(expectedChecksum.subarray(0, 4), actualChecksum)) {
    bytes.fill(0);
    return null;
  }
  const secretHex = toHex(bytes.subarray(1, 33));
  const saltHex = toHex(bytes.subarray(33, 49));
  bytes.fill(0);
  return {
    version: 4,
    secretHex,
    saltHex,
    inviteUri: `openbit://${encoded}`,
  };
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  return toHex(await subtle.digest("SHA-256", bytes));
}

export function sha256HexSync(input) {
  return createHash("sha256").update(input).digest("hex");
}

/**
 * Strip ANSI CSI/OSC/DCS escape sequences, C0/C1 control characters,
 * newline spoofing, and Unicode bidirectional override controls from untrusted strings.
 */
export function sanitizeTerminalText(input, { maxLen = 4000, allowNewlines = false } = {}) {
  let s = String(input ?? "");
  // Remove OSC sequences (\x1b]...BEL or ST), DCS/PM/APC (\x1bP|^|_...\x1b\\), CSI (\x1b[...cmd), 2-byte ESC
  /* eslint-disable no-control-regex */
  s = s.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "");
  s = s.replace(/\x1b[PX^_][^\x1b]*(?:\x1b\\)?/g, "");
  s = s.replace(/\x1b\[[0-?]*[ -/]*[@-~]?/g, "");
  s = s.replace(/\x1b[@-Z\\-_]/g, "");
  // Remove Unicode bidi override / directional isolate characters
  s = s.replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069\u061C]/g, "");
  if (allowNewlines) {
    s = s.replace(/\r\n?/g, "\n").replace(/[\x00-\x09\x0B-\x1F\x7F-\x9F]/g, " ");
  } else {
    s = s.replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x1F\x7F-\x9F]/g, "");
  }
  /* eslint-enable no-control-regex */
  if (s.length > maxLen) {
    s = s.slice(0, maxLen);
  }
  return s;
}

export function normalizePhrase(phrase) {
  return phrase.trim().toLowerCase().replace(/\s+/g, " ");
}

export function validateRoomPasscode(raw) {
  const clean = String(raw ?? "").replace(/^[\r\n]+|[\r\n]+$/g, "");
  if (clean.length < 8 || clean.length > 64) {
    throw new Error("Room passcode must be 8-64 characters (case-sensitive)");
  }
  if (new Set(clean).size < 2) {
    throw new Error("Room passcode cannot consist of a single repeated character");
  }
  return clean;
}

export function generateKdfSaltHex() {
  return toHex(webcrypto.getRandomValues(new Uint8Array(16)));
}

export function generateHighEntropyRoomSecret() {
  return toHex(webcrypto.getRandomValues(new Uint8Array(32)));
}

export async function deriveArgon2id(password, saltBytes, params = ARGON2_V4_PARAMS) {
  const msgBytes = typeof password === "string" ? enc.encode(password) : new Uint8Array(password);
  const salt = typeof saltBytes === "string" ? fromHex(saltBytes) : new Uint8Array(saltBytes);
  if (nativeArgon2Async) {
    const buf = await nativeArgon2Async("argon2id", {
      message: msgBytes,
      nonce: salt,
      memory: params.m,
      passes: params.t,
      parallelism: params.p,
      tagLength: params.dkLen,
    });
    return new Uint8Array(buf);
  }
  return nobleArgon2idAsync(msgBytes, salt, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: params.dkLen,
  });
}

export async function computeGateId(phrase) {
  const normalized = normalizePhrase(phrase);
  const base = await subtle.importKey(
    "raw",
    enc.encode(`openbit:gate:v2:${normalized}`),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const salt = await subtle.digest("SHA-256", enc.encode(`openbit:gate:v2:salt:${normalized}`));
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100_000, hash: "SHA-256" },
    base,
    256,
  );
  return toHex(bits);
}

export async function computeGateCredentials(
  phrase,
  passcode,
  { version = "v3", kdfSalt = "" } = {},
) {
  const cleanPass = validateRoomPasscode(passcode);
  const normalized = normalizePhrase(phrase);
  const effectiveSalt =
    version === "v4" ? (HEX32_RE.test(kdfSalt) ? kdfSalt.toLowerCase() : generateKdfSaltHex()) : "";
  const [gateId, bundle] = await Promise.all([
    computeGateId(normalized),
    deriveRoomBundle(normalized, { pin: cleanPass, version, saltHex: effectiveSalt }),
  ]);
  return {
    gateId,
    verifier: bundle.gateVerifier,
    bundle,
    kdfVersion: version === "v4" ? 4 : 3,
    kdfSalt: effectiveSalt || null,
  };
}

export function mineGatePow(
  op,
  targetId,
  { tsSec = Math.floor(Date.now() / 1000), difficulty = 4, startNonce } = {},
) {
  const cleanTarget = String(targetId ?? "").toLowerCase();
  const prefix = "0".repeat(difficulty);
  const baseNonce =
    Number.isInteger(startNonce) && startNonce >= 0
      ? startNonce
      : webcrypto.getRandomValues(new Uint32Array(1))[0] & 0x3fffffff;
  for (let i = 0; i < 5_000_000; i++) {
    const nonce = baseNonce + i;
    const hash = createHash("sha256")
      .update(`openbit:pow:v1|${op}|${cleanTarget}|${tsSec}|${nonce}`)
      .digest("hex");
    if (hash.startsWith(prefix)) {
      return { ts: tsSec, nonce, hash };
    }
  }
  throw new Error("Failed to mine gate proof-of-work");
}

export function verifyGatePow(
  op,
  targetId,
  tsSec,
  nonce,
  { difficulty = 4, maxSkewSec = 180, nowSec = Math.floor(Date.now() / 1000) } = {},
) {
  if (!Number.isInteger(tsSec) || !Number.isInteger(nonce) || nonce < 0) return false;
  if (Math.abs(nowSec - tsSec) > maxSkewSec) return false;
  const cleanTarget = String(targetId ?? "").toLowerCase();
  const hash = createHash("sha256")
    .update(`openbit:pow:v1|${op}|${cleanTarget}|${tsSec}|${nonce}`)
    .digest("hex");
  return hash.startsWith("0".repeat(difficulty));
}

function keyBytesFromSecret(secretKey) {
  if (typeof secretKey === "string") {
    if (!HEX64_RE.test(secretKey)) {
      throw new Error("Expected 64-char hex secret key");
    }
    return new Uint8Array(Buffer.from(secretKey, "hex"));
  }
  const bytes = new Uint8Array(secretKey);
  if (bytes.length !== 32) {
    throw new Error("Expected 32-byte AES-256 key");
  }
  return bytes;
}

export async function encryptLocalSecret(plaintext, secretKey) {
  const keyBytes = keyBytesFromSecret(secretKey);
  const key = await subtle.importKey("raw", keyBytes, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
  ]);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const sealed = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(String(plaintext)));
  return { v: 1, iv: b64(iv), ct: b64(new Uint8Array(sealed)) };
}

export async function decryptLocalSecret(payload, secretKey) {
  try {
    if (
      !payload ||
      payload.v !== 1 ||
      typeof payload.iv !== "string" ||
      typeof payload.ct !== "string"
    ) {
      return null;
    }
    const keyBytes = keyBytesFromSecret(secretKey);
    const key = await subtle.importKey("raw", keyBytes, { name: "AES-GCM", length: 256 }, false, [
      "decrypt",
    ]);
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: unb64(payload.iv) },
      key,
      unb64(payload.ct),
    );
    return dec.decode(plain);
  } catch {
    return null;
  }
}

export const MIN_RANDOM_PHRASE_WORDS = 24;

export function randomPhrase(wordCount = MIN_RANDOM_PHRASE_WORDS) {
  const count = Math.max(
    MIN_RANDOM_PHRASE_WORDS,
    Number.isInteger(wordCount) ? wordCount : MIN_RANDOM_PHRASE_WORDS,
  );
  const r = webcrypto.getRandomValues(new Uint32Array(count));
  return Array.from(r, (n) => DIAL_WORDS[n % DIAL_WORDS.length]).join(" ");
}

export async function dialCodeToPhrase(rawDigits, salt = "") {
  const digits = rawDigits.replace(/[^0-9*#]/g, "").slice(0, 12);
  if (digits.length < 4) throw new Error("Dial code must be at least 4 digits");
  const digest = await sha256Hex(`bitchain::dial::v2::${salt}::${digits}`);
  const words = [];
  for (let i = 0; i < 4; i++) {
    const byte = parseInt(digest.slice(i * 2, i * 2 + 2), 16);
    words.push(DIAL_WORDS[byte % DIAL_WORDS.length]);
  }
  return { digits, phrase: words.join(" ") };
}

export async function resolveTarget(rawInput, salt = "") {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) {
    const phrase = generateHighEntropyRoomSecret();
    const kdfSalt = generateKdfSaltHex();
    return {
      phrase,
      kdfSalt,
      inviteUri: encodeV4Invite(phrase, kdfSalt),
      label: `rand-${phrase.slice(0, 8)}`,
      fromDial: null,
      generated: true,
      isV4Invite: true,
    };
  }
  if (/^openbit:\/\//i.test(trimmed)) {
    const invite = parseV4Invite(trimmed);
    if (!invite) {
      throw new Error("Invalid or corrupted OpenBit v4 invite URI");
    }
    return {
      phrase: invite.secretHex,
      kdfSalt: invite.saltHex,
      inviteUri: invite.inviteUri,
      label: `rand-${invite.secretHex.slice(0, 8)}`,
      fromDial: null,
      generated: false,
      isV4Invite: true,
    };
  }
  if (/^[0-9*#]{4,12}$/.test(trimmed)) {
    const { digits, phrase } = await dialCodeToPhrase(trimmed, salt);
    return { phrase, label: `dial-${digits}`, fromDial: digits, generated: false };
  }
  return {
    phrase: trimmed,
    label: HEX64_RE.test(trimmed)
      ? `rand-${trimmed.slice(0, 8).toLowerCase()}`
      : sanitizeTerminalText(trimmed.split(/\s+/)[0], { maxLen: 32 }) || "room",
    fromDial: null,
    generated: false,
  };
}

export async function deriveRoomBundle(phrase, { pin = "", version = "v2", saltHex = "" } = {}) {
  const normalized = normalizePhrase(phrase);
  if (version === "v1") {
    const [fp, aesKey, tagRaw, ratchetRaw] = await Promise.all([
      sha256Hex(normalized),
      (async () => {
        const base = await subtle.importKey("raw", enc.encode(normalized), "PBKDF2", false, [
          "deriveKey",
        ]);
        const salt = await subtle.digest("SHA-256", enc.encode("bitchain::v1::" + normalized));
        return subtle.deriveKey(
          { name: "PBKDF2", salt, iterations: 210_000, hash: "SHA-256" },
          base,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        );
      })(),
      subtle.digest("SHA-256", enc.encode("bitchain::v1::tag::" + normalized)),
      subtle.digest("SHA-256", enc.encode("bitchain::v1::ratchet::" + normalized)),
    ]);
    const [tagKey, ratchetKey] = await Promise.all([
      subtle.importKey("raw", tagRaw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      subtle.importKey("raw", ratchetRaw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    ]);
    return { version, kdfVersion: 1, fingerprint: fp, aesKey, tagKey, ratchetKey, epoch: 0 };
  }

  if (version === "v4") {
    const secretInput = pin ? `${normalized}::pin:${pin}` : normalized;
    const saltBytes = HEX32_RE.test(saltHex)
      ? fromHex(saltHex.toLowerCase())
      : new Uint8Array(
          await subtle.digest(
            "SHA-256",
            enc.encode(`openbit::v4::salt::${normalized}::${pin.length}`),
          ),
        ).slice(0, 16);
    const masterBits = await deriveArgon2id(secretInput, saltBytes, ARGON2_V4_PARAMS);
    const master = await subtle.importKey("raw", masterBits, "HKDF", false, ["deriveBits"]);
    const hkdfSalt = enc.encode("openbit::hkdf::v4");
    const expand = (info) =>
      subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: hkdfSalt, info: enc.encode(info) },
        master,
        256,
      );
    const [authBits, cipherBits, tagBits, ratchetBits, gateVerifierBits] = await Promise.all([
      expand("openbit:v4:auth"),
      expand("openbit:v4:cipher"),
      expand("openbit:v4:tag"),
      expand("openbit:v4:ratchet"),
      expand("openbit:v4:gate-verifier"),
    ]);
    const [aesKey, tagKey, ratchetKey] = await Promise.all([
      subtle.importKey("raw", cipherBits, { name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]),
      subtle.importKey("raw", tagBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      subtle.importKey("raw", ratchetBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    ]);
    const aesKeyBytes = new Uint8Array(cipherBits);
    const tagKeyBytes = new Uint8Array(tagBits);
    const ratchetKeyBytes = new Uint8Array(ratchetBits);
    masterBits.fill(0);
    return {
      version: "v4",
      kdfVersion: 4,
      kdfSalt: toHex(saltBytes),
      fingerprint: toHex(authBits),
      aesKey,
      tagKey,
      ratchetKey,
      aesKeyBytes,
      tagKeyBytes,
      ratchetKeyBytes,
      epoch: 0,
      gateVerifier: toHex(gateVerifierBits),
    };
  }

  const isV3 = version === "v3";
  const secretInput = pin ? `${normalized}::pin:${pin}` : normalized;
  const base = await subtle.importKey("raw", enc.encode(secretInput), "PBKDF2", false, [
    "deriveBits",
  ]);
  const salt = await subtle.digest(
    "SHA-256",
    enc.encode(
      isV3
        ? `openbit::v3::salt::${normalized}::${pin.length}`
        : `bitchain::v2::salt::${normalized}::${pin.length}`,
    ),
  );
  const masterBits = await subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: isV3 ? 600_000 : 310_000, hash: "SHA-256" },
    base,
    256,
  );
  const master = await subtle.importKey("raw", masterBits, "HKDF", false, ["deriveBits"]);
  const hkdfSalt = enc.encode(isV3 ? "openbit::hkdf::v3" : "bitchain::hkdf::v2");
  const expand = (info) =>
    subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: hkdfSalt,
        info: enc.encode(info),
      },
      master,
      256,
    );

  const prefix = isV3 ? "openbit:v3" : "bitchain:v2";
  const [authBits, cipherBits, tagBits, ratchetBits, gateVerifierBits] = await Promise.all([
    expand(`${prefix}:auth`),
    expand(`${prefix}:cipher`),
    expand(`${prefix}:tag`),
    expand(`${prefix}:ratchet`),
    isV3 ? expand("openbit:v3:gate-verifier") : Promise.resolve(null),
  ]);
  const [aesKey, tagKey, ratchetKey] = await Promise.all([
    subtle.importKey("raw", cipherBits, { name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]),
    subtle.importKey("raw", tagBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    subtle.importKey("raw", ratchetBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
  ]);
  return {
    version,
    kdfVersion: isV3 ? 3 : 2,
    fingerprint: toHex(authBits),
    aesKey,
    tagKey,
    ratchetKey,
    aesKeyBytes: new Uint8Array(cipherBits),
    tagKeyBytes: new Uint8Array(tagBits),
    ratchetKeyBytes: new Uint8Array(ratchetBits),
    epoch: 0,
    ...(gateVerifierBits ? { gateVerifier: toHex(gateVerifierBits) } : {}),
  };
}

export function wipeBundle(bundle) {
  if (!bundle || typeof bundle !== "object") return;
  if (bundle.aesKeyBytes instanceof Uint8Array) bundle.aesKeyBytes.fill(0);
  if (bundle.tagKeyBytes instanceof Uint8Array) bundle.tagKeyBytes.fill(0);
  if (bundle.ratchetKeyBytes instanceof Uint8Array) bundle.ratchetKeyBytes.fill(0);
}

export function epochAad(bundle) {
  if (bundle.version === "v1") {
    return bundle.epoch > 0 ? `v1:e${bundle.epoch}` : undefined;
  }
  return bundle.epoch === 0 ? bundle.fingerprint : `${bundle.fingerprint}:e${bundle.epoch}`;
}

/**
 * Legacy PSK epoch key rotation.
 * NOTE: Does NOT provide MLS RFC 9420 TreeKEM post-compromise security
 * against passive observers who hold the prior epoch key.
 */
export async function ratchetBundle(bundle, nextEpoch, seed) {
  if (!Number.isInteger(nextEpoch) || nextEpoch <= bundle.epoch || nextEpoch - bundle.epoch > 64) {
    throw new Error(`Invalid epoch ratchet ${bundle.epoch} -> ${nextEpoch}`);
  }
  let currentRatchetKey = bundle.ratchetKey;
  let currentAesKey = bundle.aesKey;
  let currentAesBytes = bundle.aesKeyBytes ? new Uint8Array(bundle.aesKeyBytes) : null;
  let currentRatchetBytes = bundle.ratchetKeyBytes ? new Uint8Array(bundle.ratchetKeyBytes) : null;
  for (let e = bundle.epoch + 1; e <= nextEpoch; e++) {
    const stepSeed = e === nextEpoch ? seed : `skip:${e}`;
    const nextMaterial = await subtle.sign(
      "HMAC",
      currentRatchetKey,
      enc.encode(`bitchain:ratchet:e${e}:${stepSeed}`),
    );
    const stepKey = await subtle.importKey(
      "raw",
      nextMaterial,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const [aesBits, ratchetBits] = await Promise.all([
      subtle.sign("HMAC", stepKey, enc.encode("aes-gcm-256")),
      subtle.sign("HMAC", stepKey, enc.encode("ratchet-hmac-256")),
    ]);
    currentAesBytes?.fill(0);
    currentRatchetBytes?.fill(0);
    currentAesBytes = new Uint8Array(aesBits);
    currentRatchetBytes = new Uint8Array(ratchetBits);
    [currentAesKey, currentRatchetKey] = await Promise.all([
      subtle.importKey("raw", aesBits, { name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]),
      subtle.importKey("raw", ratchetBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    ]);
  }
  return {
    ...bundle,
    aesKey: currentAesKey,
    ratchetKey: currentRatchetKey,
    aesKeyBytes: currentAesBytes,
    tagKeyBytes: bundle.tagKeyBytes ? new Uint8Array(bundle.tagKeyBytes) : undefined,
    ratchetKeyBytes: currentRatchetBytes,
    epoch: nextEpoch,
  };
}

/**
 * Post-Compromise Security (PCS) epoch key rotation.
 * Mixes 32-byte CSPRNG epochSeed (delivered individually via X25519 ECIES)
 * into the epoch ratchet so excluded/compromised peers cannot derive the new key.
 */
export async function ratchetBundlePcs(bundle, nextEpoch, epochSeedBytes) {
  if (!Number.isInteger(nextEpoch) || nextEpoch <= bundle.epoch || nextEpoch - bundle.epoch > 64) {
    throw new Error(`Invalid PCS epoch ratchet ${bundle.epoch} -> ${nextEpoch}`);
  }
  const seedBuf =
    typeof epochSeedBytes === "string"
      ? fromHex(epochSeedBytes)
      : new Uint8Array(epochSeedBytes ?? []);
  if (seedBuf.length !== 32) {
    throw new Error("PCS epochSeed must be 32 bytes");
  }
  if (!(bundle.ratchetKeyBytes instanceof Uint8Array) || bundle.ratchetKeyBytes.length !== 32) {
    throw new Error("Bundle missing raw ratchetKeyBytes for PCS ratchet");
  }

  let currentRatchetBytes = new Uint8Array(bundle.ratchetKeyBytes);
  let currentAesBytes = bundle.aesKeyBytes ? new Uint8Array(bundle.aesKeyBytes) : null;
  try {
    for (let e = bundle.epoch + 1; e <= nextEpoch; e++) {
      const ikm = e === nextEpoch ? seedBuf : createHash("sha256").update(`skip:${e}`).digest();
      const aesBits = new Uint8Array(
        nodeCrypto.hkdfSync(
          "sha256",
          ikm,
          currentRatchetBytes,
          enc.encode(`openbit:pcs:aes:e${e}`),
          32,
        ),
      );
      const ratchetBits = new Uint8Array(
        nodeCrypto.hkdfSync(
          "sha256",
          ikm,
          currentRatchetBytes,
          enc.encode(`openbit:pcs:ratchet:e${e}`),
          32,
        ),
      );
      currentAesBytes?.fill(0);
      currentRatchetBytes.fill(0);
      currentAesBytes = aesBits;
      currentRatchetBytes = ratchetBits;
    }
    const [aesKey, ratchetKey] = await Promise.all([
      subtle.importKey("raw", currentAesBytes, { name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]),
      subtle.importKey("raw", currentRatchetBytes, { name: "HMAC", hash: "SHA-256" }, false, [
        "sign",
      ]),
    ]);
    return {
      ...bundle,
      aesKey,
      ratchetKey,
      aesKeyBytes: currentAesBytes,
      tagKeyBytes: bundle.tagKeyBytes ? new Uint8Array(bundle.tagKeyBytes) : undefined,
      ratchetKeyBytes: currentRatchetBytes,
      epoch: nextEpoch,
    };
  } finally {
    if (typeof epochSeedBytes === "string") {
      seedBuf.fill(0);
    }
  }
}

export function generateX25519Keypair() {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  const encPubBytes = new Uint8Array(spki.subarray(spki.length - 32));
  const encPrivBytes = new Uint8Array(pkcs8.subarray(pkcs8.length - 32));
  spki.fill(0);
  pkcs8.fill(0);
  return {
    encPub: b64(encPubBytes),
    encPubBytes,
    encPriv: encPrivBytes,
  };
}

export function deriveX25519PublicKeyFromPriv(encPrivBytes) {
  if (!(encPrivBytes instanceof Uint8Array) || encPrivBytes.length !== 32) {
    throw new Error("Expected 32-byte X25519 private key");
  }
  const privKey = nodeCrypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, encPrivBytes]),
    format: "der",
    type: "pkcs8",
  });
  const spki = nodeCrypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
  return new Uint8Array(spki.subarray(spki.length - 32));
}

export function x25519SharedSecret(privBytes, pubBytes) {
  if (!(privBytes instanceof Uint8Array) || privBytes.length !== 32) {
    throw new Error("Expected 32-byte X25519 private key");
  }
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 32) {
    throw new Error("Expected 32-byte X25519 public key");
  }
  const privKey = nodeCrypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, privBytes]),
    format: "der",
    type: "pkcs8",
  });
  const pubKey = nodeCrypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, pubBytes]),
    format: "der",
    type: "spki",
  });
  const shared = new Uint8Array(diffieHellman({ privateKey: privKey, publicKey: pubKey }));
  if (shared.length !== 32 || shared.every((b) => b === 0)) {
    shared.fill(0);
    throw new Error("Invalid X25519 shared secret (all-zero)");
  }
  return shared;
}

export async function eciesWrapSeed(
  seedBytes,
  recipientEncPubB64,
  {
    senderPubFp,
    recipientPubFp,
    nextEpoch,
    roomFp,
    ephPrivOverride = null,
    ivOverride = null,
  } = {},
) {
  const seed = seedBytes instanceof Uint8Array ? seedBytes : new Uint8Array(seedBytes);
  if (seed.length !== 32) throw new Error("PCS epochSeed must be 32 bytes");
  const theirPubBytes = unb64(recipientEncPubB64);
  if (theirPubBytes.length !== 32) throw new Error("Invalid recipient X25519 public key");
  if (!HEX64_RE.test(String(senderPubFp ?? "")) || !HEX64_RE.test(String(recipientPubFp ?? ""))) {
    throw new Error("Invalid sender/recipient pubFp for ECIES wrap");
  }
  if (!HEX64_RE.test(String(roomFp ?? "")) || !Number.isInteger(nextEpoch) || nextEpoch < 1) {
    throw new Error("Invalid roomFp/nextEpoch for ECIES wrap");
  }

  let ephPriv;
  let ephPubB64;
  if (ephPrivOverride) {
    ephPriv = new Uint8Array(ephPrivOverride);
    ephPubB64 = b64(deriveX25519PublicKeyFromPriv(ephPriv));
  } else {
    const eph = generateX25519Keypair();
    ephPriv = eph.encPriv;
    ephPubB64 = eph.encPub;
  }

  const shared = x25519SharedSecret(ephPriv, theirPubBytes);
  const salt = enc.encode("openbit:pcs:rekey:v1");
  const info = enc.encode(
    `openbit:pcs:wrap|${senderPubFp.toLowerCase()}|${recipientPubFp.toLowerCase()}|${nextEpoch}|${roomFp.toLowerCase()}`,
  );
  const wrapKeyBytes = new Uint8Array(nodeCrypto.hkdfSync("sha256", shared, salt, info, 32));
  try {
    const wrapKey = await subtle.importKey(
      "raw",
      wrapKeyBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    const iv = ivOverride
      ? new Uint8Array(ivOverride)
      : webcrypto.getRandomValues(new Uint8Array(12));
    if (iv.length !== 12) throw new Error("ECIES wrap IV must be 12 bytes");
    const aad = enc.encode(
      `openbit:pcs:aad|${roomFp.toLowerCase()}|${nextEpoch}|${recipientPubFp.toLowerCase()}`,
    );
    const sealed = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      wrapKey,
      seed,
    );
    return {
      epk: ephPubB64,
      iv: b64(iv),
      ct: b64(new Uint8Array(sealed)),
    };
  } finally {
    ephPriv.fill(0);
    shared.fill(0);
    wrapKeyBytes.fill(0);
  }
}

export async function eciesUnwrapSeed(
  wrap,
  recipientEncPrivBytes,
  { senderPubFp, recipientPubFp, nextEpoch, roomFp } = {},
) {
  if (
    !wrap ||
    typeof wrap !== "object" ||
    typeof wrap.epk !== "string" ||
    typeof wrap.iv !== "string" ||
    typeof wrap.ct !== "string"
  ) {
    return null;
  }
  let shared = null;
  let wrapKeyBytes = null;
  try {
    const epkBytes = unb64(wrap.epk);
    const iv = unb64(wrap.iv);
    const ct = unb64(wrap.ct);
    if (epkBytes.length !== 32 || iv.length !== 12 || ct.length < 16) return null;
    if (!HEX64_RE.test(String(senderPubFp ?? "")) || !HEX64_RE.test(String(recipientPubFp ?? ""))) {
      return null;
    }
    if (!HEX64_RE.test(String(roomFp ?? "")) || !Number.isInteger(nextEpoch) || nextEpoch < 1) {
      return null;
    }
    shared = x25519SharedSecret(recipientEncPrivBytes, epkBytes);
    const salt = enc.encode("openbit:pcs:rekey:v1");
    const info = enc.encode(
      `openbit:pcs:wrap|${senderPubFp.toLowerCase()}|${recipientPubFp.toLowerCase()}|${nextEpoch}|${roomFp.toLowerCase()}`,
    );
    wrapKeyBytes = new Uint8Array(nodeCrypto.hkdfSync("sha256", shared, salt, info, 32));
    const wrapKey = await subtle.importKey(
      "raw",
      wrapKeyBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const aad = enc.encode(
      `openbit:pcs:aad|${roomFp.toLowerCase()}|${nextEpoch}|${recipientPubFp.toLowerCase()}`,
    );
    const plain = new Uint8Array(
      await subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, wrapKey, ct),
    );
    if (plain.length !== 32) {
      plain.fill(0);
      return null;
    }
    return plain;
  } catch {
    return null;
  } finally {
    shared?.fill(0);
    wrapKeyBytes?.fill(0);
  }
}

export function padPlaintext(data) {
  const len = data.length;
  const step = CIPHER_BUCKETS[CIPHER_BUCKETS.length - 1] ?? 14400;
  const target = CIPHER_BUCKETS.find((b) => len <= b) ?? Math.ceil(len / step) * step;
  if (len === target) return data;
  const out = new Uint8Array(target);
  out.set(data, 0);
  out.fill(0x20, len);
  return out;
}

export function canonicalizeJsonValue(val) {
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map((item) => canonicalizeJsonValue(item));
  const out = {};
  for (const key of Object.keys(val).sort()) {
    const v = val[key];
    if (v !== undefined) {
      out[key] = canonicalizeJsonValue(v);
    }
  }
  return out;
}

export function canonicalEnvelopeV3({
  version = 3,
  kind,
  alias,
  pubFp,
  clientSeq,
  t,
  meta = null,
  ttl = null,
  epoch = 0,
  roomFp,
}) {
  return JSON.stringify([
    version,
    kind,
    alias,
    pubFp,
    clientSeq,
    t,
    canonicalizeJsonValue(meta ?? null),
    ttl ?? null,
    epoch ?? 0,
    roomFp,
  ]);
}

export function normalizeParentHashes(parentHashes) {
  if (!Array.isArray(parentHashes)) return [];
  const clean = new Set();
  for (const h of parentHashes) {
    if (typeof h === "string" && HEX64_RE.test(h.trim())) {
      clean.add(h.trim().toLowerCase());
    }
  }
  return Array.from(clean).sort();
}

export function canonicalEnvelopeV4({
  version = 4,
  kind,
  alias,
  pubFp,
  clientSeq,
  t,
  meta = null,
  ttl = null,
  expiresAtMs = null,
  epoch = 0,
  parentHashes = [],
  ts = 0,
  encPub = null,
  roomFp,
}) {
  return JSON.stringify([
    version,
    kind,
    alias,
    String(pubFp ?? "").toLowerCase(),
    clientSeq,
    t,
    canonicalizeJsonValue(meta ?? null),
    ttl ?? null,
    expiresAtMs ?? null,
    epoch ?? 0,
    normalizeParentHashes(parentHashes),
    ts ?? 0,
    encPub ?? null,
    String(roomFp ?? "").toLowerCase(),
  ]);
}

export function canonicalPayloadV4(payload) {
  return JSON.stringify({
    alias: payload.alias,
    clientNonce: payload.clientNonce ?? null,
    clientPow: payload.clientPow ?? null,
    clientSeq: payload.clientSeq,
    encPub: payload.encPub ?? null,
    epoch: payload.epoch ?? 0,
    expiresAtMs: payload.expiresAtMs ?? null,
    kind: payload.kind,
    meta: canonicalizeJsonValue(payload.meta ?? null),
    parentHashes: normalizeParentHashes(payload.parentHashes),
    pub: payload.pub,
    pubFp: String(payload.pubFp ?? "").toLowerCase(),
    sig: payload.sig,
    t: payload.t,
    ts: payload.ts ?? 0,
    ttl: payload.ttl ?? null,
    v: 4,
  });
}

export function computeBlockIdV4(payload) {
  return sha256HexSync(canonicalPayloadV4(payload));
}

export async function derivePubFpFromRawPub(pubB64) {
  if (typeof pubB64 !== "string" || !pubB64) return null;
  const rawPub = unb64(pubB64);
  if (rawPub.length !== 65 || rawPub[0] !== 0x04) return null;
  await subtle.importKey("raw", rawPub, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return sha256Hex(rawPub);
}

export async function verifyEnvelope(pubB64, sigB64, canonical) {
  try {
    if (typeof pubB64 !== "string" || typeof sigB64 !== "string" || typeof canonical !== "string") {
      return false;
    }
    const rawPub = unb64(pubB64);
    const sigBytes = unb64(sigB64);
    if (rawPub.length !== 65 || rawPub[0] !== 0x04 || sigBytes.length !== 64) {
      return false;
    }
    const pubKey = await subtle.importKey(
      "raw",
      rawPub,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      sigBytes,
      enc.encode(canonical),
    );
  } catch {
    return false;
  }
}

/**
 * Strictly verify an envelope with zero default-valid state.
 * Independently derives full 256-bit SHA-256 pubFp from received public key.
 */
export async function verifyPayloadEnvelope(
  payload,
  { roomFp = "", allowLegacyV2 = false, roomKdfVersion = null } = {},
) {
  if (!payload || typeof payload !== "object") {
    return { valid: false, derivedPubFp: null, reason: "Malformed payload" };
  }
  const version = payload.v;
  if (version !== 2 && version !== 3 && version !== 4) {
    return {
      valid: false,
      derivedPubFp: null,
      legacyV1: version === 1 || version === undefined,
      reason: "Unauthenticated legacy v1 payload",
    };
  }
  if (
    typeof payload.pub !== "string" ||
    typeof payload.sig !== "string" ||
    typeof payload.clientSeq !== "string" ||
    payload.clientSeq.length === 0 ||
    payload.clientSeq.length > 128 ||
    typeof payload.pubFp !== "string" ||
    typeof payload.kind !== "string" ||
    typeof payload.alias !== "string" ||
    typeof payload.t !== "string"
  ) {
    return { valid: false, derivedPubFp: null, reason: "Missing required authentication fields" };
  }

  let derivedPubFp;
  try {
    derivedPubFp = await derivePubFpFromRawPub(payload.pub);
  } catch {
    derivedPubFp = null;
  }
  if (!derivedPubFp) {
    return { valid: false, derivedPubFp: null, reason: "Invalid P-256 public key" };
  }

  const claimedFp = payload.pubFp.toLowerCase();
  if (version === 4) {
    if (!HEX64_RE.test(claimedFp) || claimedFp !== derivedPubFp) {
      return { valid: false, derivedPubFp, reason: "256-bit pubFp mismatch" };
    }
    if (!HEX64_RE.test(String(roomFp ?? ""))) {
      return { valid: false, derivedPubFp, reason: "Missing room context for v4 verification" };
    }
    if (!Array.isArray(payload.parentHashes) || payload.parentHashes.length > 4) {
      return {
        valid: false,
        derivedPubFp,
        reason: "Invalid v4 parentHashes (0..4 array required)",
      };
    }
    const parentSet = new Set();
    for (const ph of payload.parentHashes) {
      if (typeof ph !== "string" || !HEX64_RE.test(ph)) {
        return { valid: false, derivedPubFp, reason: "Invalid 64-hex parentHash in v4 payload" };
      }
      const normPh = ph.toLowerCase();
      if (parentSet.has(normPh)) {
        return { valid: false, derivedPubFp, reason: "Duplicate parentHash in v4 payload" };
      }
      parentSet.add(normPh);
    }
    if (!Number.isSafeInteger(payload.ts) || payload.ts <= 0) {
      return { valid: false, derivedPubFp, reason: "Invalid v4 timestamp (ts)" };
    }
    if (
      payload.ttl !== undefined &&
      payload.ttl !== null &&
      (!Number.isInteger(payload.ttl) || payload.ttl < MIN_TTL_SEC || payload.ttl > MAX_TTL_SEC)
    ) {
      return { valid: false, derivedPubFp, reason: "Invalid v4 ttl" };
    }
    if (payload.expiresAtMs !== undefined && payload.expiresAtMs !== null) {
      if (!Number.isSafeInteger(payload.expiresAtMs) || payload.expiresAtMs <= 0) {
        return { valid: false, derivedPubFp, reason: "Invalid v4 expiresAtMs" };
      }
      if (payload.ttl !== undefined && payload.ttl !== null) {
        if (payload.expiresAtMs !== payload.ts + payload.ttl * 1000) {
          return { valid: false, derivedPubFp, reason: "Mismatched v4 ttl and expiresAtMs" };
        }
      }
    }
    if (payload.encPub !== undefined && payload.encPub !== null) {
      if (typeof payload.encPub !== "string") {
        return { valid: false, derivedPubFp, reason: "Invalid v4 encPub" };
      }
      try {
        if (unb64(payload.encPub).length !== 32) {
          return { valid: false, derivedPubFp, reason: "Invalid v4 X25519 encPub length" };
        }
      } catch {
        return { valid: false, derivedPubFp, reason: "Malformed v4 encPub base64" };
      }
    }
    const blockId = computeBlockIdV4({ ...payload, pubFp: derivedPubFp });
    if (payload.blockId !== undefined && payload.blockId !== null) {
      if (typeof payload.blockId !== "string" || payload.blockId.toLowerCase() !== blockId) {
        return { valid: false, derivedPubFp, reason: "Content-addressed blockId mismatch" };
      }
    }
    if (parentSet.has(blockId)) {
      return { valid: false, derivedPubFp, reason: "Self-referential parentHash rejected" };
    }
    const canonicalV4 = canonicalEnvelopeV4({
      version: 4,
      kind: payload.kind,
      alias: payload.alias,
      pubFp: derivedPubFp,
      clientSeq: payload.clientSeq,
      t: payload.t,
      meta: payload.meta ?? null,
      ttl: payload.ttl ?? null,
      expiresAtMs: payload.expiresAtMs ?? null,
      epoch: payload.epoch ?? 0,
      parentHashes: payload.parentHashes,
      ts: payload.ts,
      encPub: payload.encPub ?? null,
      roomFp: roomFp.toLowerCase(),
    });
    const ok = await verifyEnvelope(payload.pub, payload.sig, canonicalV4);
    return ok
      ? {
          valid: true,
          derivedPubFp,
          version: 4,
          blockId,
          encPub: payload.encPub ?? null,
          parentHashes: normalizeParentHashes(payload.parentHashes),
          ts: payload.ts,
          expiresAtMs: payload.expiresAtMs ?? null,
        }
      : { valid: false, derivedPubFp, reason: "Invalid ECDSA signature" };
  }

  if (version === 3) {
    if (!HEX64_RE.test(claimedFp) || claimedFp !== derivedPubFp) {
      return { valid: false, derivedPubFp, reason: "256-bit pubFp mismatch" };
    }
    if (!HEX64_RE.test(String(roomFp ?? ""))) {
      return { valid: false, derivedPubFp, reason: "Missing room context for v3 verification" };
    }
    const canonicalV3 = canonicalEnvelopeV3({
      version: 3,
      kind: payload.kind,
      alias: payload.alias,
      pubFp: derivedPubFp,
      clientSeq: payload.clientSeq,
      t: payload.t,
      meta: payload.meta ?? null,
      ttl: payload.ttl ?? null,
      epoch: payload.epoch ?? 0,
      roomFp: roomFp.toLowerCase(),
    });
    const ok = await verifyEnvelope(payload.pub, payload.sig, canonicalV3);
    return ok
      ? { valid: true, derivedPubFp, version: 3 }
      : { valid: false, derivedPubFp, reason: "Invalid ECDSA signature" };
  }

  // Legacy V2 envelope: always rejected in v4-gated rooms; otherwise requires explicit allowLegacyV2 opt-in.
  if (roomKdfVersion === 4) {
    return {
      valid: false,
      derivedPubFp,
      version: 2,
      reason: "Legacy V2 envelope rejected in v4 room",
    };
  }
  if (!allowLegacyV2) {
    return {
      valid: false,
      derivedPubFp,
      version: 2,
      reason: "Legacy V2 envelope rejected (enable --allow-legacy-v2 for legacy v2/v3 rooms)",
    };
  }
  const allowShortPrefix = roomKdfVersion === 2 || roomKdfVersion === 3;
  const fpMatches =
    claimedFp === derivedPubFp ||
    (allowShortPrefix && /^[0-9a-f]{8}$/.test(claimedFp) && derivedPubFp.startsWith(claimedFp));
  if (!fpMatches) {
    return { valid: false, derivedPubFp, reason: "pubFp does not match public key" };
  }

  const canonicalV2 = JSON.stringify([
    payload.kind,
    payload.alias,
    payload.t,
    payload.clientSeq,
    payload.pubFp,
    payload.meta ?? null,
  ]);
  let ok = await verifyEnvelope(payload.pub, payload.sig, canonicalV2);
  if (!ok && payload.meta && typeof payload.meta === "object") {
    const canonicalSorted = JSON.stringify([
      payload.kind,
      payload.alias,
      payload.t,
      payload.clientSeq,
      payload.pubFp,
      canonicalizeJsonValue(payload.meta),
    ]);
    ok = await verifyEnvelope(payload.pub, payload.sig, canonicalSorted);
  }
  return ok
    ? { valid: true, derivedPubFp, version: 2 }
    : { valid: false, derivedPubFp, reason: "Invalid ECDSA signature" };
}

export async function createIdentity({ exportable = false, durable = false } = {}) {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, exportable, [
    "sign",
    "verify",
  ]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const pubFp = await sha256Hex(rawPub);
  const x25519 = generateX25519Keypair();
  return {
    pub: b64(rawPub),
    pubFp,
    signKey: pair.privateKey,
    publicKey: pair.publicKey,
    encPub: x25519.encPub,
    encPriv: x25519.encPriv,
    durable,
  };
}

export function wipeIdentity(identity) {
  if (!identity || typeof identity !== "object") return;
  if (identity.encPriv instanceof Uint8Array) {
    identity.encPriv.fill(0);
  }
}

export async function exportDurableIdentity(identity) {
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", identity.signKey));
  return {
    v: 2,
    pub: identity.pub,
    pubFp: identity.pubFp,
    pkcs8: b64(pkcs8),
    encPub: identity.encPub ?? null,
    encPriv: identity.encPriv instanceof Uint8Array ? b64(identity.encPriv) : null,
  };
}

export async function importDurableIdentity(record) {
  if (
    !record ||
    (record.v !== 1 && record.v !== 2) ||
    typeof record.pub !== "string" ||
    typeof record.pkcs8 !== "string"
  ) {
    throw new Error("Invalid durable identity record");
  }
  const derivedPubFp = await derivePubFpFromRawPub(record.pub);
  if (!derivedPubFp) throw new Error("Invalid durable identity public key");
  const signKey = await subtle.importKey(
    "pkcs8",
    unb64(record.pkcs8),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  let encPub = typeof record.encPub === "string" ? record.encPub : "";
  let encPriv = typeof record.encPriv === "string" ? unb64(record.encPriv) : null;
  if (!encPub || !(encPriv instanceof Uint8Array) || encPriv.length !== 32) {
    const x = generateX25519Keypair();
    encPub = x.encPub;
    encPriv = x.encPriv;
  }
  return {
    pub: record.pub,
    pubFp: derivedPubFp,
    signKey,
    encPub,
    encPriv,
    durable: true,
  };
}

export async function signEnvelope(signKey, canonical) {
  const sigBuf = await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    signKey,
    enc.encode(canonical),
  );
  return b64(new Uint8Array(sigBuf));
}

export async function seal(key, payload, aad) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const params = aad
    ? { name: "AES-GCM", iv, additionalData: enc.encode(aad) }
    : { name: "AES-GCM", iv };
  const data = padPlaintext(enc.encode(JSON.stringify(payload)));
  const sealed = await subtle.encrypt(params, key, data);
  return { ciphertext: b64(new Uint8Array(sealed)), iv: b64(iv) };
}

export async function open(key, ciphertext, iv, aad) {
  try {
    const uIv = unb64(iv);
    const params = aad
      ? { name: "AES-GCM", iv: uIv, additionalData: enc.encode(aad) }
      : { name: "AES-GCM", iv: uIv };
    const plain = await subtle.decrypt(params, key, unb64(ciphertext));
    return JSON.parse(dec.decode(plain).trimEnd());
  } catch {
    return null;
  }
}

export function canonicalBlockSeedV2({
  prevHash,
  height,
  alias,
  kind,
  ciphertext,
  iv,
  createdAtMs,
  nonce,
}) {
  return `openbit:block:v2|${prevHash}|${height}|${alias}|${kind}|${ciphertext}|${iv}|${createdAtMs}|${nonce}`;
}

export function verifyBlockHashV2(row, expectedPrevHash) {
  if (!row || typeof row !== "object") return false;
  if (expectedPrevHash && row.prev_hash !== expectedPrevHash) return false;
  if (!HEX64_RE.test(String(row.hash ?? ""))) return false;
  if (row.shredded || row.ciphertext === "__shredded__" || !row.ciphertext) {
    return true;
  }
  const hashVersion = Number(row.hash_version ?? 1);
  if (hashVersion !== 2) return true;
  const createdAtMs = Date.parse(row.created_at);
  if (!Number.isFinite(createdAtMs)) return false;
  const seed = canonicalBlockSeedV2({
    prevHash: row.prev_hash,
    height: Number(row.height),
    alias: row.alias,
    kind: row.kind ?? "msg",
    ciphertext: row.ciphertext,
    iv: row.iv,
    createdAtMs,
    nonce: Number(row.nonce ?? 0),
  });
  return sha256HexSync(seed) === String(row.hash).toLowerCase();
}

export async function minePow(seed) {
  let nonce = 0;
  while (nonce < 24_000) {
    const h = await sha256Hex(`${seed}|${nonce}`);
    if (h.startsWith("00")) return { nonce, hash: h };
    nonce++;
  }
  return { nonce, hash: await sha256Hex(`${seed}|${nonce}`) };
}

export function ephemeralBlockAlias() {
  return `nd_${toHex(webcrypto.getRandomValues(new Uint8Array(7)))}`;
}

export function makeAlias() {
  const syl = ["ka", "zo", "ri", "vex", "nul", "dro", "mek", "sil", "tav", "qui", "orb", "lyn"];
  const b = webcrypto.getRandomValues(new Uint8Array(3));
  return `${syl[b[0] % syl.length]}${syl[b[1] % syl.length]}${(b[2] % 90) + 10}`;
}

export const MEDIA_CHUNK_BYTES = 9216;
export const MAX_MEDIA_CHUNK_BYTES = 16384;
export const MAX_MEDIA_IMAGE_BYTES = 262144;
export const MAX_MEDIA_VOICE_BYTES = 184320;
export const MAX_MEDIA_CHUNKS = 64;

export function mediaChunkAad(roomFp, mediaId, chunkIndex, totalChunks) {
  const cleanRoom = String(roomFp ?? "")
    .trim()
    .toLowerCase();
  const cleanMedia = String(mediaId ?? "")
    .trim()
    .toLowerCase();
  if (!HEX64_RE.test(cleanRoom)) {
    throw new Error("Invalid 64-hex roomFp for mediaChunkAad");
  }
  if (!HEX32_RE.test(cleanMedia)) {
    throw new Error("Invalid 32-hex mediaId for mediaChunkAad");
  }
  if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_MEDIA_CHUNKS) {
    throw new Error("Invalid totalChunks for mediaChunkAad");
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
    throw new Error("Invalid chunkIndex for mediaChunkAad");
  }
  return `openbit:media:v1|${cleanRoom}|${cleanMedia}|${chunkIndex}|${totalChunks}`;
}

export async function encryptMediaChunk(
  fileKeyBytes,
  chunkBytes,
  { roomFp, mediaId, chunkIndex, totalChunks, ivOverride = null } = {},
) {
  const keyBuf =
    typeof fileKeyBytes === "string" ? fromHex(fileKeyBytes) : new Uint8Array(fileKeyBytes ?? []);
  if (keyBuf.length !== 32) {
    throw new Error("Media fileKey must be 32 bytes");
  }
  const plain = chunkBytes instanceof Uint8Array ? chunkBytes : new Uint8Array(chunkBytes ?? []);
  if (plain.length === 0 || plain.length > MAX_MEDIA_CHUNK_BYTES) {
    throw new Error(`Media chunk size out of bounds (${plain.length})`);
  }
  const aad = mediaChunkAad(roomFp, mediaId, chunkIndex, totalChunks);
  const iv = ivOverride
    ? new Uint8Array(ivOverride)
    : webcrypto.getRandomValues(new Uint8Array(12));
  if (iv.length !== 12) {
    throw new Error("Media chunk IV must be 12 bytes");
  }
  const key = await subtle.importKey("raw", keyBuf, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
  ]);
  const sealed = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, plain),
  );
  const cipherSha256 = sha256HexSync(sealed);
  return {
    iv: b64(iv),
    ct: b64(sealed),
    cipherSha256,
  };
}

export async function decryptMediaChunk(
  fileKeyBytes,
  { ct, iv, roomFp, mediaId, chunkIndex, totalChunks, expectedCipherSha256 = null } = {},
) {
  try {
    const keyBuf =
      typeof fileKeyBytes === "string" ? fromHex(fileKeyBytes) : new Uint8Array(fileKeyBytes ?? []);
    if (keyBuf.length !== 32) return null;
    if (typeof ct !== "string" || typeof iv !== "string") return null;
    const ctBytes = unb64(ct);
    const ivBytes = unb64(iv);
    if (ivBytes.length !== 12 || ctBytes.length <= 16) return null;
    if (ctBytes.length > MAX_MEDIA_CHUNK_BYTES + 16) return null;
    if (expectedCipherSha256) {
      const actualSha = sha256HexSync(ctBytes);
      if (actualSha !== String(expectedCipherSha256).toLowerCase()) return null;
    }
    const aad = mediaChunkAad(roomFp, mediaId, chunkIndex, totalChunks);
    const key = await subtle.importKey("raw", keyBuf, { name: "AES-GCM", length: 256 }, false, [
      "decrypt",
    ]);
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: ivBytes, additionalData: enc.encode(aad) },
      key,
      ctBytes,
    );
    return new Uint8Array(plain);
  } catch {
    return null;
  }
}
