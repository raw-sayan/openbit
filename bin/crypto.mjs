/**
 * Shared PayloadV2 & Dial-Code Cryptography for bitchain CLI.
 * Wire-compatible with bitchain-android (CryptoEngine.kt).
 */

import { createHash, webcrypto } from "node:crypto";

const subtle = webcrypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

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

export function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function b64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

export function unb64(str) {
  return new Uint8Array(Buffer.from(str, "base64"));
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  return toHex(await subtle.digest("SHA-256", bytes));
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

export async function computeGateCredentials(phrase, passcode) {
  const cleanPass = validateRoomPasscode(passcode);
  const normalized = normalizePhrase(phrase);
  const [gateId, bundle] = await Promise.all([
    computeGateId(normalized),
    deriveRoomBundle(normalized, { pin: cleanPass, version: "v3" }),
  ]);
  return { gateId, verifier: bundle.gateVerifier, bundle };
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
    if (!/^[0-9a-f]{64}$/i.test(secretKey)) {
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

export function randomPhrase() {
  const r = webcrypto.getRandomValues(new Uint32Array(4));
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
  const trimmed = rawInput.trim();
  if (!trimmed) {
    const phrase = randomPhrase();
    return { phrase, label: phrase.split(" ")[0], fromDial: null };
  }
  if (/^[0-9*#]{4,12}$/.test(trimmed)) {
    const { digits, phrase } = await dialCodeToPhrase(trimmed, salt);
    return { phrase, label: `dial-${digits}`, fromDial: digits };
  }
  return { phrase: trimmed, label: trimmed.split(" ")[0], fromDial: null };
}

export async function deriveRoomBundle(phrase, { pin = "", version = "v2" } = {}) {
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
    return { version, fingerprint: fp, aesKey, tagKey, ratchetKey, epoch: 0 };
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
    fingerprint: toHex(authBits),
    aesKey,
    tagKey,
    ratchetKey,
    epoch: 0,
    ...(gateVerifierBits ? { gateVerifier: toHex(gateVerifierBits) } : {}),
  };
}

export function epochAad(bundle) {
  if (bundle.version === "v1") {
    return bundle.epoch > 0 ? `v1:e${bundle.epoch}` : undefined;
  }
  return bundle.epoch === 0 ? bundle.fingerprint : `${bundle.fingerprint}:e${bundle.epoch}`;
}

export async function ratchetBundle(bundle, nextEpoch, seed) {
  if (!Number.isInteger(nextEpoch) || nextEpoch <= bundle.epoch || nextEpoch - bundle.epoch > 64) {
    throw new Error(`Invalid epoch ratchet ${bundle.epoch} -> ${nextEpoch}`);
  }
  let currentRatchetKey = bundle.ratchetKey;
  let currentAesKey = bundle.aesKey;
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
    [currentAesKey, currentRatchetKey] = await Promise.all([
      subtle.importKey("raw", aesBits, { name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]),
      subtle.importKey("raw", ratchetBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
    ]);
  }
  return { ...bundle, aesKey: currentAesKey, ratchetKey: currentRatchetKey, epoch: nextEpoch };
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

export async function verifyEnvelope(pubB64, sigB64, canonical) {
  try {
    const pubKey = await subtle.importKey(
      "raw",
      unb64(pubB64),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      unb64(sigB64),
      enc.encode(canonical),
    );
  } catch {
    return false;
  }
}

export async function createIdentity() {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  return {
    pub: b64(rawPub),
    pubFp: (await sha256Hex(rawPub)).slice(0, 8),
    signKey: pair.privateKey,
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
