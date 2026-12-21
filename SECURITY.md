# Security Policy & Threat Model

## Reporting a Vulnerability

Please **do not** open public GitHub issues for sensitive cryptographic, wallet-handling, relay-disclosure, or Android stealth-mode vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on `https://github.com/raw-sayan/openbit` with:
- Affected component (`bin/openbit.mjs`, `bin/nwc.mjs`, `relay/server.mjs`, `android/`, or `supabase/migrations/`)
- Reproduction steps or proof-of-concept
- Expected vs. actual cryptographic or transport behavior

## Security Architecture & Honest Boundaries

- **Room Secret & Key Derivation (`v4` / `v3` / `v2`):**
  - New passcode-gated rooms (`v4`) derive master key material via **Argon2id** (`m=32768 KiB, t=2, p=1`) with a per-room random 128-bit `kdf_salt`, followed by `HKDF-SHA256` domain separation (`openbit:v4:auth`, `cipher`, `presence`, `tag`, `ratchet`, `gate-verifier`). Existing `v3` (`PBKDF2 600k`) and `v2` (`PBKDF2 310k`) rooms remain compatible via versioned gate metadata.
  - Room phrases and creator passcodes never leave the client. However, 4-digit dial codes alone have low discovery entropy (`10,000` slots); strong 8–64 char passcodes (or high-entropy room secrets) are required to protect against offline/rate-limited guessing.
  - The server enforces **gate-to-room binding** so a primary or decoy verifier can only unlock its bound room fingerprint.

- **Identity & Message Authentication (`v3` Envelopes):**
  - Clients default to **ephemeral session ECDSA P-256 identities** (or optional encrypted durable identities via `--durable-id` stored in `~/.openbit/identity.enc`, wiped on `/nuke`).
  - Sender fingerprints (`pubFp`) are full **256-bit (64-hex) SHA-256** digests independently derived from the received public key; short 8-char slices are never used as identity keys.
  - Every `v3`/`v2` envelope is verified with zero default-valid state and replay-protected by `(senderPubFp, clientSeq)`. `v3` signatures cover `[3, kind, alias, pubFp, clientSeq, text, canonicalMeta, ttl, epoch, roomFp]`.

- **Epoch Key Rotation (Legacy PSK Ratchet) & MLS Migration Plan:**
  - `/rekey` performs **symmetric PSK epoch key rotation** (`HMAC-SHA256`). It isolates ciphertexts across epochs by AAD (`<fingerprint>:e<N>`), **but does NOT provide MLS RFC 9420 TreeKEM post-compromise security or true per-message forward secrecy** against an observer/member who recorded the epoch in which a `rekey` block was sent.
  - **Planned Migration:** Replace the PSK epoch rotation with an audited cross-platform **MLS (RFC 9420)** implementation once matching Node.js and Kotlin/JVM TreeKEM libraries are integrated.

- **Bitcoin & Lightning Settlement:**
  - OpenBit is non-custodial and never stores Bitcoin seed phrases or spending keys.
  - **On-chain verification:** By default (`mempool.space`), confirmations and outputs are **provider-reported** (not independent SPV/Bitcoin Core validation) unless `OPENBIT_BTC_RPC_URL` is configured. Unconfirmed (`0-conf`) transactions enter `MEMPOOL_SEEN` and are never accepted as `CONFIRMED`. Untrusted peers' `verifiedOnChain: true` claims are never trusted locally.
  - **Lightning / NWC:** Validates BOLT-11 mainnet invoices (checksum, timestamp, expiry, `payment_hash`, and 65-byte secp256k1 signature), verifies 32-byte hex preimages via `SHA-256(preimage) == payment_hash`, prefers **NIP-44 v2** (ChaCha20 + HMAC-SHA256) with explicit NIP-04 fallback, and enforces strict `e`/`p` tag, sender, timestamp, and anti-replay checks.

- **TTL & Server Shredding:**
  - Server-side TTL expiration (`1..86400` seconds) is **best-effort logical expiry / column overwrite** (`__shredded__` / `''`). It does not guarantee physical cryptographic erasure of historical OS swap, RAM pages, or PostgreSQL WAL/backups.

- **Metadata Visible to Servers:**
  - Even with end-to-end encrypted payloads, relays/Supabase observe: client IP (unless routed via Tor SOCKS5h), request timing, block count, padded ciphertext bucket size (`1024` / `4096` / `14400`), `gate_id`, and `code_hash` room auth fingerprint. Mempool queries reveal queried `txid`s to `mempool.space` unless routed over Tor or a self-hosted Bitcoin Core node.
