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
  - Every `v3`/`v2` envelope is verified with zero default-valid state. Legacy `v2` envelopes are rejected in `v4` rooms and disabled by default everywhere else unless explicitly enabled (`--allow-legacy-v2` / Android settings) for legacy `v2/v3` rooms. `v3` signatures cover `[3, kind, alias, pubFp, clientSeq, text, canonicalMeta, ttl, epoch, roomFp]`.
  - Envelope replay tracking (`seenSenderSeq`, keyed by `(senderPubFp, clientSeq)`) is **per-session in memory** and clears when the session ends or locks; rejoining an existing room re-populates `seenSenderSeq` as history blocks are fetched.

- **Epoch Key Rotation (Legacy PSK Ratchet) & MLS Migration Plan:**
  - `/rekey` performs **symmetric PSK epoch rotation** (`HMAC-SHA256`) without post-compromise security. It isolates ciphertexts across epochs by AAD (`<fingerprint>:e<N>`), **but does NOT provide MLS RFC 9420 TreeKEM post-compromise protection** against an observer or member who recorded the epoch in which a `rekey` block was sent.
  - **Planned Migration:** Replace the PSK epoch rotation with an audited cross-platform **MLS (RFC 9420)** implementation once matching Node.js and Kotlin/JVM TreeKEM libraries are integrated.

- **Bitcoin & Lightning Settlement:**
  - OpenBit is non-custodial and never stores Bitcoin seed phrases or spending keys.
  - **On-chain verification & attribution:** By default (`mempool.space`), confirmations and outputs are **provider-reported** (`authoritative: false`; a third-party `404` on a previously confirmed tx keeps `UNVERIFIED` and never downgrades to `REORGED`) unless `OPENBIT_BTC_RPC_URL` is configured. Bitcoin Core JSON-RPC requires `-txindex=1` (unless a `blockHash` is passed via `/verifytx [block#] <txid> [blockHash]`) to query confirmed transactions via `getrawtransaction`. Auth failures, missing `-txindex=1`, RPC timeouts, or HTTP 5xx/network errors return `UNVERIFIED` and never downgrade a previously confirmed settlement (`CONFIRMED` / `FINAL`). Unconfirmed (`0-conf`) transactions enter `MEMPOOL_SEEN` and are never accepted as `CONFIRMED`. Untrusted peers' `verifiedOnChain: true` claims are never trusted locally. **Important attribution limitation:** On-chain UTXO inspection proves only that the destination *address* received funds, **not** which room member sent the transaction (`txIdFirstClaim` only prevents reusing a txid across claims, and a front-running room member can claim another payer's public split txid). When strict sender attribution is required in splits, issue unique per-payer receive addresses or use Lightning/NWC (`payment_hash` + `preimage` proof).
  - **Lightning / NWC:** Validates BOLT-11 mainnet invoices (checksum, timestamp, expiry, `payment_hash`, and 65-byte secp256k1 signature), requires a 32-byte `payment_hash` and unconditionally verifies 32-byte hex preimages via `SHA-256(preimage) == payment_hash`, prefers **NIP-44 v2** (ChaCha20 + HMAC-SHA256) with explicit NIP-04 fallback, and enforces strict `e`/`p` tag, sender, timestamp, and anti-replay checks.
  - **Local NWC Vault (`~/.openbit/wallet.enc` & Android `WalletVault`):**
    - CLI defaults to **Argon2id passphrase encryption (`v2`)** enforcing >=10 chars (rejecting all-digit PINs and common passphrases), written atomically (temp file + `fsync` + `rename` + `chmod 0600`). OS keychains (`keytar`/`secret-tool`/`security`) are intentionally not used to avoid native-addon dependencies and headless SSH failures. Legacy `v1` device-key mode (`--allow-device-key-wallet`) stores the raw AES key in `~/.openbit/wallet.key` (`0600`) and protects only against unprivileged reads of `wallet.enc` alone — any process that can read `~/.openbit/` can decrypt it; upgrade with `/wallet migrate`.
    - Android stores the NWC URI in `SharedPreferences` encrypted with an `AndroidKeyStore` AES-256-GCM key (`setUserAuthenticationRequired(false)` is a documented UX trade-off because `MainActivity` is a `ComponentActivity` without `BiometricPrompt` flow, and requiring StrongBox breaks devices without a dedicated hardware chip). `/nuke` deletes both preferences and the Keystore alias.
  - **Peer Trust (`/verifypeer`):** Ephemeral ECDSA identities rotate every session, so `/verifypeer` confirmation is in-memory per session only (persisted in `~/.openbit/verified_peers.json` strictly when `--durable-id` is enabled). Both CLI and Android warn on wallet blocks and block payments/QR/NWC to unverified peer keys unless verified out-of-band or explicitly overridden (`--allow-unverified-pay`).

- **TTL & Server Shredding:**
  - Server-side TTL expiration (`1..86400` seconds) is **best-effort logical expiry / column overwrite** (`__shredded__` / `''`). It does not guarantee physical cryptographic erasure of historical OS swap, RAM pages, or PostgreSQL WAL/backups.

- **Metadata Visible to Servers:**
  - Even with end-to-end encrypted payloads, relays/Supabase observe: client IP (unless routed via Tor SOCKS5h), request timing, block count, padded ciphertext bucket size (`1024` / `4096` / `14400`), `gate_id`, and `code_hash` room auth fingerprint. Mempool queries reveal queried `txid`s to `mempool.space` unless routed over Tor or a self-hosted Bitcoin Core node.
