# A.N.Sx Vault — Security model & implementation status

This file is the source of truth for what the code does. If a README, slide or patent
draft says something stronger, this file wins.

## Data path (what actually protects a file)

```
file → zlib → AES-256-GCM → Reed-Solomon RS(12,8) over GF(2^8) → 12 self-describing shards
manifest → Hybrid PQ Signature (RSA-PSS + NIST FIPS 204 ML-DSA-65)
        → Bucketed Padding (power-of-2, >=4 KiB)
        → Mode 4 Forward-Secret PQXDH (RSA-4096-OAEP + Ephemeral X25519 + Ephemeral ML-KEM-768 → HKDF → AES-256-GCM)
        → PNG carrier
```

| Layer | What it gives you |
|---|---|
| AES-256-GCM (`shatter_engine.cpp`) | Confidentiality **and** integrity. Wrong key or any tampering → `-11`, no output written. Streaming disk inflate rejects decompression bombs (`-12`) without OOM. Compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2` and verified under ASan+UBSan fuzzing (`fuzz_unshatter.cpp`). |
| Key = HKDF-SHA256(salt, C1 ‖ C2) | C1 = per-vault random 256-bit key (travels in the encrypted ghost map). C2 = optional second factor (unused for transfers, see below). **A key exists; it is derived, never stored on the shards.** |
| RS(12,8) | Availability: any 8 of 12 shards rebuild the payload; corrupt shards are detected by CRC32 and skipped. |
| Ghost Map Mode 4 & Mode 3 (`ghost_map.py`) | **Mode 4 (Forward-Secret PQXDH):** combines classical RSA-4096-OAEP + ephemeral X25519 + ephemeral NIST FIPS 203 `ML-KEM-768` using signed one-time prekeys that are permanently deleted after AEAD decryption succeeds. **Mode 3 (Hybrid PQ fallback):** static RSA-4096-OAEP + `ML-KEM-768`. Both use power-of-2 bucketed ciphertext padding (min 4 KiB) to hide exact manifest sizes. Falls back to Mode 2 for legacy peers; Mode 0 is disabled by default. |
| Hybrid Post-Quantum Signatures (`vault_service.py`) | Every package signed with **RSA-PSS-SHA256 + NIST FIPS 204 `ML-DSA-65`** (OpenSSL 3.5+). Downgrade stripping of `ML-DSA-65` is rejected when a pinned contact has a PQ signing key. |
| Keyed GF polynomial + evaluation points | The codec differs per vault (one of the 16 primitive polynomials of degree 8; keyed shard x-coordinates). **This is not a security boundary** — the ciphertext is what is protected. |

Shard format v2 is self-describing (52-byte header: magic, version, index, K, N, salt, length, CRC32).

## Transport (the relay)

`sender ──HTTPS──▶ relay (mailbox) ◀──HTTPS── receiver`, with the relay seeing only ciphertext.

1. **Directory, Signed Key Transparency, Rotation & Revocation.** Each user self-registers `name → RSA + ML-KEM-768 + ML-DSA-65 public keys` on the relay with proof of possession. Every registration, dual-signed key rotation (`/v1/identity/rotate`), and online/offline revocation (`/v1/identity/revoke`) is atomically appended to an **Ed25519-signed SHA-256 Key Transparency hash chain** (`/v1/transparency/head`, `/v1/transparency/log`). Clients verify the Signed Tree Head and pin checkpoints locally to detect rollbacks or history rewrites.
2. **One-Time Prekeys (PQXDH) & Sealed Sender.** Clients upload batches of signed ephemeral `(X25519 + ML-KEM-768)` prekeys (`/v1/prekeys`), popped atomically once per transfer (`/v1/prekeys/{user}/claim`) for forward secrecy. Optional **Sealed Sender** delivery tokens (`/v1/delivery-token`, `/v1/transfers/sealed`) hide the sender's identity from the relay while preserving mandatory end-to-end sender signature verification inside the encrypted manifest.
3. **Every authenticated request is signed** (RSA-PSS/SHA-256 over method, path, timestamp, single-use nonce, body hash). Replayed, stale, forged, revoked, or re-targeted requests are rejected.
4. **Send.** The sender re-wraps the vault manifest for the receiver (Mode 4 PQXDH when a verified one-time prekey is claimed, else Mode 3 Hybrid PQ or Mode 2, stripping owner `cloud_refs` and signing with RSA-PSS + ML-DSA-65), then uploads it in 256 KB chunks with per-chunk and whole-file SHA-256 verification.
5. **Consent & Receive.** Nothing is downloaded or opened until the receiver accepts. Unsigned relay packages are rejected before any shard download. Downloads use HTTP Range with strict declared byte caps and SHA-256 verification before acknowledgment deletes the blob.
6. **Housekeeping & DoS Protection.** Blobs expire after 7 days (configurable), per-user quotas, global storage caps, per-(sender, recipient) pending caps, bounded request body streaming, and rate limits apply; finished transfers are purged after 30 days.

Ghost maps may still be delivered out of band (USB, chat, e-mail); the Receive screen has an *Open a ghost map file…* button for that.

**What a hostile relay can do:** observe transfer timing (and sender/receiver unless Sealed Sender is used); drop or delay messages. **What it cannot do:** read contents, forge messages, decrypt past Mode 4 forward-secret transfers even after later key compromise, silently rewrite Key Transparency history past a client's pinned checkpoint, or swap a contact's pinned key.

Shards themselves are stored on S3-compatible targets you configure (`cloud_dispatcher.py`); anything not uploaded travels inline in the ghost map and the UI says so. There are no simulated uploads. Every shard is SHA-256 checked on retrieval, downloads must be HTTPS with DNS-rebinding IP pinning (blocking loopback, RFC 1918 private, link-local, and cloud metadata IPs), and manifest shard names are validated (no path traversal).

## Identity & login

- Private keys (RSA-4096, ML-KEM-768, ML-DSA-65, Ethereum wallet) are stored **only AES-256-GCM-wrapped** (`0600` file permissions). The wrap key derives from **Argon2id** (64 MiB memory cost, 3 iterations, 4 lanes) over `NFC seed / passphrase` with `random 32-byte salt ‖ platform secret`. One-time prekey private halves live in a separate AES-256-GCM-wrapped `{operator}.prekeys.enc` file and are burned permanently upon decryption.
- Older v2 PBKDF2-SHA256 identities are transparently upgraded to Argon2id (and backfilled with `ML-KEM-768` + `ML-DSA-65` keys) on first successful login.
- Unlocked keys are mirrored in native **`mlock()`-backed C++ memory** and wiped via **`OPENSSL_cleanse()`** on lock/logout (`SecurityCore.lock()`).
- Offline emergency revocation certificates (`SecurityCore.generate_revocation_cert`) allow revoking a compromised identity even without holding the original key online.
- Legacy plaintext identities are migrated (and encrypted) on the first successful login.
- The geolocation lock and MAC-address binding were removed from all security decisions (spoofable, flaky, and locked users out when the IP lookup failed).

### Platform secret — be precise about what you have

`platform_secret.backend_name()` reports what is really in use. Backends, best first:

| Backend | Reality |
|---|---|
| `tpm2` | Linux-only TPM 2.0 via `tpm2-tools` (no Windows/macOS TPM backend yet). **Implemented but NOT tested on real hardware here.** |
| `keyring` | The OS keystore: Windows Credential Locker, macOS Keychain or Linux Secret Service. OS-protected, not a discrete security chip. **Not a TPM and must not be described as one.** |
| `file` | 0600 file. Last resort; a warning is logged. |

There is **no Secure Enclave integration** yet (Python cannot reach it without a native helper).

## Sign-in options and local privacy

- **NFC card** (Arduino + PN532) or **passphrase** (min. 12 characters; no hardware needed). Passphrase mode is weaker against an attacker who
  can guess phrases offline, but keys are still encrypted with Argon2id (64 MiB memory-hard cost) plus this machine's protected secret. There is no recovery: losing the
  card/passphrase means the identity's files cannot be opened.
- Several people can share one computer: each person's protected-file list is private to them.
- The app **locks itself when idle** (default 10 minutes; configurable) and wipes decrypted keys from memory on lock.
- File names inside a package are chosen by the sender, so they are **sanitised before saving** (no folders, control characters, or Windows-reserved names) and never overwrite an existing file.
- Received/restored files land in `Downloads/A.N.Sx Vault`. Temporary working files are deleted even when an operation fails.

## Trust model

- Contacts are **pinned on first use** with a SHA-256 fingerprint. A later different key for the same name (relay, LAN or chain) is **rejected**. Keys learned from the network are marked *unverified*; only a manual `.ansx_id` import counts as verified. Compare fingerprints out of band for anything important.
- The LAN listener no longer writes to your contacts blindly: it validates input and uses the packet's real source address.
- **The blockchain layer is optional and off by default.** The relay is the directory and mailbox. `ANSXRegistry.sol` / `SessionBroker.sol` (hardened, tested on a local EVM) remain for anyone who wants a decentralized directory; if used, everything on-chain is public.
- Operator/contact names are validated (`[A-Za-z0-9._-]{1,32}`); they used to become file paths unchecked.

If you do enable the contracts, redeploy them (`python3 deploy_contracts.py`, needs Amoy test MATIC); the ABIs changed.

## Known limitations (not fixed — hardware/infra dependent)

1. **NFC card is a static secret.** The PN532 sketch stores 16 bytes in a MIFARE Classic block. Firmware v2 locks that sector with a per-card key (HMAC of the card UID with the platform secret), which stops ordinary readers and phone apps, but Crypto1 is broken: anyone who gets hold of the card with a Proxmark-class tool can recover the key and copy it. Proper fix: NTAG 424 DNA (AES-128 challenge-response with rolling counter) or a DESFire/JavaCard applet, with the secret never leaving the chip. This needs new cards and firmware.
2. **No TPM/Secure Enclave verified.** See above. "Two hardware roots" is not something this code achieves today.
3. **Presigned URLs last ≤7 days.** They are re-issued from stored references when the owner sends or re-opens a vault (needs the same storage credentials). A shared vault whose recipient waits >7 days needs a fresh send.
4. **Solid or noisy carrier images are detectable by steganalysis.** Confidentiality does not depend on hiding; treat the LSB layer as cosmetic.
5. **Relay metadata.** Even with E2E encryption the relay sees sender, receiver, time and size. Traffic-analysis resistance (padding, mixnets) is out of scope. Notifications are by polling every ~8 s (no push).
7. **No key rotation / account recovery yet.** A registered name is bound to its key forever; losing the key means choosing a new name.
8. **The relay is a single point of availability.** It cannot read or forge, but if it is down nobody can send. Run it with backups and monitoring.
6. Ghost maps embed inline shards, so payloads with no cloud storage configured are limited by image capacity (the carrier grows automatically; very large files need cloud targets).

## Storage targets

`~/.ansx_vault/storage_targets.json` (chmod 600) or `$ANSX_STORAGE_TARGETS`:

Storage target `secret_key` credentials saved on disk are automatically encrypted at rest (`secret_key_enc`) using AES-256-GCM under a key derived from the platform secret (`platform_secret.py`), and plaintext legacy entries are migrated automatically on load.

```json
[{"name": "aws-eu",  "bucket": "my-bucket", "region": "eu-west-1",
  "access_key": "…", "secret_key": "…"},
 {"name": "r2-eu",   "bucket": "ansx", "endpoint_url": "https://<acct>.r2.cloudflarestorage.com",
  "access_key": "…", "secret_key": "…"}]
```

Shard *i* goes to target *i mod len(targets)*. Use least-privilege keys (PutObject/GetObject/DeleteObject on one bucket or prefix; delete is only used when you remove a file and choose to delete its pieces).

## Run the whole system

```bash
pip install -r requirements.txt
python build_engine.py
uvicorn relay.server:create_app --factory --port 8000   # or deploy relay/ (see relay/README.md)
python main.py                                           # each user; set ANSX_RELAY_URL for a remote relay
```

## Build, test & reproducible security verification

```bash
python3 build_engine.py       # builds the native engine for THIS OS (needs a C++17 compiler, OpenSSL 3.5+ for ML-KEM-768, zlib)
pip install -r requirements-dev.txt
python3 -m pytest tests -q    # engine, identity, ghost map, cloud, relay, security fixes, contracts (local EVM)
python3 security_verify.py    # reproducible cryptographic KATs, Key Transparency, Bandit SAST & pip-audit verification
pyinstaller ANSxVault.spec    # optional: one-folder app bundle for the current OS
```

See [docs/SECURITY_VERIFICATION.md](docs/SECURITY_VERIFICATION.md) for the formal academic security verification dossier and control matrix.

## Platform notes

The project is OS-neutral (Windows, Linux, macOS): pure-Python code plus one portable C++17 library.

| | Windows | Linux | macOS |
|---|---|---|---|
| Native engine | `shatter.dll` (MSYS2 g++, clang++ or MSVC) | `libshatter.so` | `libshatter.dylib` |
| Platform-secret backend | Credential Locker | Secret Service, or TPM2 | Keychain |
| Serial port for the PN532 reader | `COMx` | `/dev/ttyACM*`, `/dev/ttyUSB*` | `/dev/cu.usb*` |
| File permissions (0700/0600) | Not enforced (relies on your user profile ACLs) | Enforced | Enforced |

Windows tips: install OpenSSL 3 and zlib through MSYS2 (`pacman -S mingw-w64-ucrt-x86_64-openssl mingw-w64-ucrt-x86_64-zlib`) or vcpkg and point `OPENSSL_DIR` at the prefix. On Linux headless servers without a Secret Service, the platform secret falls back to a file and logs a warning.
