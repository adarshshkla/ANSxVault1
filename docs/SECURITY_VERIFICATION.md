# A.N.Sx Vault — Security Verification & Cryptographic Assurance Dossier

> **Purpose:** This document provides independently reproducible cryptographic, memory-safety fuzzing, static-analysis, dependency-audit, and regression-test evidence for academic review of **A.N.Sx Vault**. Any evaluator can re-verify every claim on their own machine using `python3 security_verify.py`, `python3 build_engine.py --fuzz`, `bandit`, `pip-audit`, and `pytest`.

---

## 1. Executive Summary

A.N.Sx Vault implements defense-in-depth end-to-end encrypted storage and transfer across six cryptographic and systems layers:

1. **Hardened Native Bulk Encryption & Erasure Coding (`shatter_engine.cpp`):** `zlib` compression → **AES-256-GCM** (OpenSSL 3 EVP) → **Reed-Solomon RS(12,8)** over GF($2^8$) producing 12 self-describing CRC32-checked shards (any 8 reconstruct the file; Byzantine CRC32 subset recovery; wrong key or tampering returns `-11` with zero output; streaming disk inflate blocks decompression bombs with `-12`). Compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2` and verified under **AddressSanitizer + UndefinedBehaviorSanitizer fuzzing** (`fuzz_unshatter.cpp`).
2. **Compact Binary `.ansx` Packages & Forward-Secret Hybrid Post-Quantum Encapsulation (`ghost_map.py` Mode 4 PQXDH & Mode 3):**
   - **Compact Binary Container (`ANSXBIN1` default):** Default `.ansx` packages store the authenticated encrypted blob directly with `0600` permissions — **eliminating Pillow / image parser exposure** on the default encrypt/decrypt path and cutting inline package overhead from ~11× noise PNG down to ~2×. Legacy PNG LSB packages remain transparently readable and optionally creatable.
   - **Mode 4 (PQXDH Forward Secrecy):** Combines classical **RSA-4096-OAEP**, ephemeral **X25519**, and ephemeral **NIST FIPS 203 `ML-KEM-768`** via transcript-bound **HKDF-SHA256** into **AES-256-GCM** with length-prefixed AAD over all framing fields. Hybrid-signed one-time prekeys (OTPKs) are claimed atomically on the relay and permanently deleted from both memory and `{operator}.prekeys.enc` immediately after AEAD decryption succeeds.
   - **Mode 3 (Hybrid PQ fallback):** Combines static **RSA-4096-OAEP + ML-KEM-768** when no OTPK is available.
   - **Bucketed Ciphertext Padding:** Power-of-two padding (minimum 4 KiB) hides exact manifest/payload lengths from the relay and network observers.
3. **Post-Quantum Hybrid Package Signatures (`vault_service.py`):** Packages are signed with **RSA-PSS-SHA256 + NIST FIPS 204 `ML-DSA-65`** (native OpenSSL 3.5+ EVP) over `(domain, signer, recipient_fingerprint, SHA-256(manifest))`, with mandatory downgrade-attack rejection when a pinned contact publishes an `ML-DSA-65` key.
4. **Memory-Hard Identity Protection & `mlock()` Key Custody (`security_core.py`, `shatter_engine.cpp`):** Private keys (`RSA-4096`, `ML-KEM-768`, `ML-DSA-65`) are AES-256-GCM-wrapped under **Argon2id** (`64 MiB`, `t=3`, `p=4`, RFC 9106, bounded KDF parameters) salted with `32-byte random salt ‖ OS Keychain secret`. Unlocked keys are mirrored in native **`mlock()`-backed C++ memory** and zeroized via **`OPENSSL_cleanse()`** on lock.
5. **Zero-Knowledge Relay with Signed Key Transparency, GUI Key Rotation, Offline Revocation & Sealed Sender (`relay/server.py`, `relay_client.py`, `ui/`):**
   - **Ed25519 Signed Tree Heads (STH) + Client-Pinned Anti-Rollback:** Every registration, key rotation, and revocation appends to an immutable SHA-256 hash chain signed by the relay's Ed25519 key; clients pin `(relay_pub, count, head_hash)` locally to reject rollbacks, history rewrites, and first-contact PQ key stripping.
   - **Transactional GUI Key Rotation & Offline Emergency Revocation (`Settings → Account`):** Triple proof-of-possession rotation (`POST /v1/identity/rotate`, with automatic rollback on relay failure and automatic local vault re-sealing) plus offline `.ansx_revoke` certificate export and submission (`POST /v1/identity/revoke`).
   - **GUI-Integrated Sealed Sender Transfers:** Encrypted per-operator delivery tokens are exchanged out-of-band in `.ansx_id` files and automatically piggybacked inside hybrid-signed E2E-encrypted manifests; `Send` uploads anonymously via `POST /v1/transfers/sealed` (failing closed on rotated tokens) while `Inbox` displays sealed transfers and cryptographically verifies the real sender upon opening.
6. **Trimmed Hash-Pinned Supply Chain & Automated CI (`.github/workflows/security-ci.yml`, `requirements.lock`):** Dead Polygon Amoy Solidity/Web3 and unauthenticated LAN UDP discovery code have been completely removed, cutting the dependency surface by >40% (from 69 to **41 packages**), all pinned with exact **SHA-256 wheel/sdist hashes** (`--require-hashes`, **0 CVEs** via `pip-audit`), paired with GitHub Actions CI running ASan/UBSan fuzzing (10,000 iterations), `security_verify.py`, `pytest`, Bandit, CodeQL, and OpenSSF Scorecard.

---

## 2. Cryptographic & Standards Alignment Matrix

| Control Domain | Implementation | Standard / Reference | Verified By |
|---|---|---|---|
| Bulk Confidentiality & Integrity | AES-256-GCM (96-bit CSPRNG nonce, 128-bit tag, AAD over header/salt/length) | NIST FIPS 197, SP 800-38D | `security_verify.py`, `test_engine.py` |
| Forward-Secret PQ Key Exchange | **Mode 4 PQXDH:** RSA-4096-OAEP + Ephemeral X25519 + Ephemeral **ML-KEM-768** + OTPK burn inside compact `.ansx` (`ANSXBIN1`) | **NIST FIPS 203**, RFC 7748, RFC 5869 | `security_verify.py`, `test_security_fixes.py` |
| Post-Quantum Hybrid Signatures | **RSA-PSS-SHA256 + ML-DSA-65** (`1952B` pub / `4032B` priv / `3309B` sig) + downgrade defense | **NIST FIPS 204**, RFC 8017 | `security_verify.py`, `test_security_fixes.py` |
| Password / Card Key Derivation | **Argon2id** (`m=65536 KiB`, `t=3`, `p=4`) + 32-byte salt + OS Keychain secret | **RFC 9106**, OWASP Password Storage | `security_verify.py`, `test_security_fixes.py` |
| Metadata Privacy | Power-of-2 bucketed ciphertext padding (min 4 KiB) + GUI-wired **Sealed Sender** delivery tokens | Signal Sealed Sender / Traffic Padding | `security_verify.py`, `test_security_fixes.py` |
| Directory Integrity & Lifecycle | **Ed25519 Signed Tree Head** SHA-256 hash chain + client anti-rollback pinning + transactional GUI rotation/revocation | RFC 6962 / Key Transparency + TOFU | `security_verify.py`, `test_security_fixes.py` |
| Native Memory Safety | `-fstack-protector-strong -D_FORTIFY_SOURCE=2`, `mlock()` + `OPENSSL_cleanse()` custody, **ASan+UBSan fuzzing** | CWE-119/120/409/244 | `build_engine.py --fuzz`, `security_verify.py` |
| SSRF & Input Defenses | HTTPS-only single-resolution IP pinning (`_PinnedTLSAdapter`), `allow_redirects=False`, path/Bidi sanitization | OWASP ASVS v4.0 / SSRF Cheat Sheet | `security_verify.py`, `test_security_fixes.py` |
| Static Analysis (SAST) | Bandit v1.9.4 across 15,336 LOC (`defusedxml`, zero MD5/SHA1/unchecked `urlopen`) | OWASP ASVS V1 / CWE | `bandit -r . -ll` (**0 High, 0 Medium**) |
| Supply-Chain Integrity | 41 packages pinned with exact **SHA-256 hashes** (`--require-hashes`, 28 dead web3/eth deps removed) + `pip-audit` + CI | NIST SSDF / SLSA / OWASP A06 | `pip-audit -r requirements.lock --disable-pip` (**0 CVEs**) |

---

## 3. Independent Reproducible Verification Procedure

Any professor or external auditor can independently re-verify every gate on this codebase:

```bash
# 1. Build hardened native C++17 engine (OpenSSL 3.5+ required for ML-KEM-768 & ML-DSA-65)
python3 build_engine.py

# 2. Run standalone 9-gate cryptographic, ASan/UBSan fuzzing, Bandit & pip-audit verifier
python3 security_verify.py

# 3. Run extended ASan + UBSan C++ memory-safety fuzzer (e.g., 10,000 adversarial shard cases)
python3 build_engine.py --fuzz --iters=10000

# 4. Run complete unit, integration, relay, UI & security regression suite
python3 -m pytest tests -q

# 5. Run third-party SAST & hash-locked CVE scanners directly
python3 -m bandit -r . -x ./tests,./.pytest_cache,./relay_data,./.git -ll
python3 -m pip_audit -r requirements.lock --disable-pip
```

### Verified Run Snapshot (`2026-11-22T06:01:35Z`, macOS arm64, Python 3.11.6, OpenSSL 3.6.3)

| Verification Gate | Result | Summary |
|---|---|---|
| `security_verify.py` (9 live gates) | **PASS (9 / 9)** | Native AEAD+RS(12,8) (Byzantine CRC32 recovery, POSIX `mlock()` + Windows `VirtualLock()`), compact binary `.ansx` ML-KEM-768 + Mode 4 PQXDH (zero Pillow, exact trailing-byte rejection, anonymous Sealed Sender prekey claim, OTPK burn & bucket padding), ML-DSA-65 hybrid signatures + unified 3-tuple downgrade defense, Argon2id (bounded KDF) + fail-closed concurrent KT pinning, SSRF/DNS-pinning/no-redirect/URL-credential/Bidi/signature guards, Relay Signed KT + atomic rotate/revoke SQL + rate limits on rotate/prekeys/delivery-token + fail-closed ML-DSA-65 PoP + authenticated `/v1/identity/users` + Sealed Sender, ASan+UBSan fuzzer, Bandit SAST, pip-audit |
| `pytest tests` | **PASS** | Full unit, pipeline, relay, controller, GUI, UX, cross-OS, and security regression suite |
| `build_engine.py --fuzz --iters=10000` (ASan + UBSan) | **PASS (0 errors)** | 10,000 adversarial malformed/truncated/corrupted shard iterations + PQ/mlock tests; 0 leaks, 0 overflows, 0 UB |
| `bandit -r . -ll` | **PASS (0 High, 0 Medium)** | 15,512 lines of Python scanned; 0 High, 0 Medium issues |
| `pip-audit -r requirements.lock --disable-pip` | **PASS (0 CVEs)** | 41/41 SHA-256 hash-pinned direct + transitive packages (plus cross-OS Windows/Linux keyring markers) audited; 0 skipped, 0 CVEs |
| Live Tailscale Funnel Relay | **ONLINE** | `https://adarshs-macbook-air.tail6f54fc.ts.net/v1/transparency/head` (`200`), unauthenticated `/v1/identity/users` (`401`) |

### Source Integrity Manifest (SHA-256, captured in `docs/verification_snapshot.json`)

| File | SHA-256 Digest |
|---|---|
| `shatter_engine.cpp` | `4f1a98f8d3e52c917a9e81c424a17218b9eb5ccba12dd0e196ce0ef4555b9710` |
| `fuzz_unshatter.cpp` | `6467b94f7e20db5dd60cb8ff675c40fa5553fe97dc13d673f35209320af8c3c2` |
| `build_engine.py` | `615fd120d2f4415a9ff47c6d4ac5d65581cb6defec6733df9c4bb34b8f9aa4a8` |
| `engine.py` | `ee7a668e1723aa4a84f310649bd124493312a8ef6eb9b85252c2f86da25e68b6` |
| `security_core.py` | `1412c6b01828ccdd97cfd6e98b7ee0b1519c9757edec6c1d697cc14194302e68` |
| `ghost_map.py` | `05b314b338cb26b51d0b4d68055cac1b8371cf2391cb65cc7c5b284b5cc69898` |
| `vault_service.py` | `0e8a82753dcfb4612f488ea40ea7be4ee9df21683b8180411d4b22a8fb559dde` |
| `courier.py` | `53e59afe2d9a3857f604bbebb38052068642bcf222e2ac61ced6c5263d9c1edc` |
| `cloud_dispatcher.py` | `3172ec21fb4f6622ceca4c680e1206003972a636e77d22c4419e1e6265d2e5f6` |
| `platform_secret.py` | `f7778ebd95e00920e137e5af9d51b9c4dbc29ec380a71890ccaf8334af4c89b2` |
| `relay/server.py` | `bad61cc6b51044e427a78e32e6eeb5823d3992563a0feba8ed7ab1da19ad0faf` |
| `relay_client.py` | `8ab5ab4a6b7b523bcad8e46a1dfcdf121fb14ca8be8c4e9963c5fdbe048f70c3` |
| `web3_bridge.py` | `5df2407d6127c03d4491e2596b02d07ca0d771593fbda47ab839ae32a46f3ed0` |
| `run_relay.py` | `917eebee1cee854acbefacc073bfbee284b14dd91bba9c0920cf8bae40bb2958` |
| `requirements.lock` | `b3516beaa1624be1dcbd1f9562bd57b6f502a1fc7b9c5d98ce5ef8c79534ac22` |

---

## 4. Honest Scope Boundaries (Tier 3 Hardware / External Items)

1. **Physical NFC Hardware (MIFARE Classic vs. FIDO2 / NTAG 424 DNA):** Eliminating offline physical card cloning requires replacing MIFARE Classic cards with **NTAG 424 DNA** (AES-128 challenge-response) or **FIDO2 / YubiKey (`hmac-secret`)**.
2. **Apple Secure Enclave / Hardware TPM 2.0:** Binding `platform_secret` to Apple Secure Enclave silicon requires an Apple Developer signing identity and Keychain Access Group entitlements; macOS currently uses Keychain (`keyring`), and Linux TPM 2.0 is implemented but untested on physical TPM hardware.
3. **Python Runtime Memory Residuals & In-Process Login Throttle:** While decrypted key blobs are mirrored in `mlock()`-backed native C++ memory and wiped via `OPENSSL_cleanse()` on lock, Python's garbage-collected `str`/`bytes` objects used during OpenSSL/cryptography calls cannot be deterministically zeroed in pure Python. Likewise, the in-memory failed-login backoff (`_failed_logins`) is a UI convenience throttle that resets on app restart; real offline brute-force resistance comes from Argon2id (64 MiB) + OS Keychain `platform_secret`.
4. **Formal Third-Party Attestation:** This reproducible verification suite provides strong deterministic engineering proof, not an accredited third-party compliance certification (ISO 27001, SOC 2, FIPS 140-3, or an independent human pentest report).
