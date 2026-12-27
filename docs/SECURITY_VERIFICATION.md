# ENTANGLE — Security Verification & Cryptographic Assurance Dossier

> **Purpose:** This document provides independently reproducible cryptographic, memory-safety fuzzing, static-analysis, dependency-audit, and regression-test evidence for academic review of **ENTANGLE**. Any evaluator can re-verify every claim on their own machine using `python3 security_verify.py`, `python3 build_engine.py --fuzz`, `python3 generate_sbom.py`, `bandit`, `pip-audit`, and `pytest`.
>
> **See also:** Full OWASP TCASVS / OWASP ASVS 5.0 / STRIDE / CERT-In VAPT Readiness Dossier in [`docs/OWASP_COMPLIANCE_DOSSIER.md`](OWASP_COMPLIANCE_DOSSIER.md), printable PDF [`docs/ENTANGLE_Security_Compliance_Dossier.pdf`](ENTANGLE_Security_Compliance_Dossier.pdf), and CycloneDX 1.5 SBOM [`docs/sbom.cdx.json`](sbom.cdx.json).

---

## 1. Executive Summary

ENTANGLE implements defense-in-depth end-to-end encrypted storage and transfer across six cryptographic and systems layers:

1. **Hardened Native Bulk Encryption, Erasure Coding & Load-Time Integrity (`shatter_engine.cpp`, `build_engine.py`, `engine.py`):** `zlib` compression → **AES-256-GCM** (OpenSSL 3 EVP) → **Reed-Solomon RS(12,8)** over GF($2^8$) producing 12 self-describing CRC32-checked shards (any 8 reconstruct the file; Byzantine CRC32 subset recovery; wrong key or tampering returns `-11` with zero output; streaming disk inflate blocks decompression bombs with `-12`). Compiled with `-fstack-protector-strong -D_FORTIFY_SOURCE=2` (+ Linux Full RELRO), protected at load time by SHA-256 sidecar verification (`<lib>.sha256`) before `ctypes.CDLL()`, and verified under **AddressSanitizer + UndefinedBehaviorSanitizer fuzzing** (`fuzz_unshatter.cpp`).
2. **Compact Binary `.ansx` Packages & Forward-Secret Hybrid Post-Quantum Encapsulation (`ghost_map.py` Mode 4 PQXDH & Mode 3):**
   - **Compact Binary Container (`ANSXBIN1` default):** Default `.ansx` packages store the authenticated encrypted blob directly with `0600` permissions — **eliminating Pillow / image parser exposure** on the default encrypt/decrypt path, rejecting appended trailing smuggling bytes (`exact=True`), and cutting inline package overhead from ~11× noise PNG down to ~2×. Legacy PNG LSB packages remain transparently readable and optionally creatable.
   - **Mode 4 (PQXDH Forward Secrecy):** Combines classical **RSA-4096-OAEP**, ephemeral **X25519**, and ephemeral **NIST FIPS 203 `ML-KEM-768`** via transcript-bound **HKDF-SHA256** into **AES-256-GCM** with length-prefixed AAD over all framing fields. Hybrid-signed one-time prekeys (OTPKs) are claimed atomically on the relay (including anonymously via delivery token for Sealed Sender) and permanently deleted from both memory and `{operator}.prekeys.enc` immediately after AEAD decryption succeeds.
   - **Mode 3 (Hybrid PQ fallback):** Combines static **RSA-4096-OAEP + ML-KEM-768** when no OTPK is available.
   - **Bucketed Ciphertext Padding:** Power-of-two padding (minimum 4 KiB) hides exact manifest/payload lengths from the relay and network observers.
3. **Post-Quantum Hybrid Package Signatures (`vault_service.py`):** Packages are signed with **RSA-PSS-SHA256 + NIST FIPS 204 `ML-DSA-65`** (native OpenSSL 3.5+ EVP) over `(domain, signer, recipient_fingerprint, SHA-256(manifest))`, with mandatory downgrade-attack rejection when a pinned contact publishes an `ML-DSA-65` key.
4. **Memory-Hard Identity Protection & `mlock()`/`VirtualLock()` Key Custody (`security_core.py`, `shatter_engine.cpp`):** Private keys (`RSA-4096`, `ML-KEM-768`, `ML-DSA-65`) are AES-256-GCM-wrapped under **Argon2id** (`64 MiB`, `t=3`, `p=4`, RFC 9106, bounded KDF parameters) salted with `32-byte random salt ‖ OS Keychain secret`. Unlocked keys are mirrored in native **`mlock()`/`VirtualLock()`-backed C++ memory** (64-slot cap) and zeroized via **`OPENSSL_cleanse()`** on lock.
5. **Zero-Knowledge Relay with Signed Key Transparency, ASVS 5.0 Security Headers, Structured Auditing & Sealed Sender (`relay/server.py`, `relay_client.py`, `ui/`):**
   - **Ed25519 Signed Tree Heads (STH) + Client-Pinned Anti-Rollback:** Every registration, key rotation, and revocation appends to an immutable SHA-256 hash chain signed by the relay's Ed25519 key; clients fail closed if STH signatures are stripped and pin `(relay_pub, count, head_hash)` locally to reject rollbacks, history rewrites, and first-contact PQ key stripping.
   - **OWASP ASVS 5.0 HTTP Security Headers & `[AUDIT]` Logging:** Middleware attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Pragma: no-cache`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Cross-Origin-Resource-Policy: same-origin`, and conditional `Strict-Transport-Security` on verified HTTPS / trusted proxy, alongside structured newline-sanitized `[AUDIT]` security logs (zero secrets).
   - **Transactional GUI Key Rotation, Offline Revocation & Sealed Sender (`Settings → Account`):** Triple proof-of-possession rotation (`POST /v1/identity/rotate`, with automatic rollback on relay failure and automatic local vault re-sealing), offline `.ansx_revoke` certificate export/submission, and GUI-wired Sealed Sender delivery tokens with anonymous OTPK claiming.
6. **Hash-Pinned Supply Chain, CycloneDX 1.5 SBOM & Automated Multi-OS CI (`.github/workflows/security-ci.yml`, `requirements.lock`, `generate_sbom.py`):** Dead Polygon Amoy Solidity/Web3 and unauthenticated LAN UDP discovery code have been completely removed, with **44 packages** (`41` active + `3` OS-scoped Windows/Linux keyring markers) pinned with exact **SHA-256 hashes** (`--require-hashes`, **0 CVEs** via `pip-audit`), a deterministic **OWASP CycloneDX 1.5 SBOM** (`docs/sbom.cdx.json`), and GitHub Actions CI running Linux/macOS/Windows builds, 10,000-iteration ASan/UBSan fuzzing, `security_verify.py`, `pytest`, Bandit, CodeQL, and SBOM artifact uploads.

---

## 2. Cryptographic & Standards Alignment Matrix

| Control Domain | Implementation | Standard / Reference | Verified By |
|---|---|---|---|
| Bulk Confidentiality & Integrity | AES-256-GCM (96-bit CSPRNG nonce, 128-bit tag, AAD over header/salt/length) | NIST FIPS 197, SP 800-38D | `security_verify.py`, `test_engine.py` |
| Forward-Secret PQ Key Exchange | **Mode 4 PQXDH:** RSA-4096-OAEP + Ephemeral X25519 + Ephemeral **ML-KEM-768** + OTPK burn inside compact `.ansx` (`ANSXBIN1`) | **NIST FIPS 203**, RFC 7748, RFC 5869 | `security_verify.py`, `test_security_fixes.py` |
| Post-Quantum Hybrid Signatures | **RSA-PSS-SHA256 + ML-DSA-65** (`1952B` pub / `4032B` priv / `3309B` sig) + downgrade defense | **NIST FIPS 204**, RFC 8017 | `security_verify.py`, `test_security_fixes.py` |
| Password / Card Key Derivation | **Argon2id** (`m=65536 KiB`, `t=3`, `p=4`) + 32-byte salt + OS Keychain secret | **RFC 9106**, OWASP Password Storage | `security_verify.py`, `test_security_fixes.py` |
| Metadata Privacy | Power-of-2 bucketed ciphertext padding (min 4 KiB) + GUI-wired **Sealed Sender** delivery tokens + anonymous prekey claims | Signal Sealed Sender / Traffic Padding | `security_verify.py`, `test_security_fixes.py` |
| Directory Integrity & Lifecycle | **Ed25519 Signed Tree Head** SHA-256 hash chain + client anti-rollback pinning + transactional GUI rotation/revocation | RFC 6962 / Key Transparency + TOFU | `security_verify.py`, `test_security_fixes.py` |
| Native Memory & Binary Safety | `-fstack-protector-strong -D_FORTIFY_SOURCE=2`, `mlock()`/`VirtualLock()` + `OPENSSL_cleanse()`, SHA-256 load-time integrity (`<lib>.sha256`), **ASan+UBSan fuzzing** | **OWASP TCASVS V2/V4**, CWE-119/120/409/244 | `build_engine.py --fuzz`, `security_verify.py`, `test_security_fixes.py` |
| API Hardening, SSRF & Auditing | HTTPS-only single-resolution IP pinning (`_PinnedTLSAdapter`), `allow_redirects=False`, ASVS 5.0 HTTP security headers + HSTS + `[AUDIT]` logs | **OWASP ASVS 5.0 (V4/V14/V15/V17)** | `security_verify.py`, `test_security_fixes.py` |
| Static Analysis (SAST) | Bandit across 16,049 LOC (`defusedxml`, zero MD5/SHA1/unchecked `urlopen`) | OWASP TCASVS V4 / CWE | `bandit -r . -ll` (**0 High, 0 Medium**) |
| Supply-Chain & SBOM | 44 hash-pinned packages (`--require-hashes`), **OWASP CycloneDX 1.5 SBOM** (`docs/sbom.cdx.json`) + `pip-audit` + CI | **OWASP BOM / ASVS 5.0 V16**, NIST SSDF | `generate_sbom.py`, `pip-audit` (**0 CVEs**) |

---

## 3. Independent Reproducible Verification Procedure

Any professor or external auditor can independently re-verify every gate on this codebase:

```bash
# 1. Build hardened native C++17 engine + SHA-256 load-integrity manifest
python3 build_engine.py

# 2. Generate OWASP CycloneDX 1.5 SBOM
python3 generate_sbom.py --out docs/sbom.cdx.json

# 3. Run standalone 9-gate cryptographic, ASan/UBSan fuzzing, Bandit & pip-audit verifier
python3 security_verify.py --json docs/verification_snapshot.json

# 4. Run extended ASan + UBSan C++ memory-safety fuzzer (10,000 adversarial shard cases)
python3 build_engine.py --fuzz --iters=10000

# 5. Run complete unit, integration, relay, UI & security regression suite
QT_QPA_PLATFORM=offscreen python3 -m pytest tests -q

# 6. Run third-party SAST & hash-locked CVE scanners directly
python3 -m bandit -r . -x ./tests,./.pytest_cache,./relay_data,./.git -ll
python3 -m pip_audit -r requirements.lock --disable-pip
```

### Verified Run Snapshot (`2026-11-22T17:26:45Z`, macOS arm64, Python 3.11.6, OpenSSL 3.6.3)

| Verification Gate | Result | Summary |
|---|---|---|
| `security_verify.py` (9 live gates) | **PASS (9 / 9)** | Native AEAD+RS(12,8) + SHA-256 load-time integrity, Mode 4 PQXDH ML-KEM-768 + compact `.ansx` (zero Pillow), ML-DSA-65 hybrid signatures + downgrade defense, Argon2id + `mlock()`/`OPENSSL_cleanse`, SSRF/DNS-pinning/Bidi/signature guards, Relay Signed KT + OWASP ASVS 5.0 HTTP security headers + `[AUDIT]` logs + Sealed Sender + rotation/revocation, ASan+UBSan fuzzer, Bandit SAST, pip-audit |
| `pytest tests` | **PASS (259 / 259)** | 259 passed, 0 failures across full unit, pipeline, relay, controller, GUI, UX, cross-OS, OWASP TCASVS/ASVS 5.0/SBOM, and security regression suites |
| `build_engine.py --fuzz --iters=10000` (ASan + UBSan) | **PASS (0 errors)** | 10,000 adversarial malformed/truncated/corrupted shard iterations + NULL C-ABI + 64-slot `mlock` cap + PQ tests; 0 leaks, 0 overflows, 0 UB |
| `bandit -r . -ll` | **PASS (0 High, 0 Medium)** | 16,049 lines of Python scanned; 0 High, 0 Medium issues |
| `pip-audit -r requirements.lock --disable-pip` | **PASS (0 CVEs)** | 41 active (44 total cross-OS) SHA-256 hash-pinned direct + transitive packages audited; 0 skipped, 0 CVEs |
| `generate_sbom.py` (CycloneDX 1.5) | **PASS (47 components)** | 44 PyPI packages (with PURLs & SHA-256) + 3 native C++17/OpenSSL/zlib components in `docs/sbom.cdx.json` |

### Source Integrity Manifest (SHA-256, captured in `docs/verification_snapshot.json`)

| File | SHA-256 Digest |
|---|---|
| `shatter_engine.cpp` | `0ab85dc22fd6b37d769bad6f3529b2d9061d85c58f59ebf1e68bb034936039ad` |
| `fuzz_unshatter.cpp` | `5333b3adf011211e33c69b7851b4db8a27d095d00e90a79e34a14104a2e00159` |
| `build_engine.py` | `1a2796fc5628c4c2d99611951261a1b8fece17fd8ab03b1da9ca573448533a72` |
| `engine.py` | `df873112cc4c247be443b10db4fdfbbaa326abec38418fdf0118c88929f6bed0` |
| `security_core.py` | `c2c100f45ccf29ad794e2d5655506f2774a7cba910e45a4c49da6b4f3b0ed5b7` |
| `ghost_map.py` | `05b314b338cb26b51d0b4d68055cac1b8371cf2391cb65cc7c5b284b5cc69898` |
| `vault_service.py` | `0e8a82753dcfb4612f488ea40ea7be4ee9df21683b8180411d4b22a8fb559dde` |
| `courier.py` | `37d604817dfda1f8f3439d30b2da77684066cf90342e42505a88d755330768fe` |
| `cloud_dispatcher.py` | `0168915477b7cae4e57c7f273f12e27f888734ccdcda874df795122afbb3de86` |
| `platform_secret.py` | `e73982ac785b35e090dde5fa94cc13e8590080da4a27c41fe08b556e15792b77` |
| `relay/server.py` | `224dc2b8632f7ee4e0a54549de5bfa0b9d6192a140de046c7fa54494d0f1106c` |
| `relay_client.py` | `553e024d17cee19a54d16fc095aeea4902fa82bcdb551c2d3409ebccfa74b517` |
| `web3_bridge.py` | `fcf20e741d10d6a4c7c3c41814d8795242b4278aac1a5f3b13546a92a969b2f7` |
| `run_relay.py` | `c0cd4b70c040f9835f30503ec38f80aa82460d6d15ca2f0f115ed5d7bd743ed8` |
| `generate_sbom.py` | `9a88587a9d21e4b48cd1a0c1180f493f8e81de612c057fca04138b919f8be3eb` |
| `requirements.lock` | `b3516beaa1624be1dcbd1f9562bd57b6f502a1fc7b9c5d98ce5ef8c79534ac22` |

---

## 4. Honest Scope Boundaries (Tier 3 Hardware / External Items)

1. **Physical NFC Hardware (MIFARE Classic vs. FIDO2 / NTAG 424 DNA):** Eliminating offline physical card cloning requires replacing MIFARE Classic cards with **NTAG 424 DNA** (AES-128 challenge-response) or **FIDO2 / YubiKey (`hmac-secret`)**.
2. **Apple Secure Enclave / Hardware TPM 2.0:** Binding `platform_secret` to Apple Secure Enclave silicon requires an Apple Developer signing identity and Keychain Access Group entitlements; macOS currently uses Keychain (`keyring`), and Linux TPM 2.0 is implemented but untested on physical TPM hardware.
3. **Python Runtime Memory Residuals & In-Process Login Throttle:** While decrypted key blobs are mirrored in `mlock()`/`VirtualLock()`-backed native C++ memory and wiped via `OPENSSL_cleanse()` on lock, Python's garbage-collected `str`/`bytes` objects used during OpenSSL/cryptography calls cannot be deterministically zeroed in pure Python. Likewise, the in-memory failed-login backoff (`_failed_logins`) is a UI convenience throttle that resets on app restart; real offline brute-force resistance comes from Argon2id (64 MiB) + OS Keychain `platform_secret`.
4. **Formal Third-Party Attestation:** This reproducible verification suite provides strong deterministic engineering proof and CERT-In VAPT pre-audit readiness, not an accredited third-party compliance certification (ISO 27001, SOC 2, FIPS 140-3, or an independent CERT-In VAPT report).
