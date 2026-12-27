# ENTANGLE — Security Assurance & OWASP Compliance Dossier

> **Academic Verification Notice:** This dossier is an **independently reproducible engineering security verification & pre-audit compliance package** for **ENTANGLE (v4.0.0)**. Every control, cryptographic property, test count, fuzzing result, SAST scan, SBOM entry, and SHA-256 checksum reported below can be reproduced live from this repository in under 60 seconds without relying on self-reported claims.
>
> **Transparency Statement:** This document is a self-verification and **CERT-In VAPT pre-audit readiness dossier**, **not** an external accreditation or third-party CERT-In / ISO 27001 / FIPS 140-3 certificate. Section 7 defines the exact scope and evidence bundle prepared for an independent CERT-In-empanelled VAPT engagement.

---

## 1. Executive Verification Attestation Snapshot

| Verification Artifact / Gate | Status | Verified Result (`2026-11-22T17:26:45Z`) | Reproducible Command |
|---|---|---|---|
| **Reproducible 9-Gate Security Suite** | **PASS** | **9 / 9 gates passed** (`docs/verification_snapshot.json`) | `python3 security_verify.py` |
| **Full Automated Test Suite** | **PASS** | **259 / 259 tests passed** (0 failures, 0 skipped) | `QT_QPA_PLATFORM=offscreen python3 -m pytest tests -q` |
| **Native C++17 Build & Load Integrity** | **PASS** | **0 compiler warnings** + SHA-256 sidecar verification (`libshatter.dylib.sha256`) | `python3 build_engine.py` |
| **C++ Memory-Safety Fuzzing (ASan + UBSan)** | **PASS** | **10,000 / 10,000 adversarial iterations**, 0 leaks, 0 overflows, 0 UB | `python3 build_engine.py --fuzz --iters=10000` |
| **Static Application Security Testing (SAST)** | **PASS** | **0 High, 0 Medium** across **16,049 LOC** Python (`bandit -ll`) | `python3 -m bandit -r . -x ./tests,./.pytest_cache,./relay_data,./.git -ll` |
| **Dependency CVE Audit (SCA)** | **PASS** | **0 known CVEs** across **41 active** (44 total cross-OS) SHA-256 pinned packages | `python3 -m pip_audit -r requirements.lock --disable-pip` |
| **OWASP CycloneDX 1.5 SBOM** | **GENERATED** | **47 components** (44 PyPI w/ PURL + SHA-256 + 3 native C++/OpenSSL/zlib) | `python3 generate_sbom.py --out docs/sbom.cdx.json` |
| **Relay Live HTTPS & ASVS Headers** | **PASS** | Strict `nosniff`, `DENY`, `no-store`, `CSP`, `HSTS` + structured `[AUDIT]` logs | `curl -sI <relay-url>/v1/transparency/head` |

- **Environment:** `macOS-26.5.1-arm64-arm-64bit` | Python `3.11.6` | OpenSSL `3.6.3` (FIPS 203 `ML-KEM-768` + FIPS 204 `ML-DSA-65`) | Cross-OS CI targets: Linux (`python:3.12-slim-trixie`), macOS (`arm64`), Windows (`MSYS2 UCRT64`).
- **Companion Machine-Readable Artifacts:**
  - Verification JSON Snapshot: `docs/verification_snapshot.json`
  - CycloneDX 1.5 SBOM: `docs/sbom.cdx.json`
  - Cryptographic Assurance Summary: `docs/SECURITY_VERIFICATION.md`
  - Printable Academic PDF: `docs/ENTANGLE_Security_Compliance_Dossier.pdf`

---

## 2. Cryptographic Proof of Secure End-to-End Data Transfer

ENTANGLE protects files **before** a single byte leaves the sender's device. Neither the relay server, cloud shard buckets, nor passive/active network adversaries (including future quantum "Harvest Now, Decrypt Later" attackers) can read plaintext, forge authorship, or silently modify transferred data.

```text
[Sender Device — Trusted Endpoint]
   1. File -> zlib compress -> AES-256-GCM (random 256-bit CEK, 96-bit CSPRNG IV, AAD)
   2. Ciphertext -> Reed-Solomon RS(12,8) over GF(2^8) -> 12 CRC32-verified shards
      (Any 8 reconstruct; up to 4 missing or corrupted shards tolerated; wrong key -> -11)
   3. Manifest + CEK -> Hybrid Signature: RSA-PSS-SHA256 + NIST FIPS 204 ML-DSA-65
      bound to (domain, sender, recipient_fingerprint, SHA-256(manifest))
   4. Sealed Package (`.ansx`, binary `ANSXBIN1`, 0600 perms, zero Pillow exposure):
      Mode 4 PQXDH Hybrid Forward Secrecy:
        RSA-4096-OAEP  +  Ephemeral X25519  +  Ephemeral NIST FIPS 203 ML-KEM-768 (OTPK)
        ---> Transcript-Bound HKDF-SHA256 ---> AES-256-GCM (AAD over all headers)
        ---> Power-of-2 Bucketed Padding (min 4 KiB) to hide payload size
   5. Anonymous Sealed Sender Upload (`POST /v1/transfers/sealed` over TLS 1.3):
      Uses recipient's delivery token; relay sees only `sender="sealed"` + opaque ciphertext.

[Zero-Knowledge Relay Server — Untrusted Transport]
   - Holds ONLY encrypted blobs for TTL (auto-purged after recipient ACK or expiry).
   - Appends every identity register/rotate/revoke to an Ed25519 Signed Key Transparency
     SHA-256 hash chain; clients pin `(relay_pub, count, head_hash)` to block rollbacks.
   - Enforces RSA-PSS request auth, single-use persisted nonces, bounded-RAM rate limits,
     and strict OWASP ASVS 5.0 HTTP security headers.

[Recipient Device — Trusted Endpoint]
   1. Downloads opaque `.ansx` blob over pinned HTTPS (no redirects, SHA-256 verified).
   2. Unwraps Mode 4 PQXDH AEAD using `mlock()`-protected private keys; immediately burns
      the one-time prekey (OTPK) from RAM and encrypted disk store (forward secrecy).
   3. Verifies BOTH RSA-PSS and ML-DSA-65 signatures against pinned contact & KT log
      (rejects algorithm downgrade if contact published ML-DSA-65).
   4. Reconstructs shards via RS(12,8) + AES-256-GCM + anti-zip-bomb streaming inflate.
```

---

## 3. STRIDE Threat Model & Residual Risk Matrix

| Threat Category | Concrete Attack Scenario | ENTANGLE Defense & Proof | Verification Evidence |
|---|---|---|---|
| **S — Spoofing** | Impersonating a sender, forged directory key, or stolen relay request headers | Hybrid **RSA-PSS + ML-DSA-65** package signatures bound to recipient fingerprint; **Ed25519 Signed Tree Head (STH)** Key Transparency + client TOFU pinning; per-request signed canonical headers + single-use persisted nonces (`±120s` clock skew). | `test_security_fixes.py`, `security_verify.py` (Gates 3, 5, 6) |
| **T — Tampering** | Modifying shards in cloud/transit, altering `.ansx` framing, rewriting relay SQLite history, replacing `libshatter` binary | **AES-256-GCM** AAD over all headers; **CRC32 + RS(12,8)** Byzantine subset recovery; exact trailing-byte rejection on `.ansx`; client-pinned STH detects SQLite rewrites; **SHA-256 load-time integrity verification** (`libshatter.*.sha256`) rejects tampered shared libraries before `ctypes.CDLL()`. | `test_engine.py`, `test_security_fixes.py`, `security_verify.py` (Gates 1, 6, 7) |
| **R — Repudiation** | Denying authorship or disputing key rotation / revocation history | Mandatory hybrid sender signature inside encrypted manifest; append-only SHA-256 hash-chained `directory_log` with `old_key_sig` rotation proof and Ed25519 STH checkpoints; structured `[AUDIT]` relay logs (zero secrets). | `relay/server.py`, `vault_service.py`, `test_security_fixes.py` |
| **I — Information Disclosure** | Harvest-Now-Decrypt-Later quantum adversary, relay inspecting files/senders, traffic-size analysis, swap-file key leakage, SSRF/redirect token leaks | **Mode 4 PQXDH** (`RSA-4096 + X25519 + ML-KEM-768` + OTPK burn); **Sealed Sender** hides sender username from relay (including anonymous prekey claim); power-of-2 bucketed padding; **Argon2id** (`64 MiB`) + OS Keychain secret + `mlock()`/`VirtualLock()` + `OPENSSL_cleanse()`; single-resolution `_PinnedTLSAdapter` SSRF guard + `allow_redirects=False`; `0600`/`0700` atomic `O_EXCL`/`O_NOFOLLOW` files. | `shatter_engine.cpp`, `ghost_map.py`, `security_core.py`, `relay_client.py`, `security_verify.py` (Gates 2, 4, 5) |
| **D — Denial of Service** | Decompression bombs, memory exhaustion via IP flooding, inbox/storage flooding, huge HTTP bodies, C++ crashes on malformed shards | Streaming anti-zip-bomb inflate cap (`-12`); bounded-RAM LRU `RateLimiter` (`MAX_KEYS=16,384`); per-user, per-pair, inbox, and global relay storage quotas + bounded request streaming (`read_bounded_body`); 10,000-iter ASan+UBSan fuzzing (0 crashes/leaks). | `shatter_engine.cpp`, `fuzz_unshatter.cpp`, `relay/server.py`, `security_verify.py` (Gate 7) |
| **E — Elevation of Privilege** | Reserved username spoofing (`sealed`/`admin`), path traversal / Unicode Bidi filename tricks, symlink attacks, DLL hijacking, rich-text XSS in Qt widgets | Case-insensitive reserved-name blocklist; strict filename sanitizer (blocks `..`, separators, Bidi overrides `U+202A–U+202E`/`U+2066–U+2069`); `O_NOFOLLOW` / symlink refusal on keys, DBs, manifests, and platform secret; `pe_imports._safe_dll_name()` blocks traversal; `Qt.TextFormat.PlainText` on untrusted labels; non-root `ansx` Docker container user. | `relay/server.py`, `paths.py`, `pe_imports.py`, `ui/widgets.py`, `relay/Dockerfile` |

---

## 4. OWASP TCASVS Compliance Matrix (Thick Client Desktop Application)

Mapped against the **OWASP Thick Client Application Security Verification Standard (TCASVS, V1–V6)**.

| Chapter | Control Focus | Implementation in ENTANGLE | Code / Test Evidence | Status |
|---|---|---|---|---|
| **V1: Architecture, Design & Threat Modeling** | Security architecture, trust boundaries, threat model, minimal attack surface | Explicit 6-layer zero-knowledge E2E design; STRIDE threat model documented; dead Polygon/Web3 & unauthenticated LAN UDP demo attack surface completely removed (dependency count cut from 69 → 44); compact binary `.ansx` eliminates Pillow parser on default path. | `docs/OWASP_COMPLIANCE_DOSSIER.md`, `ghost_map.py`, `test_security_fixes.py` | **VERIFIED** |
| **V2: Build, Deployment & Environment Hardening** | Hardened compiler/linker flags, reproducible hash-pinned dependencies, non-root deployment, clean packaging | C++17 compiled with `-O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra` (+ Linux `-Wl,-z,relro,-z,now`, MSVC `/GS`); `requirements.lock` enforces `pip --require-hashes`; PyInstaller spec bundles `.sha256`; multi-OS CI (Linux/macOS/Windows) + CodeQL + Bandit + `pip-audit`. | `build_engine.py`, `ANSxVault.spec`, `requirements.lock`, `.github/workflows/security-ci.yml` | **VERIFIED** |
| **V3: Data Storage & Protection** | At-rest secret encryption, OS keychain integration, file permissions, memory custody, log redaction | Identities encrypted with **Argon2id** (`64 MiB`, `t=3`, `p=4`, bounded KDF) + `32B salt ‖ OS Keychain secret` + AES-256-GCM; unlocked keys mirrored in `mlock()`/`VirtualLock()` C++ RAM and zeroed with `OPENSSL_cleanse()` on lock; atomic `O_EXCL` `0600`/`0700` file writes; private `0700` UI cache; `support.py` redacts all secrets/tokens/sigs from diagnostic ZIPs. | `security_core.py`, `platform_secret.py`, `shatter_engine.cpp`, `ui/theme.py`, `support.py`, `security_verify.py` (Gate 4) | **VERIFIED** |
| **V4: Code Quality & Exploit Mitigation** | Memory safety, binary load integrity, DLL hijacking defense, input/path/XML/UI injection resistance | **Load-time SHA-256 verification** (`<lib>.sha256`, mandatory in frozen/container builds) rejects tampered `libshatter` before `ctypes.CDLL()`; 10,000-iter **ASan+UBSan** C++ fuzzing (0 errors); NULL C-ABI pointer checks; `pe_imports._safe_dll_name()` & non-world-writable DLL dir checks; `defusedxml` everywhere; `Qt.TextFormat.PlainText` on untrusted widgets; Bandit SAST `0 High / 0 Medium`. | `engine.py`, `build_engine.py`, `fuzz_unshatter.cpp`, `pe_imports.py`, `ui/widgets.py`, `security_verify.py` (Gates 1, 7, 8) | **VERIFIED** |
| **V5: Cryptography** | Strong vetted primitives, CSPRNG, AEAD + AAD, post-quantum hybrid KEX & signatures, key rotation & revocation | OpenSSL 3.5+ EVP + `cryptography` (zero custom cipher math); **AES-256-GCM**, **RSA-4096-OAEP/PSS**, **X25519**, **NIST FIPS 203 ML-KEM-768**, **NIST FIPS 204 ML-DSA-65**, **HKDF-SHA256**, **Argon2id**; length-prefixed AAD; downgrade rejection; transactional GUI key rotation (triple PoP + vault re-seal + rollback) & offline `.ansx_revoke` revocation. | `shatter_engine.cpp`, `ghost_map.py`, `vault_service.py`, `security_core.py`, `security_verify.py` (Gates 1–4) | **VERIFIED** |
| **V6: Network Communication** | Mandatory TLS, certificate verification, SSRF/DNS-rebinding defense, no credential leaks on redirect | Strict HTTPS enforcement (loopback-only HTTP exception); `_PinnedTLSAdapter` resolves DNS once, blocks private/loopback/link-local/metadata IPs, connects directly to pinned IP while validating TLS SNI/cert; `allow_redirects=False` on all relay/storage/DoH HTTP clients; URL parser rejects embedded credentials/query/fragment/CRLF. | `relay_client.py`, `relay_config.py`, `cloud_dispatcher.py`, `check_storage.py`, `run_relay.py`, `security_verify.py` (Gate 5) | **VERIFIED** |

---

## 5. OWASP ASVS 5.0 Compliance Matrix (Relay API & Cryptographic Backend)

Mapped against the **OWASP Application Security Verification Standard (ASVS) v5.0.0 (V1–V17)**.

| Chapter | Relevance | Implementation & Verification Evidence | Status |
|---|---|---|---|
| **V1: Encoding & Sanitization** | High | Strict regex allowlists (`NAME_RE`, `ID_RE`, `NONCE_RE`), parameterized SQLite queries throughout `relay/server.py`, newline/CRLF stripping in `_audit()` logs, `defusedxml`, Unicode Bidi & path traversal stripping in `paths.py`/`courier.py`. | **VERIFIED** |
| **V2: Validation & Business Logic** | High | Bounded request body streaming (`read_bounded_body`), strict integer/bool type checks on transfer sizes, exact chunk-byte & SHA-256 verification, atomic `uploading → verifying → ready` state machine preventing TOCTOU races during completion hashing. | **VERIFIED** |
| **V3: Web Frontend Security** | Low (API-only) | Relay serves JSON/binary API only (no HTML/DOM/cookies); strict `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` still enforced on every response. | **VERIFIED (API-Scoped)** |
| **V4: API & Web Service** | High | Strict REST routes, bounded payloads (`max_body_bytes`), content-length validation, HTTP response hardening headers (`nosniff`, `DENY`, `no-store`, `Pragma`, `Referrer-Policy`, `Permissions-Policy`, `CSP`, `CORP`, conditional `HSTS`), WebSockets explicitly disabled (`--ws none`). | **VERIFIED** |
| **V5: File Handling** | High | Random 128-bit hex transfer IDs (`ID_RE`), `O_NOFOLLOW` `0600` `.part` creation, exact preallocated size & chunk-index bounds, whole-file SHA-256 verification before atomic `os.replace()` to `.bin`, automatic deletion on ACK/expiry. | **VERIFIED** |
| **V6: Authentication** | High | Asymmetric proof-of-possession registration (RSA-PSS + ML-DSA-65 PoP); every authenticated call signs canonical `(METHOD, path?query, ts, nonce, sha256(body))` with RSA-PSS-SHA256; single-use persisted nonces + `±120s` clock skew; timing-safe `secrets.compare_digest` on Sealed Sender tokens; Argon2id desktop vault unlock. | **VERIFIED** |
| **V7: Session Management** | Medium (Stateless) | Stateless per-request cryptographic signatures (no bearer cookies or long-lived session tokens on relay); desktop app enforces idle auto-lock (`IdleLockFilter`) and `mlock()`/`OPENSSL_cleanse()` wipe on logout/lock. | **VERIFIED** |
| **V8: Authorization** | High | Strict sender/recipient ownership checks on every transfer/chunk/download/ack/cancel route; `/v1/identity/users` requires authenticated identity; reserved names (`sealed`, `admin`, `system`, `relay`, `anonymous`, `root`) blocked; revoked identities rejected immediately (`403`) with atomic SQL predicates. | **VERIFIED** |
| **V9: Self-Contained Tokens** | Low | Delivery tokens & upload tokens are 256-bit / 192-bit CSPRNG opaque values stored only as SHA-256 hashes server-side (`delivery_token_hash`, `sealed_upload_hash`) and verified in constant time; no JWTs used. | **VERIFIED** |
| **V10: OAuth & OIDC** | N/A | System uses direct asymmetric cryptographic identities + Key Transparency rather than delegated OAuth 2.0 / OIDC flows. | **N/A** |
| **V11: Cryptography** | High | NIST FIPS 197 (AES-256-GCM), FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65), RFC 7748 (X25519), RFC 8017 (RSA-4096 OAEP/PSS), RFC 5869 (HKDF-SHA256), RFC 9106 (Argon2id), Ed25519 STH checkpoints; zero weak hashes (MD5/SHA1) or ECB/CBC modes. | **VERIFIED** |
| **V12: Business Logic & Flow** | High | Atomic OTPK claim-and-delete (`DELETE FROM prekeys`), atomic SQL `WHERE status='active' AND fingerprint=?` on rotate/revoke (prevents concurrent race), fail-closed Sealed Sender token rotation (never silently downgrades to non-sealed send). | **VERIFIED** |
| **V13: Data Protection & Privacy** | High | Zero-knowledge relay never receives plaintext, keys, or filenames; Sealed Sender (`sender="sealed"` + anonymous prekey claim) hides sender identity from relay; power-of-2 bucket padding hides exact payload size; blobs auto-purged on ACK/TTL expiry; `Cache-Control: no-store`. | **VERIFIED** |
| **V14: Errors, Logging & Auditing** | High | Structured newline-sanitized `[AUDIT]` logs on auth failures, rate limits, identity register/rotate/revoke, sealed transfers, and hash mismatches; zero keys/signatures/tokens logged; fail-closed generic error messages (`401`/`403`/`422`) without stack-trace disclosure; `support.py` redacts diagnostic exports. | **VERIFIED** |
| **V15: Data Communication Security** | High | TLS 1.2+/1.3 via Tailscale Funnel / reverse proxy with `Strict-Transport-Security` (only emitted on verified HTTPS or trusted-proxy `X-Forwarded-Proto: https`); client-side `_PinnedTLSAdapter` enforces TLS cert + hostname verification with zero redirects. | **VERIFIED** |
| **V16: Source Code, Build & Deployment** | High | Hash-pinned `requirements.lock` (0 CVEs via `pip-audit`); **OWASP CycloneDX 1.5 SBOM** (`docs/sbom.cdx.json`) generated in CI; hardened multi-stage non-root Docker image (`USER ansx`, `ANSX_REQUIRE_ENGINE_HASH=1`); GitHub Actions CI (`security-ci.yml`) with Bandit, CodeQL, ASan/UBSan fuzzing, and 3-OS matrix. | **VERIFIED** |
| **V17: Configuration** | High | `Config.from_env()` enforces hard min/max bounds on chunk size, TTL, and quotas; `ANSX_TRUST_PROXY=1` trusts `X-Forwarded-For`/`X-Forwarded-Proto` ONLY from configured `ANSX_TRUSTED_PROXIES` CIDRs (default loopback); `0600` DB & KT signing key, `0700` data/blob dirs. | **VERIFIED** |

---

## 6. Supply-Chain Integrity & OWASP CycloneDX 1.5 SBOM

- **SBOM File:** `docs/sbom.cdx.json` (Format: **CycloneDX 1.5**, deterministic generator: `generate_sbom.py`, zero third-party deps).
- **Inventory Coverage:** **47 components** total:
  - **44 SHA-256 hash-pinned PyPI packages** (`41` core runtime dependencies + `3` OS-scoped keyring backend dependencies for Windows/Linux parity), all installed strictly with `pip install --require-hashes --no-deps -r requirements.lock`.
  - **3 native components:** `libshatter` (`shatter_engine.cpp` SHA-256 tracked), system `openssl` (`>=3.5.0`), and `zlib`.
- **Vulnerability Status:** `pip-audit -r requirements.lock --disable-pip` reports **0 known vulnerabilities** (`0` skipped).
- **Source Integrity Manifest (`docs/verification_snapshot.json`, `2026-11-22T17:26:45Z`):**

| Core Security File | SHA-256 Digest |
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

## 7. CERT-In VAPT Readiness & Honest Scope Boundaries

### Pre-Audit Readiness Package for External CERT-In Empanelled Auditors
Should this system be submitted to a **CERT-In-empanelled information security auditing organization** for an official Safe-to-Host / VAPT certificate, the repository already supplies the full pre-assessment artifact set:
1. **In-Scope Targets:** Desktop thick client (`PyQt6` + `libshatter` C++17 native engine) and FastAPI Zero-Knowledge Relay (`relay/server.py` + `relay/Dockerfile`).
2. **Evidence Bundle Provided:** Architecture & STRIDE Threat Model (Sections 2–3), OWASP TCASVS & ASVS 5.0 matrices (Sections 4–5), CycloneDX 1.5 SBOM (`docs/sbom.cdx.json`), SAST/SCA/Fuzzing reports (`docs/verification_snapshot.json`), and 259 automated security & protocol tests (`tests/`).
3. **Recommended Independent VAPT Focus Areas:** Cryptographic protocol review of Mode 4 PQXDH + Sealed Sender, reverse-proxy/TLS deployment hardening, relay abuse/concurrency testing, and desktop binary packaging/code-signing verification.

### Honest External & Hardware-Only Residual Risks
Academic rigor requires clearly separating verified software controls from external hardware/organizational boundaries:
1. **Physical NFC Token Hardware:** Optional NFC unlock with commodity MIFARE Classic cards protects only against casual access; defeating physical offline card cloning requires hardware challenge-response tokens (**NTAG 424 DNA** AES-128 or **FIDO2/YubiKey `hmac-secret`**).
2. **Hardware Secure Enclave / TPM 2.0 Silicon:** Binding `platform_secret` to Apple Secure Enclave requires a paid Apple Developer signing identity and Keychain Access Group entitlement; Linux TPM 2.0 integration is implemented but requires physical TPM hardware for live testing.
3. **Python Managed Heap Residuals:** Decrypted private keys are mirrored in `mlock()`/`VirtualLock()` native C++ buffers and wiped with `OPENSSL_cleanse()`, but short-lived Python `bytes`/`str` copies inside CPython's GC heap cannot be deterministically scrubbed in pure Python.
4. **No Claim of External Certification:** All automated checks verify engineering controls deterministically; formal ISO 27001, FIPS 140-3, or CERT-In VAPT certification requires an accredited independent auditor.

---

## 8. 60-Second Live Professor Demonstration Playbook

Run these commands live during your viva / evaluation so professors watch every security claim execute and pass in real time:

```bash
# 1. Build hardened native C++17 engine + generate SHA-256 load-integrity manifest (0 warnings)
python3 build_engine.py && cat libshatter.dylib.sha256

# 2. Run the 9-gate live cryptographic, PQ, Sealed Sender, Key Transparency, ASan/UBSan, Bandit & CVE suite
python3 security_verify.py

# 3. Generate the standards-compliant OWASP CycloneDX 1.5 SBOM (47 components)
python3 generate_sbom.py --out docs/sbom.cdx.json

# 4. Run 29 dedicated security & OWASP regression tests (incl. binary tamper & HSTS/audit proof)
QT_QPA_PLATFORM=offscreen python3 -m pytest tests/test_security_fixes.py -v

# 5. Inspect live HTTPS security headers & fail-closed auth on the running relay
curl -sI https://adarshs-macbook-air.tail6f54fc.ts.net/v1/transparency/head
curl -s -o /dev/null -w "Unauthenticated /v1/identity/users -> HTTP %{http_code}\n" \
     https://adarshs-macbook-air.tail6f54fc.ts.net/v1/identity/users
```
