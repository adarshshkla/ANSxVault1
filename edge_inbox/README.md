# ENTANGLE Serverless Edge Inbox

Drop-in **Cloudflare Workers + SQLite Durable Object + R2** replacement for `relay/server.py`.

**Zero npm runtime dependencies. Zero laptop server. Zero Tailscale Funnel. Instant WebSocket push.**

```text
Sender / Receiver (existing ENTANGLE desktop app, unchanged RelayClient!)
        │
        │  HTTPS + RSA-PSS ANSX1 auth (or WebSocket /v1/ws push)
        ▼
Cloudflare Worker (src/worker.js)
        │  Global edge (~20–80 ms), OWASP ASVS 5.0 headers
        ▼
SQLite Durable Object (EdgeInboxDO in src/store.js)
        ├─ Identities + Ed25519 Signed Key Transparency hash chain
        ├─ Atomic single-use replay nonces
        ├─ Atomic PQXDH one-time prekey (OTPK) claim-and-delete
        ├─ Sealed Sender delivery tokens + upload tokens
        └─ Hibernatable WebSocket push hub (notifies recipient instantly)
        │
        ▼
Cloudflare R2 (BLOBS binding)
        └─ Opaque encrypted chunks only (zero egress fees, auto-deleted on ACK/TTL)
```

## Deploy in 3 commands

```bash
cd edge_inbox
npx wrangler login
npx wrangler r2 bucket create entangle-edge-blobs
npx wrangler deploy
```

Then paste the printed `https://entangle-edge-inbox.<your-subdomain>.workers.dev` URL into ENTANGLE **Settings → Connection** (or set `ANSX_RELAY_URL` / `default_config.json`).

## Wire-compatibility

Implements every `/v1/*` endpoint in `relay/server.py` identically:
- `GET /`, `GET /v1/limits`
- `GET /v1/identity/users`, `GET /v1/identity/resolve/{username}`
- `GET /v1/transparency/head`, `GET /v1/transparency/log` (Ed25519 Signed Tree Head)
- `POST /v1/identity/register`, `POST /v1/identity/rotate`, `POST /v1/identity/revoke`, `POST /v1/identity/heartbeat`
- `POST /v1/prekeys`, `GET /v1/prekeys/count`, `POST /v1/prekeys/{username}/claim` (authenticated + anonymous Sealed Sender)
- `POST /v1/delivery-token`, `POST /v1/transfers/sealed`
- `POST /v1/transfers`, `PUT /v1/transfers/{tid}/chunks/{idx}`, `POST /v1/transfers/{tid}/complete`
- `GET /v1/inbox`, `GET /v1/outbox`, `GET /v1/transfers/{tid}`, `GET /v1/transfers/{tid}/download` (HTTP Range `206`)
- `POST /v1/transfers/{tid}/ack`, `POST /v1/transfers/{tid}/reject`, `DELETE /v1/transfers/{tid}`
- `GET /v1/ws` (authenticated WebSocket push notification on incoming transfer completion)

## Honest Post-Quantum (`ML-DSA-65`) Note

- **End-to-end encryption & signatures are 100% unchanged:** Mode 4 PQXDH (`RSA-4096 + X25519 + ML-KEM-768`), `AES-256-GCM`, `RS(12,8)`, and hybrid `RSA-PSS + ML-DSA-65` signatures stay completely client-side. The Worker only handles opaque ciphertext.
- **Server-side PoP check:** Cloudflare Workers' built-in Web Crypto API natively verifies `RSA-PSS-SHA256` and signs `Ed25519` STH checkpoints, but does not yet include native FIPS 204 `ML-DSA-65` verification. Therefore `ANSX_ALLOW_UNVERIFIED_PQ_SIG_POP` defaults to `"0"` (strict fail-closed `503` if a client uploads an `ML-DSA-65` key). For demo deployments that rely on client-side pinning and end-to-end `ML-DSA-65` verification, set `ANSX_ALLOW_UNVERIFIED_PQ_SIG_POP = "1"` in `wrangler.toml`; for full edge PoP verification, plug a FIPS 204 WASM verifier into `_checkPqSigPopPolicy()`.

## Run Local Verification Suite

Uses Node's built-in test runner with a real SQLite (`node:sqlite`) Durable Object & R2 harness — zero installs needed:

```bash
node --test edge_inbox/test/edge_inbox.test.mjs
```
