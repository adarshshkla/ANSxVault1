// edge_inbox/src/store.js
// SQLite-backed Cloudflare Durable Object ("EdgeInboxDO").
// Provides atomic single-threaded guarantees that plain R2/S3 cannot:
//   - Single-use persisted replay nonces
//   - Atomic PQXDH one-time prekey (OTPK) claim-and-delete
//   - Ed25519 Signed Tree Head (STH) Key Transparency hash chain
//   - Atomic transfer state transitions (uploading -> verifying -> ready -> delivered/rejected/cancelled)
//   - Instant Hibernatable WebSocket push notifications (zero 8s polling!)

import {
  StreamingSha256,
  base64ToBytes,
  canonicalRequest,
  generateEd25519Keypair,
  importEd25519Private,
  importRsaVerifyKey,
  pqFingerprint,
  randomBase64Url,
  randomHex,
  rsaFingerprintFromDer,
  sha256Hex,
  signKtCheckpoint,
  timingSafeEqualStr,
  utf8,
  verifyRsaPss,
} from "./crypto.js";

export const VERSION = "4.0.0-edge";
export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/;
export const RESERVED_NAMES = new Set(["sealed", "system", "admin", "relay", "anonymous", "root"]);
export const ID_RE = /^[0-9a-f]{32}$/;
export const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const PREKEY_ID_RE = /^[0-9a-f]{16}$/;

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Cache-Control": "no-store",
  "Pragma": "no-cache",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cross-Origin-Resource-Policy": "same-origin",
};

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

export function loadConfig(env = {}) {
  const num = (k, def, lo, hi) => {
    const v = Number(env[k]);
    return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : def;
  };
  const maxTransfer = Math.floor(num("ANSX_MAX_TRANSFER_MB", 128, 0.001, 2048) * 1024 * 1024);
  const userQuota = Math.floor(num("ANSX_USER_QUOTA_MB", 512, 1, 65536) * 1024 * 1024);
  const totalQuota = Math.floor(num("ANSX_TOTAL_STORAGE_MB", 4096, 1, 1048576) * 1024 * 1024);
  return {
    maxTransferBytes: maxTransfer,
    userQuotaBytes: Math.max(maxTransfer, userQuota),
    maxTotalStorageBytes: Math.max(Math.max(maxTransfer, userQuota), totalQuota),
    inboxMaxPending: Math.floor(num("ANSX_INBOX_MAX_PENDING", 100, 1, 10000)),
    senderToRecipientMaxPending: Math.floor(num("ANSX_PAIR_MAX_PENDING", 10, 1, 1000)),
    ttlSeconds: Math.floor(num("ANSX_TTL_HOURS", 168, 0.02, 8760) * 3600),
    chunkSize: Math.floor(num("ANSX_CHUNK_KB", 256, 1, 65536) * 1024),
    clockSkew: Math.floor(num("ANSX_CLOCK_SKEW", 120, 15, 600)),
    registerPerIpHour: Math.floor(num("ANSX_REG_PER_IP_HOUR", 10, 1, 10000)),
    transfersPerUserHour: Math.floor(num("ANSX_TRANSFERS_PER_USER_HOUR", 60, 1, 10000)),
    terminalRetentionSeconds: 30 * 24 * 3600,
    allowUnverifiedPqSigPop: env.ANSX_ALLOW_UNVERIFIED_PQ_SIG_POP === "1",
  };
}

class HttpError extends Error {
  constructor(status, detail, headers = {}) {
    super(detail);
    this.status = status;
    this.detail = detail;
    this.headers = headers;
  }
}

export function withSecurityHeaders(resp, isHttps = true) {
  const h = new Headers(resp.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!h.has(k)) h.set(k, v);
  }
  if (isHttps && !h.has("Strict-Transport-Security")) {
    h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

// Bounded in-memory sliding-window rate limiter (mirrors relay/server.py MAX_KEYS cap).
class RateLimiter {
  constructor(maxKeys = 16384) {
    this.maxKeys = Math.max(64, maxKeys);
    this.hits = new Map();
  }
  allow(key, limit, windowSec = 3600) {
    const now = nowSec();
    if (this.hits.size > 1024) {
      for (const [k, arr] of this.hits) {
        const filtered = arr.filter((t) => t >= now - windowSec);
        if (filtered.length === 0) this.hits.delete(k);
        else this.hits.set(k, filtered);
      }
    }
    let arr = this.hits.get(key);
    if (arr) {
      this.hits.delete(key);
    } else {
      while (this.hits.size >= this.maxKeys) {
        const oldest = this.hits.keys().next().value;
        this.hits.delete(oldest);
      }
      arr = [];
    }
    arr = arr.filter((t) => t >= now - windowSec);
    if (arr.length >= limit) {
      this.hits.set(key, arr);
      return false;
    }
    arr.push(now);
    this.hits.set(key, arr);
    return true;
  }
}

async function readBoundedBody(request, maxBytes) {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isInteger(n) || n < 0) throw new HttpError(400, "Invalid Content-Length.");
    if (n > maxBytes) throw new HttpError(413, "Request body too large.");
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch {}
      throw new HttpError(413, "Request body too large.");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function parseJsonObject(bytes) {
  try {
    const txt = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const data = txt ? JSON.parse(txt) : {};
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("not object");
    return data;
  } catch {
    throw new HttpError(400, "Body must be a JSON object.");
  }
}

function validateOptPq(val, expectedBytes, label) {
  if (!val) return "";
  if (typeof val !== "string" || val.length > 4096) throw new HttpError(400, `Invalid ${label}.`);
  try {
    if (base64ToBytes(val).byteLength !== expectedBytes) throw new Error("len");
  } catch {
    throw new HttpError(400, `${label} must be a base64-encoded ${expectedBytes}-byte key.`);
  }
  return val;
}

function audit(event, warn = false, fields = {}) {
  const clean = (v) => String(v ?? "").replace(/[\r\n\t]/g, " ").trim().slice(0, 128);
  const kv = Object.entries(fields)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${clean(k)}=${clean(v)}`)
    .join(" ");
  const msg = `[AUDIT] event=${clean(event)}${kv ? " " + kv : ""}`;
  if (warn) console.warn(msg);
  else console.log(msg);
}

// Adapter over Durable Object SQLite (`ctx.storage.sql`) with safe helpers.
export class EdgeInboxDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env || {};
    this.sql = ctx.storage.sql;
    this.bucket = env.BLOBS;
    this.cfg = loadConfig(env);
    this.limiter = new RateLimiter();
    this._ktKey = null;
    this._initSchema();
  }

  _initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS identities (
        username TEXT PRIMARY KEY, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
        created INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        pq_public_key TEXT NOT NULL DEFAULT '',
        pq_sig_public_key TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active',
        delivery_token_hash TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS directory_log (
        seq INTEGER PRIMARY KEY, username TEXT NOT NULL, fingerprint TEXT NOT NULL,
        created INTEGER NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
        event TEXT NOT NULL DEFAULT 'register',
        pq_fp TEXT NOT NULL DEFAULT '',
        prev_fp TEXT NOT NULL DEFAULT '',
        proof_sig TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS prekeys (
        username TEXT NOT NULL, prekey_id TEXT NOT NULL,
        x25519_pub TEXT NOT NULL, pq_pub TEXT NOT NULL, sig TEXT NOT NULL,
        pq_sig TEXT NOT NULL DEFAULT '',
        created INTEGER NOT NULL, PRIMARY KEY (username, prekey_id)
      );
      CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
        size INTEGER NOT NULL, sha256 TEXT NOT NULL, chunk_size INTEGER NOT NULL,
        n_chunks INTEGER NOT NULL, state TEXT NOT NULL,
        created INTEGER NOT NULL, expires INTEGER NOT NULL,
        completed INTEGER, finished INTEGER,
        sealed_upload_hash TEXT NOT NULL DEFAULT ''
      );
      CREATE INDEX IF NOT EXISTS idx_tr_rcpt ON transfers(recipient, state);
      CREATE INDEX IF NOT EXISTS idx_tr_send ON transfers(sender, state);
      CREATE TABLE IF NOT EXISTS chunks (
        transfer_id TEXT NOT NULL, idx INTEGER NOT NULL, PRIMARY KEY (transfer_id, idx)
      );
      CREATE TABLE IF NOT EXISTS blob_chunks (
        transfer_id TEXT NOT NULL, idx INTEGER NOT NULL, data BLOB NOT NULL,
        PRIMARY KEY (transfer_id, idx)
      );
      CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, exp INTEGER NOT NULL);
    `);
  }

  _one(query, ...params) {
    const rows = this.sql.exec(query, ...params).toArray();
    return rows.length ? rows[0] : null;
  }

  _all(query, ...params) {
    return this.sql.exec(query, ...params).toArray();
  }

  async _getKtKey() {
    if (this._ktKey) return this._ktKey;
    const privRow = this._one("SELECT value FROM meta WHERE key = 'kt_priv_pkcs8'");
    const pubRow = this._one("SELECT value FROM meta WHERE key = 'kt_pub_raw'");
    if (privRow && pubRow) {
      this._ktKey = await importEd25519Private(privRow.value, pubRow.value);
      return this._ktKey;
    }
    const kp = await generateEd25519Keypair();
    this.sql.exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('kt_priv_pkcs8', ?)", kp.privatePkcs8B64);
    this.sql.exec("INSERT OR REPLACE INTO meta(key, value) VALUES ('kt_pub_raw', ?)", kp.rawPubB64);
    this._ktKey = { privateKey: kp.privateKey, rawPubB64: kp.rawPubB64 };
    return this._ktKey;
  }

  async _appendKt(username, fp, ts, event = "register", pqPk = "", pqSigPk = "", prevFp = "", proofSig = "") {
    const last = this._one("SELECT seq, entry_hash FROM directory_log ORDER BY seq DESC LIMIT 1");
    const nextSeq = last ? Number(last.seq) + 1 : 1;
    const prevHash = last ? last.entry_hash : "0".repeat(64);
    const pqFp = await pqFingerprint(pqPk, pqSigPk);
    let raw;
    if (proofSig) raw = `${prevHash}|${nextSeq}|${event}|${username}|${fp}|${pqFp}|${prevFp}|${proofSig}|${ts}`;
    else if (pqFp) raw = `${prevHash}|${nextSeq}|${event}|${username}|${fp}|${pqFp}|${ts}`;
    else if (event === "register") raw = `${prevHash}|${nextSeq}|${username}|${fp}|${ts}`;
    else raw = `${prevHash}|${nextSeq}|${event}|${username}|${fp}|${ts}`;
    const entryHash = await sha256Hex(raw);
    this.sql.exec(
      "INSERT INTO directory_log(seq, username, fingerprint, created, prev_hash, entry_hash, event, pq_fp, prev_fp, proof_sig) " +
      "VALUES (?,?,?,?,?,?,?,?,?,?)",
      nextSeq, username, fp, ts, prevHash, entryHash, event, pqFp, prevFp, proofSig
    );
    return { seq: nextSeq, entryHash };
  }

  _chunkKey(tid, idx) {
    return `chunks/${tid}/${idx}`;
  }

  async _putChunkBlob(tid, idx, bytes) {
    if (this.bucket) {
      await this.bucket.put(this._chunkKey(tid, idx), bytes, {
        httpMetadata: { contentType: "application/octet-stream" },
      });
      return;
    }
    this.sql.exec(
      "INSERT OR REPLACE INTO blob_chunks(transfer_id, idx, data) VALUES (?, ?, ?)",
      tid, idx, bytes
    );
  }

  async _getChunkBlob(tid, idx) {
    if (this.bucket) {
      const obj = await this.bucket.get(this._chunkKey(tid, idx));
      return obj ? new Uint8Array(await obj.arrayBuffer()) : null;
    }
    const row = this._one("SELECT data FROM blob_chunks WHERE transfer_id = ? AND idx = ?", tid, idx);
    if (!row || !row.data) return null;
    return row.data instanceof Uint8Array ? row.data : new Uint8Array(row.data);
  }

  async _rmBlobs(tid, nChunks) {
    this.sql.exec("DELETE FROM blob_chunks WHERE transfer_id = ?", tid);
    if (!this.bucket) return;
    const keys = [];
    for (let i = 0; i < nChunks; i++) keys.push(this._chunkKey(tid, i));
    if (keys.length === 0) return;
    for (let i = 0; i < keys.length; i += 1000) {
      try {
        await this.bucket.delete(keys.slice(i, i + 1000));
      } catch (err) {
        console.warn("R2 delete failed for", tid, err);
      }
    }
  }

  // Push real-time notification to any open WebSocket(s) belonging to `recipient`.
  _notifyUser(recipient, payload) {
    if (!this.ctx.getWebSockets) return;
    const msg = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets(recipient)) {
      try {
        ws.send(msg);
      } catch {
        try { ws.close(1011, "send error"); } catch {}
      }
    }
  }

  async webSocketMessage(ws, message) {
    if (message === "ping") {
      try { ws.send("pong"); } catch {}
    }
  }

  async webSocketClose(ws) {
    try { ws.close(1000, "closed"); } catch {}
  }

  _clientIp(request) {
    return request.headers.get("cf-connecting-ip") || "unknown";
  }

  _checkPqSigPopPolicy(pqSigPk, pqSigPop) {
    if (!pqSigPk) return;
    if (this.cfg.allowUnverifiedPqSigPop) {
      // Explicit opt-in for demo deployments lacking a FIPS 204 WASM verifier.
      // Clients still verify ML-DSA-65 end-to-end against pinned contact keys + KT log.
      return;
    }
    throw new HttpError(
      503,
      "Edge Worker Web Crypto does not yet support native ML-DSA-65 (FIPS 204) proof-of-possession. " +
      "Attach a FIPS 204 WASM verifier, or set ANSX_ALLOW_UNVERIFIED_PQ_SIG_POP=1 to rely on client-side ML-DSA-65 pinning."
    );
  }

  async _authenticate(request, { publicPem = null, maxBodyBytes = 65536, prefetchedBody = null } = {}) {
    const h = request.headers;
    const ip = this._clientIp(request);
    const url = new URL(request.url);
    const user = h.get("x-ansx-user") || "";
    const ts = h.get("x-ansx-ts") || "";
    const nonce = h.get("x-ansx-nonce") || "";
    const sig = h.get("x-ansx-sig") || "";

    if (!(NAME_RE.test(user) && /^\d+$/.test(ts) && NONCE_RE.test(nonce) && sig)) {
      audit("auth_fail", true, { reason: "malformed_headers", ip, path: url.pathname });
      throw new HttpError(401, "Missing or malformed authentication headers.");
    }
    if (RESERVED_NAMES.has(user.toLowerCase())) {
      audit("auth_fail", true, { reason: "reserved_username", user, ip, path: url.pathname });
      throw new HttpError(403, "Reserved username.");
    }
    if (Math.abs(nowSec() - Number(ts)) > this.cfg.clockSkew) {
      audit("auth_fail", true, { reason: "clock_skew", user, ip, path: url.pathname });
      throw new HttpError(401, "Timestamp outside the allowed window (check your clock).");
    }
    const body = prefetchedBody !== null ? prefetchedBody : await readBoundedBody(request, maxBodyBytes);
    const target = url.pathname + (url.search || "");
    const bodySha = await sha256Hex(body);
    const msg = canonicalRequest(request.method, target, ts, nonce, bodySha);

    let keyPem = publicPem;
    if (keyPem === null) {
      const row = this._one("SELECT public_key, status FROM identities WHERE username = ?", user);
      if (!row) {
        audit("auth_fail", true, { reason: "unknown_user", user, ip, path: url.pathname });
        throw new HttpError(401, "Unknown user.");
      }
      if (row.status !== "active") {
        audit("auth_fail", true, { reason: "revoked_user", user, ip, path: url.pathname });
        throw new HttpError(403, "This identity has been revoked.");
      }
      keyPem = row.public_key;
    }

    const ok = await verifyRsaPss(keyPem, msg, sig);
    if (!ok) {
      audit("auth_fail", true, { reason: "bad_signature", user, ip, path: url.pathname });
      throw new HttpError(401, "Bad signature.");
    }

    const exp = nowSec() + 2 * this.cfg.clockSkew + 60;
    const inserted = this._one("SELECT 1 AS hit FROM nonces WHERE nonce = ?", nonce);
    if (inserted) {
      audit("auth_fail", true, { reason: "nonce_replay", user, ip, path: url.pathname });
      throw new HttpError(401, "Replayed request.");
    }
    this.sql.exec("INSERT INTO nonces(nonce, exp) VALUES (?, ?)", nonce, exp);
    this.sql.exec("UPDATE identities SET last_seen = ? WHERE username = ?", nowSec(), user);
    return { user, body };
  }

  async _authUpload(tid, request, maxBodyBytes = 65536) {
    const utok = request.headers.get("x-ansx-upload-token") || "";
    if (utok) {
      if (utok.length > 128) throw new HttpError(403, "Invalid upload token.");
      const body = await readBoundedBody(request, maxBodyBytes);
      const uhash = await sha256Hex(utok);
      const t = this._getTransfer(tid);
      if (t.sender !== "sealed" || !t.sealed_upload_hash || !timingSafeEqualStr(t.sealed_upload_hash, uhash)) {
        throw new HttpError(403, "Invalid upload token.");
      }
      return { user: "sealed", body };
    }
    const res = await this._authenticate(request, { maxBodyBytes });
    if (res.user.toLowerCase() === "sealed") throw new HttpError(403, "Reserved username.");
    return res;
  }

  _getTransfer(tid) {
    if (!ID_RE.test(tid)) throw new HttpError(404, "No such transfer.");
    const row = this._one("SELECT * FROM transfers WHERE id = ?", tid);
    if (!row) throw new HttpError(404, "No such transfer.");
    return row;
  }

  _summaries(rows, addFields) {
    return rows.map((r) => ({
      id: r.id,
      size: r.size,
      sha256: r.sha256,
      created: r.created,
      expires: r.expires,
      state: r.state,
      ...addFields(r),
    }));
  }

  async _finish(tid, user, role, newState, allowed) {
    const t = this._getTransfer(tid);
    if (role === "sender" && t.sender === "sealed") throw new HttpError(403, "Not your transfer.");
    if (t[role] !== user) throw new HttpError(403, "Not your transfer.");
    if (!allowed.includes(t.state)) throw new HttpError(409, `Transfer is ${t.state}.`);
    this.sql.exec(
      "UPDATE transfers SET state = ?, finished = ?, sealed_upload_hash = '' WHERE id = ?",
      newState, nowSec(), tid
    );
    this.sql.exec("DELETE FROM chunks WHERE transfer_id = ?", tid);
    await this._rmBlobs(tid, t.n_chunks);
    return { state: newState };
  }

  async cleanup() {
    const now = nowSec();
    const expiredRows = this._all(
      "SELECT id, n_chunks FROM transfers WHERE state IN ('uploading','verifying','ready') AND expires < ?",
      now
    );
    for (const r of expiredRows) {
      await this._rmBlobs(r.id, r.n_chunks);
      this.sql.exec(
        "UPDATE transfers SET state = 'expired', finished = ?, sealed_upload_hash = '' WHERE id = ?",
        now, r.id
      );
      this.sql.exec("DELETE FROM chunks WHERE transfer_id = ?", r.id);
    }
    this.sql.exec(
      "DELETE FROM transfers WHERE state NOT IN ('uploading','verifying','ready') AND finished < ?",
      now - this.cfg.terminalRetentionSeconds
    );
    this.sql.exec("DELETE FROM nonces WHERE exp < ?", now);
    return { expired: expiredRows.length };
  }

  async _streamDownload(t, rangeHeader) {
    const size = Number(t.size);
    const chunkSize = Number(t.chunk_size);
    let start = 0;
    let end = size - 1;
    let status = 200;

    if (rangeHeader) {
      const m = rangeHeader.trim().match(/^bytes=(\d+)-(\d*)$/);
      if (!m) throw new HttpError(416, "Unsupported Range.");
      start = Number(m[1]);
      end = m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
      if (start > end || start >= size) {
        return new Response(null, { status: 416, headers: { "Content-Range": `bytes */${size}` } });
      }
      status = 206;
    }

    const firstChunk = Math.floor(start / chunkSize);
    const lastChunk = Math.floor(end / chunkSize);
    const self = this;
    const tid = t.id;
    const headers = {
      "Content-Type": "application/octet-stream",
      "Accept-Ranges": "bytes",
      "Content-Length": String(end - start + 1),
      "X-Transfer-SHA256": t.sha256,
    };
    if (status === 206) {
      headers["Content-Range"] = `bytes ${start}-${end}/${size}`;
    }

    const stream = new ReadableStream({
      async start(controller) {
        try {
          for (let idx = firstChunk; idx <= lastChunk; idx++) {
            const buf = await self._getChunkBlob(tid, idx);
            if (!buf) {
              controller.error(new Error("Missing chunk in storage"));
              return;
            }
            const chunkBase = idx * chunkSize;
            const sliceFrom = Math.max(0, start - chunkBase);
            const sliceTo = Math.min(buf.byteLength, end - chunkBase + 1);
            controller.enqueue(buf.subarray(sliceFrom, sliceTo));
          }
          controller.close();
        } catch (err) {
          controller.error(err);
        }
      },
    });
    return new Response(stream, { status, headers });
  }

  async fetch(request) {
    const url = new URL(request.url);
    const isHttps = url.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https";
    const path = url.pathname;
    const method = request.method.toUpperCase();
    const ip = this._clientIp(request);

    try {
      // ── Internal cron cleanup trigger ──
      if (path === "/__internal/cleanup" && method === "POST") {
        return jsonResponse(await this.cleanup());
      }

      // ── Instant WebSocket push upgrade (/v1/ws) ──
      if (path === "/v1/ws" && method === "GET") {
        if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
          throw new HttpError(426, "Expected WebSocket upgrade.");
        }
        const { user } = await this._authenticate(request);
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        this.ctx.acceptWebSocket(server, [user]);
        server.send(JSON.stringify({ event: "connected", user }));
        return new Response(null, { status: 101, webSocket: client });
      }

      // ── Public metadata ──
      if (path === "/" && method === "GET") {
        return withSecurityHeaders(
          jsonResponse({ node: "ENTANGLE Edge Inbox", status: "online", version: VERSION }),
          isHttps
        );
      }
      if (path === "/v1/limits" && method === "GET") {
        return withSecurityHeaders(
          jsonResponse({
            max_transfer_bytes: this.cfg.maxTransferBytes,
            chunk_size: this.cfg.chunkSize,
            ttl_seconds: this.cfg.ttlSeconds,
            user_quota_bytes: this.cfg.userQuotaBytes,
          }),
          isHttps
        );
      }

      // ── Directory & Key Transparency ──
      if (path === "/v1/identity/users" && method === "GET") {
        const { user } = await this._authenticate(request);
        if (!this.limiter.allow(`dir:${user}`, 1800)) throw new HttpError(429, "Too many directory requests.");
        const rows = this._all(
          "SELECT username, created AS registered_at FROM identities WHERE status = 'active' ORDER BY created"
        );
        return withSecurityHeaders(jsonResponse({ users: rows }), isHttps);
      }

      let m;
      if ((m = path.match(/^\/v1\/identity\/resolve\/([^/]+)$/)) && method === "GET") {
        if (!this.limiter.allow(`dir:${ip}`, 1800)) throw new HttpError(429, "Too many directory requests.");
        const username = decodeURIComponent(m[1]);
        const row = this._one(
          "SELECT username, public_key, fingerprint, pq_public_key, pq_sig_public_key, status " +
          "FROM identities WHERE username = ?",
          username
        );
        if (!row) throw new HttpError(404, `Operator '${username}' not found.`);
        return withSecurityHeaders(jsonResponse(row), isHttps);
      }

      if (path === "/v1/transparency/head" && method === "GET") {
        if (!this.limiter.allow(`dir:${ip}`, 1800)) throw new HttpError(429, "Too many directory requests.");
        const kt = await this._getKtKey();
        const row = this._one("SELECT seq, entry_hash, created FROM directory_log ORDER BY seq DESC LIMIT 1");
        const sth = row
          ? await signKtCheckpoint(kt, Number(row.seq), row.entry_hash, Number(row.created))
          : await signKtCheckpoint(kt, 0, "0".repeat(64), 0);
        return withSecurityHeaders(jsonResponse(sth), isHttps);
      }

      if (path === "/v1/transparency/log" && method === "GET") {
        if (!this.limiter.allow(`dir:${ip}`, 1800)) throw new HttpError(429, "Too many directory requests.");
        const since = Math.max(0, Number(url.searchParams.get("since") || 0) || 0);
        const limit = Math.max(1, Math.min(Number(url.searchParams.get("limit") || 500) || 500, 500));
        const entries = this._all(
          "SELECT seq, username, fingerprint, created, prev_hash, entry_hash, event, pq_fp, prev_fp, proof_sig " +
          "FROM directory_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
          since, limit
        );
        const kt = await this._getKtKey();
        const head = this._one("SELECT seq, entry_hash, created FROM directory_log ORDER BY seq DESC LIMIT 1");
        const sth = head
          ? await signKtCheckpoint(kt, Number(head.seq), head.entry_hash, Number(head.created))
          : await signKtCheckpoint(kt, 0, "0".repeat(64), 0);
        return withSecurityHeaders(jsonResponse({ entries, ...sth }), isHttps);
      }

      // ── Register / Rotate / Revoke / Heartbeat ──
      if (path === "/v1/identity/register" && method === "POST") {
        if (!this.limiter.allow(`reg:${ip}`, this.cfg.registerPerIpHour)) {
          throw new HttpError(429, "Too many registrations from this address.");
        }
        const body = await readBoundedBody(request, 16384);
        const data = parseJsonObject(body);
        const username = data.username;
        const pem = data.public_key;
        if (!(typeof username === "string" && NAME_RE.test(username) && !username.includes(".."))) {
          throw new HttpError(400, "Invalid username.");
        }
        if (RESERVED_NAMES.has(username.toLowerCase())) throw new HttpError(400, "Reserved username.");
        if (request.headers.get("x-ansx-user") !== username) {
          throw new HttpError(400, "X-ANSX-User must equal the username being registered.");
        }
        let fp;
        try {
          const { der } = await importRsaVerifyKey(pem);
          fp = await rsaFingerprintFromDer(der);
        } catch {
          throw new HttpError(400, "public_key must be an RSA public key (>= 2048 bits, PEM).");
        }
        const pqPk = validateOptPq(data.pq_public_key || "", 1184, "pq_public_key");
        const pqSigPk = validateOptPq(data.pq_sig_public_key || "", 1952, "pq_sig_public_key");
        this._checkPqSigPopPolicy(pqSigPk, String(data.pq_sig_pop || ""));
        await this._authenticate(request, { publicPem: pem, prefetchedBody: body });

        if (this._one("SELECT 1 AS hit FROM identities WHERE LOWER(username) = LOWER(?)", username)) {
          throw new HttpError(409, `Identity '${username}' is already registered.`);
        }
        const now = nowSec();
        this.sql.exec(
          "INSERT INTO identities(username, public_key, fingerprint, created, last_seen, pq_public_key, pq_sig_public_key, status) " +
          "VALUES (?,?,?,?,?,?,?,'active')",
          username, pem, fp, now, now, pqPk, pqSigPk
        );
        const { seq, entryHash } = await this._appendKt(username, fp, now, "register", pqPk, pqSigPk);
        audit("security_mutation", false, { ip, method, path, status: 201 });
        return withSecurityHeaders(
          jsonResponse({ status: "registered", username, fingerprint: fp, log_seq: seq, log_head: entryHash }, 201),
          isHttps
        );
      }

      if (path === "/v1/identity/rotate" && method === "POST") {
        const { user, body } = await this._authenticate(request, { maxBodyBytes: 16384 });
        if (!this.limiter.allow(`rot:${user}`, 10)) throw new HttpError(429, "Too many key rotations this hour.");
        const data = parseJsonObject(body);
        const newPem = data.new_public_key;
        const newSig = String(data.new_key_sig || "");
        const oldKeySig = String(data.old_key_sig || "");
        let newFp;
        try {
          const { der } = await importRsaVerifyKey(newPem);
          newFp = await rsaFingerprintFromDer(der);
        } catch {
          throw new HttpError(400, "new_public_key must be a valid RSA public key (>= 2048 bits, PEM).");
        }
        const pqPk = validateOptPq(data.pq_public_key || "", 1184, "pq_public_key");
        const pqSigPk = validateOptPq(data.pq_sig_public_key || "", 1952, "pq_sig_public_key");
        const row = this._one("SELECT public_key, fingerprint, status FROM identities WHERE username = ?", user);
        if (!row) throw new HttpError(404, "Unknown user.");
        if (row.status !== "active") throw new HttpError(403, "This identity has been revoked.");
        const oldFp = row.fingerprint;
        const popMsg = utf8(`ANSX-ROTATE-v1\n${user}\n${oldFp}\n${newFp}`);
        if (!(await verifyRsaPss(newPem, popMsg, newSig))) {
          throw new HttpError(400, "Invalid proof-of-possession signature for new_public_key.");
        }
        const pqFp = await pqFingerprint(pqPk, pqSigPk);
        const oldProofMsg = utf8(`ANSX-ROTATE-PROOF-v1\n${user}\n${oldFp}\n${newFp}\n${pqFp}`);
        if (!oldKeySig || oldKeySig.length > 2048 || !(await verifyRsaPss(row.public_key, oldProofMsg, oldKeySig))) {
          throw new HttpError(400, "Missing or invalid old-key rotation proof signature (old_key_sig).");
        }
        this._checkPqSigPopPolicy(pqSigPk, String(data.pq_sig_pop || ""));
        const now = nowSec();
        this.sql.exec(
          "UPDATE identities SET public_key = ?, fingerprint = ?, pq_public_key = ?, pq_sig_public_key = ?, last_seen = ? " +
          "WHERE username = ? AND status = 'active' AND fingerprint = ?",
          newPem, newFp, pqPk, pqSigPk, now, user, oldFp
        );
        this.sql.exec("DELETE FROM prekeys WHERE username = ?", user);
        const { seq, entryHash } = await this._appendKt(user, newFp, now, "rotate", pqPk, pqSigPk, oldFp, oldKeySig);
        audit("security_mutation", false, { ip, method, path, status: 200 });
        return withSecurityHeaders(
          jsonResponse({ status: "rotated", username: user, fingerprint: newFp, log_seq: seq, log_head: entryHash }),
          isHttps
        );
      }

      if (path === "/v1/identity/revoke" && method === "POST") {
        if (!this.limiter.allow(`rev:${ip}`, 30)) throw new HttpError(429, "Too many revocation requests.");
        const body = await readBoundedBody(request, 16384);
        const data = parseJsonObject(body);
        const cert = data.revocation_cert;
        let user;
        let fp;
        if (cert && typeof cert === "object") {
          user = cert.username || "";
          const certFp = cert.fingerprint || "";
          const issuedAt = cert.issued_at;
          const certSig = String(cert.sig || "");
          if (!(typeof user === "string" && NAME_RE.test(user) && Number.isInteger(issuedAt) && cert.type === "ANSX-REVOKE-v1")) {
            throw new HttpError(400, "Malformed revocation certificate.");
          }
          const row = this._one("SELECT public_key, fingerprint, status FROM identities WHERE username = ?", user);
          if (!row) throw new HttpError(404, "Unknown user.");
          if (row.status === "revoked") return withSecurityHeaders(jsonResponse({ status: "revoked", username: user }), isHttps);
          if (row.fingerprint !== certFp) throw new HttpError(400, "Revocation certificate fingerprint does not match registered key.");
          const msg = utf8(`ANSX-REVOKE-v1\n${user}\n${certFp}\n${issuedAt}`);
          if (!(await verifyRsaPss(row.public_key, msg, certSig))) {
            throw new HttpError(401, "Invalid revocation certificate signature.");
          }
          fp = row.fingerprint;
        } else {
          ({ user } = await this._authenticate(request, { prefetchedBody: body }));
          const row = this._one("SELECT fingerprint, status FROM identities WHERE username = ?", user);
          if (!row || row.status !== "active") {
            return withSecurityHeaders(jsonResponse({ status: "revoked", username: user }), isHttps);
          }
          fp = row.fingerprint;
        }
        const now = nowSec();
        this.sql.exec(
          "UPDATE identities SET status = 'revoked', delivery_token_hash = '' WHERE username = ? AND status = 'active' AND fingerprint = ?",
          user, fp
        );
        this.sql.exec("DELETE FROM prekeys WHERE username = ?", user);
        const { seq, entryHash } = await this._appendKt(user, fp, now, "revoke");
        audit("security_mutation", false, { ip, method, path, status: 200 });
        return withSecurityHeaders(
          jsonResponse({ status: "revoked", username: user, fingerprint: fp, log_seq: seq, log_head: entryHash }),
          isHttps
        );
      }

      if (path === "/v1/identity/heartbeat" && method === "POST") {
        const { user } = await this._authenticate(request);
        return withSecurityHeaders(jsonResponse({ status: "ok", username: user }), isHttps);
      }

      // ── Atomic PQXDH One-Time Prekeys ──
      if (path === "/v1/prekeys" && method === "POST") {
        const { user, body } = await this._authenticate(request, { maxBodyBytes: 512 * 1024 });
        if (!this.limiter.allow(`pkup:${user}`, 60)) throw new HttpError(429, "Too many prekey uploads this hour.");
        const data = parseJsonObject(body);
        const items = data.prekeys;
        if (!Array.isArray(items) || items.length < 1 || items.length > 50) {
          throw new HttpError(400, "prekeys must be a list of 1..50 items.");
        }
        const idRow = this._one("SELECT public_key, pq_sig_public_key FROM identities WHERE username = ?", user);
        const pubPem = idRow.public_key;
        const pqSigPub = idRow.pq_sig_public_key || "";
        const validated = [];
        for (const it of items) {
          if (!it || typeof it !== "object") throw new HttpError(400, "Malformed prekey item.");
          const pid = it.prekey_id || "";
          const xB64 = it.x25519_pub || "";
          const pqB64 = it.pq_pub || "";
          const sigB64 = String(it.sig || "");
          const pqSigB64 = String(it.pq_sig || "");
          if (!(typeof pid === "string" && PREKEY_ID_RE.test(pid))) throw new HttpError(400, "Invalid prekey_id.");
          validateOptPq(xB64, 32, "x25519_pub");
          validateOptPq(pqB64, 1184, "pq_pub");
          const msg = utf8(`ANSX-PREKEY-v1\n${user}\n${pid}\n${xB64}\n${pqB64}`);
          if (!(await verifyRsaPss(pubPem, msg, sigB64))) {
            throw new HttpError(400, `Invalid signature on prekey ${pid}.`);
          }
          if (pqSigPub) this._checkPqSigPopPolicy(pqSigPub, pqSigB64);
          validated.push([pid, xB64, pqB64, sigB64, pqSigB64]);
        }
        const curN = Number(this._one("SELECT COUNT(*) AS n FROM prekeys WHERE username = ?", user).n);
        if (curN + validated.length > 100) throw new HttpError(409, "Prekey pool limit (100) exceeded.");
        const now = nowSec();
        for (const [pid, xB64, pqB64, sigB64, pqSigB64] of validated) {
          this.sql.exec(
            "INSERT OR IGNORE INTO prekeys(username, prekey_id, x25519_pub, pq_pub, sig, pq_sig, created) VALUES (?,?,?,?,?,?,?)",
            user, pid, xB64, pqB64, sigB64, pqSigB64, now
          );
        }
        const total = Number(this._one("SELECT COUNT(*) AS n FROM prekeys WHERE username = ?", user).n);
        return withSecurityHeaders(jsonResponse({ stored: validated.length, count: total }), isHttps);
      }

      if (path === "/v1/prekeys/count" && method === "GET") {
        const { user } = await this._authenticate(request);
        const n = Number(this._one("SELECT COUNT(*) AS n FROM prekeys WHERE username = ?", user).n);
        return withSecurityHeaders(jsonResponse({ count: n }), isHttps);
      }

      if ((m = path.match(/^\/v1\/prekeys\/([^/]+)\/claim$/)) && method === "POST") {
        const username = decodeURIComponent(m[1]);
        const deliveryTok = request.headers.get("x-ansx-delivery-token") || "";
        if (deliveryTok && !request.headers.get("x-ansx-user")) {
          if (deliveryTok.length > 128) throw new HttpError(401, "Malformed X-ANSX-Delivery-Token.");
          if (!this.limiter.allow(`pksealed:${ip}`, 120) || !this.limiter.allow(`pksealedpair:${ip}:${username}`, 10)) {
            throw new HttpError(429, "Too many sealed prekey claims for this recipient; try again later.");
          }
          const tokHash = await sha256Hex(deliveryTok);
          const target = this._one("SELECT status, delivery_token_hash FROM identities WHERE username = ?", username);
          if (!target) throw new HttpError(404, `Operator '${username}' not found.`);
          if (target.status !== "active") throw new HttpError(403, `Operator '${username}' is revoked.`);
          if (!target.delivery_token_hash || !timingSafeEqualStr(target.delivery_token_hash, tokHash)) {
            throw new HttpError(403, "Invalid delivery token.");
          }
        } else {
          const { user: caller } = await this._authenticate(request);
          if (!this.limiter.allow(`pkclaim:${caller}`, 120) || !this.limiter.allow(`pkpair:${caller}:${username}`, 10)) {
            throw new HttpError(429, "Too many prekey claims for this recipient; try again later.");
          }
          const target = this._one("SELECT status FROM identities WHERE username = ?", username);
          if (!target) throw new HttpError(404, `Operator '${username}' not found.`);
          if (target.status !== "active") throw new HttpError(403, `Operator '${username}' is revoked.`);
        }
        // Single-threaded DO guarantees atomic pop-and-delete.
        const row = this._one(
          "SELECT prekey_id, x25519_pub, pq_pub, sig, pq_sig FROM prekeys WHERE username = ? ORDER BY created ASC, rowid ASC LIMIT 1",
          username
        );
        if (!row) throw new HttpError(404, "No one-time prekeys available.");
        this.sql.exec("DELETE FROM prekeys WHERE username = ? AND prekey_id = ?", username, row.prekey_id);
        return withSecurityHeaders(jsonResponse(row), isHttps);
      }

      // ── Sealed Sender delivery token & upload ──
      if (path === "/v1/delivery-token" && method === "POST") {
        const { user } = await this._authenticate(request);
        if (!this.limiter.allow(`dtok:${user}`, 30)) throw new HttpError(429, "Too many delivery token rotations this hour.");
        const token = randomBase64Url(32);
        const tokHash = await sha256Hex(token);
        this.sql.exec("UPDATE identities SET delivery_token_hash = ? WHERE username = ?", tokHash, user);
        audit("security_mutation", false, { ip, method, path, status: 200 });
        return withSecurityHeaders(jsonResponse({ delivery_token: token }), isHttps);
      }

      if (path === "/v1/transfers/sealed" && method === "POST") {
        if (!this.limiter.allow(`sealed:${ip}`, this.cfg.transfersPerUserHour)) {
          throw new HttpError(429, "Too many sealed transfers this hour.");
        }
        const deliveryTok = request.headers.get("x-ansx-delivery-token") || "";
        if (!deliveryTok || deliveryTok.length > 128) throw new HttpError(401, "Missing X-ANSX-Delivery-Token.");
        const data = parseJsonObject(await readBoundedBody(request, 65536));
        const { to, size, sha256: sha } = data;
        if (!(typeof to === "string" && Number.isInteger(size) && typeof sha === "string" && SHA256_RE.test(sha))) {
          throw new HttpError(400, "Need to (str), size (int), sha256 (64 hex).");
        }
        if (size < 1 || size > this.cfg.maxTransferBytes) {
          throw new HttpError(413, `Size must be 1..${this.cfg.maxTransferBytes} bytes.`);
        }
        const tokHash = await sha256Hex(deliveryTok);
        const rcpt = this._one("SELECT status, delivery_token_hash FROM identities WHERE username = ?", to);
        if (!rcpt) throw new HttpError(404, `Recipient '${to}' is not registered.`);
        if (rcpt.status !== "active") throw new HttpError(403, `Recipient '${to}' is revoked.`);
        if (!rcpt.delivery_token_hash || !timingSafeEqualStr(rcpt.delivery_token_hash, tokHash)) {
          throw new HttpError(403, "Invalid delivery token.");
        }
        const totalUsed = Number(
          this._one("SELECT COALESCE(SUM(size),0) AS s FROM transfers WHERE state IN ('uploading','verifying','ready')").s
        );
        if (totalUsed + size > this.cfg.maxTotalStorageBytes) {
          throw new HttpError(507, "Relay storage is full; try again later.");
        }
        const sealedStats = this._one(
          "SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS s FROM transfers WHERE sender='sealed' AND recipient=? AND state IN ('uploading','verifying','ready')",
          to
        );
        if (Number(sealedStats.s) + size > this.cfg.userQuotaBytes) {
          throw new HttpError(413, "Recipient's sealed-transfer quota is full; try again later.");
        }
        if (Number(sealedStats.n) >= this.cfg.senderToRecipientMaxPending) {
          throw new HttpError(429, "Too many pending sealed transfers to this recipient; wait until some are picked up.");
        }
        const pending = Number(
          this._one("SELECT COUNT(*) AS n FROM transfers WHERE recipient=? AND state IN ('uploading','verifying','ready')", to).n
        );
        if (pending >= this.cfg.inboxMaxPending) throw new HttpError(429, "Recipient inbox is full.");

        const uploadToken = randomBase64Url(24);
        const uploadHash = await sha256Hex(uploadToken);
        const tid = randomHex(16);
        const now = nowSec();
        const nChunks = Math.ceil(size / this.cfg.chunkSize);
        this.sql.exec(
          "INSERT INTO transfers(id,sender,recipient,size,sha256,chunk_size,n_chunks,state,created,expires,sealed_upload_hash) " +
          "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
          tid, "sealed", to, size, sha, this.cfg.chunkSize, nChunks, "uploading", now, now + this.cfg.ttlSeconds, uploadHash
        );
        audit("security_mutation", false, { ip, method, path, status: 201 });
        return withSecurityHeaders(
          jsonResponse({ id: tid, chunk_size: this.cfg.chunkSize, n_chunks: nChunks, expires_at: now + this.cfg.ttlSeconds, upload_token: uploadToken }, 201),
          isHttps
        );
      }

      // ── Standard authenticated transfer creation ──
      if (path === "/v1/transfers" && method === "POST") {
        const { user, body } = await this._authenticate(request);
        const data = parseJsonObject(body);
        const { to, size, sha256: sha } = data;
        if (!(typeof to === "string" && Number.isInteger(size) && typeof sha === "string" && SHA256_RE.test(sha))) {
          throw new HttpError(400, "Need to (str), size (int), sha256 (64 hex).");
        }
        if (size < 1 || size > this.cfg.maxTransferBytes) {
          throw new HttpError(413, `Size must be 1..${this.cfg.maxTransferBytes} bytes.`);
        }
        if (!this.limiter.allow(`tr:${user}`, this.cfg.transfersPerUserHour)) {
          throw new HttpError(429, "Too many transfers this hour.");
        }
        const rcpt = this._one("SELECT status FROM identities WHERE username = ?", to);
        if (!rcpt) throw new HttpError(404, `Recipient '${to}' is not registered.`);
        if (rcpt.status !== "active") throw new HttpError(403, `Recipient '${to}' is revoked.`);
        const totalUsed = Number(
          this._one("SELECT COALESCE(SUM(size),0) AS s FROM transfers WHERE state IN ('uploading','verifying','ready')").s
        );
        if (totalUsed + size > this.cfg.maxTotalStorageBytes) {
          throw new HttpError(507, "Relay storage is full; try again later.");
        }
        const used = Number(
          this._one("SELECT COALESCE(SUM(size),0) AS s FROM transfers WHERE sender=? AND state IN ('uploading','verifying','ready')", user).s
        );
        if (used + size > this.cfg.userQuotaBytes) {
          throw new HttpError(413, "Your pending-transfer quota is full; wait for deliveries or cancel some.");
        }
        const fromSender = Number(
          this._one("SELECT COUNT(*) AS n FROM transfers WHERE sender=? AND recipient=? AND state IN ('uploading','verifying','ready')", user, to).n
        );
        if (fromSender >= this.cfg.senderToRecipientMaxPending) {
          throw new HttpError(429, "Too many pending transfers to this recipient; wait until some are picked up.");
        }
        const pending = Number(
          this._one("SELECT COUNT(*) AS n FROM transfers WHERE recipient=? AND state IN ('uploading','verifying','ready')", to).n
        );
        if (pending >= this.cfg.inboxMaxPending) throw new HttpError(429, "Recipient inbox is full.");

        const tid = randomHex(16);
        const now = nowSec();
        const nChunks = Math.ceil(size / this.cfg.chunkSize);
        this.sql.exec(
          "INSERT INTO transfers(id,sender,recipient,size,sha256,chunk_size,n_chunks,state,created,expires) VALUES (?,?,?,?,?,?,?,?,?,?)",
          tid, user, to, size, sha, this.cfg.chunkSize, nChunks, "uploading", now, now + this.cfg.ttlSeconds
        );
        return withSecurityHeaders(
          jsonResponse({ id: tid, chunk_size: this.cfg.chunkSize, n_chunks: nChunks, expires_at: now + this.cfg.ttlSeconds }, 201),
          isHttps
        );
      }

      // ── Chunk upload to R2 ──
      if ((m = path.match(/^\/v1\/transfers\/([^/]+)\/chunks\/(\d+)$/)) && method === "PUT") {
        const tid = m[1];
        const idx = Number(m[2]);
        const { user, body } = await this._authUpload(tid, request, this.cfg.chunkSize);
        const rlKey = user === "sealed" ? `chunk:${tid}` : `chunk:${user}`;
        if (!this.limiter.allow(rlKey, 20000)) throw new HttpError(429, "Too many chunk uploads this hour.");
        const t = this._getTransfer(tid);
        if (t.sender !== user) throw new HttpError(403, "Not your transfer.");
        if (t.state !== "uploading") throw new HttpError(409, `Transfer is ${t.state}.`);
        if (idx < 0 || idx >= Number(t.n_chunks)) throw new HttpError(400, "Chunk index out of range.");
        const expected =
          idx < Number(t.n_chunks) - 1
            ? Number(t.chunk_size)
            : Number(t.size) - Number(t.chunk_size) * (Number(t.n_chunks) - 1);
        if (body.byteLength !== expected) throw new HttpError(400, `Chunk must be exactly ${expected} bytes.`);
        const want = request.headers.get("x-chunk-sha256");
        if (want && (await sha256Hex(body)) !== want.toLowerCase()) {
          throw new HttpError(422, "Chunk hash mismatch (corrupted in transit); resend.");
        }
        if (Number(t.expires) < nowSec()) throw new HttpError(410, "Transfer expired.");
        await this._putChunkBlob(tid, idx, body);
        this.sql.exec("INSERT OR IGNORE INTO chunks(transfer_id, idx) VALUES (?, ?)", tid, idx);
        return withSecurityHeaders(jsonResponse({ ok: true, idx }), isHttps);
      }

      // ── Transfer completion + whole-file streaming SHA-256 + instant WebSocket push ──
      if ((m = path.match(/^\/v1\/transfers\/([^/]+)\/complete$/)) && method === "POST") {
        const tid = m[1];
        const { user } = await this._authUpload(tid, request);
        const t = this._getTransfer(tid);
        if (t.sender !== user) throw new HttpError(403, "Not your transfer.");
        if (t.state === "ready") return withSecurityHeaders(jsonResponse({ state: "ready" }), isHttps);
        if (t.state !== "uploading") throw new HttpError(409, `Transfer is ${t.state}.`);
        const have = Number(this._one("SELECT COUNT(*) AS n FROM chunks WHERE transfer_id = ?", tid).n);
        if (have !== Number(t.n_chunks)) {
          const present = new Set(this._all("SELECT idx FROM chunks WHERE transfer_id = ?", tid).map((r) => Number(r.idx)));
          const missing = [];
          for (let i = 0; i < Number(t.n_chunks) && missing.length < 20; i++) {
            if (!present.has(i)) missing.push(i);
          }
          throw new HttpError(409, `Missing chunks: [${missing.join(", ")}]`);
        }
        this.sql.exec("UPDATE transfers SET state = 'verifying' WHERE id = ? AND state = 'uploading'", tid);
        let actualSha;
        try {
          const hasher = new StreamingSha256();
          for (let idx = 0; idx < Number(t.n_chunks); idx++) {
            const buf = await this._getChunkBlob(tid, idx);
            if (!buf) throw new HttpError(409, `Missing chunk ${idx} in storage.`);
            hasher.update(buf);
          }
          actualSha = hasher.digestHex();
        } catch (err) {
          this.sql.exec("UPDATE transfers SET state = 'uploading' WHERE id = ? AND state = 'verifying'", tid);
          throw err;
        }
        if (actualSha !== t.sha256) {
          audit("transfer_hash_mismatch", true, { ip, path, status: 422 });
          await this._rmBlobs(tid, Number(t.n_chunks));
          this.sql.exec("DELETE FROM chunks WHERE transfer_id = ?", tid);
          if (!this.limiter.allow(`hashfail:${tid}`, 3)) {
            this.sql.exec("UPDATE transfers SET state = 'cancelled', finished = ?, sealed_upload_hash = '' WHERE id = ?", nowSec(), tid);
            return withSecurityHeaders(jsonResponse({ detail: "Repeated whole-file hash mismatch; transfer cancelled." }, 422), isHttps);
          }
          this.sql.exec("UPDATE transfers SET state = 'uploading' WHERE id = ?", tid);
          return withSecurityHeaders(jsonResponse({ detail: "Whole-file hash mismatch; upload discarded, please resend." }, 422), isHttps);
        }
        const completedAt = nowSec();
        this.sql.exec(
          "UPDATE transfers SET state = 'ready', completed = ?, sealed_upload_hash = '' WHERE id = ?",
          completedAt, tid
        );
        // Push immediately to the recipient if they hold a live WebSocket!
        this._notifyUser(t.recipient, {
          event: "inbox_new",
          id: tid,
          from: t.sender,
          size: Number(t.size),
          created: Number(t.created),
          expires: Number(t.expires),
        });
        return withSecurityHeaders(jsonResponse({ state: "ready" }), isHttps);
      }

      // ── Inbox / Outbox ──
      if (path === "/v1/inbox" && method === "GET") {
        const { user } = await this._authenticate(request);
        const rows = this._all(
          `SELECT t.*, i.fingerprint AS sender_fp FROM transfers t
           LEFT JOIN identities i ON i.username = t.sender
           WHERE t.recipient = ? AND t.state = 'ready' AND t.expires >= ?
           ORDER BY t.completed, t.rowid`,
          user, nowSec()
        );
        return withSecurityHeaders(
          jsonResponse({ items: this._summaries(rows, (r) => ({ from: r.sender, sender_fingerprint: r.sender_fp ?? null })) }),
          isHttps
        );
      }

      if (path === "/v1/outbox" && method === "GET") {
        const { user } = await this._authenticate(request);
        const rows = this._all(
          "SELECT * FROM transfers WHERE sender = ? ORDER BY created DESC, rowid DESC LIMIT 50",
          user
        );
        return withSecurityHeaders(
          jsonResponse({ items: this._summaries(rows, (r) => ({ to: r.recipient, finished: r.finished ?? null })) }),
          isHttps
        );
      }

      // ── Resumable Range 206 Download from R2 ──
      if ((m = path.match(/^\/v1\/transfers\/([^/]+)\/download$/)) && method === "GET") {
        const tid = m[1];
        const { user } = await this._authenticate(request);
        const t = this._getTransfer(tid);
        if (t.recipient !== user) throw new HttpError(403, "Not your transfer.");
        if (t.state !== "ready") throw new HttpError(409, `Transfer is ${t.state}.`);
        if (Number(t.expires) < nowSec()) throw new HttpError(410, "Transfer expired.");
        const resp = await this._streamDownload(t, request.headers.get("range"));
        return withSecurityHeaders(resp, isHttps);
      }

      // ── ACK / Reject / Cancel / Status ──
      if ((m = path.match(/^\/v1\/transfers\/([^/]+)\/ack$/)) && method === "POST") {
        const { user } = await this._authenticate(request);
        return withSecurityHeaders(jsonResponse(await this._finish(m[1], user, "recipient", "delivered", ["ready"])), isHttps);
      }

      if ((m = path.match(/^\/v1\/transfers\/([^/]+)\/reject$/)) && method === "POST") {
        const { user } = await this._authenticate(request);
        return withSecurityHeaders(jsonResponse(await this._finish(m[1], user, "recipient", "rejected", ["ready"])), isHttps);
      }

      if ((m = path.match(/^\/v1\/transfers\/([^/]+)$/)) && method === "DELETE") {
        const { user } = await this._authenticate(request);
        return withSecurityHeaders(jsonResponse(await this._finish(m[1], user, "sender", "cancelled", ["uploading", "ready"])), isHttps);
      }

      if ((m = path.match(/^\/v1\/transfers\/([^/]+)$/)) && method === "GET") {
        const tid = m[1];
        const { user } = await this._authenticate(request);
        const t = this._getTransfer(tid);
        if (t.sender === "sealed" && user !== t.recipient) throw new HttpError(403, "Not your transfer.");
        if (user !== t.sender && user !== t.recipient) throw new HttpError(403, "Not your transfer.");
        const out = {
          id: tid,
          state: t.state,
          size: Number(t.size),
          sha256: t.sha256,
          n_chunks: Number(t.n_chunks),
          chunk_size: Number(t.chunk_size),
          created: Number(t.created),
          expires: Number(t.expires),
          finished: t.finished ?? null,
        };
        if (user === t.sender) {
          out.recipient = t.recipient;
          out.received = this._all("SELECT idx FROM chunks WHERE transfer_id = ? ORDER BY idx", tid).map((r) => Number(r.idx));
        } else {
          out.sender = t.sender;
        }
        return withSecurityHeaders(jsonResponse(out), isHttps);
      }

      throw new HttpError(404, "Not found.");
    } catch (err) {
      if (err instanceof HttpError) {
        if (err.status === 429) audit("rate_limited", true, { ip, method, path, status: 429 });
        return withSecurityHeaders(jsonResponse({ detail: err.detail }, err.status, err.headers), isHttps);
      }
      console.error("Unhandled EdgeInboxDO error:", err);
      return withSecurityHeaders(jsonResponse({ detail: "Internal server error." }, 500), isHttps);
    }
  }
}
