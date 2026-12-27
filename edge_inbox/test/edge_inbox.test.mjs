// edge_inbox/test/edge_inbox.test.mjs
// End-to-end verification of ENTANGLE's Serverless Edge Inbox (Worker + SQLite DO + R2)
// using Node's built-in test runner, node:crypto, and node:sqlite — zero npm installs!

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";

import worker, { EdgeInboxDO } from "../src/worker.js";
import { StreamingSha256 } from "../src/crypto.js";

// ── Minimal Cloudflare Durable Object SQLite + R2 + WebSocket test harness ──

class SqliteCursor {
  constructor(rows) {
    this._rows = rows;
  }
  toArray() {
    return this._rows;
  }
}

class SqlStorageAdapter {
  constructor() {
    this._db = new DatabaseSync(":memory:");
  }
  exec(query, ...params) {
    const trimmed = query.trim();
    if (params.length === 0 && trimmed.includes(";")) {
      this._db.exec(query);
      return new SqliteCursor([]);
    }
    const stmt = this._db.prepare(query);
    if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(trimmed)) {
      return new SqliteCursor(stmt.all(...params));
    }
    stmt.run(...params);
    return new SqliteCursor([]);
  }
}

class MockR2Bucket {
  constructor() {
    this.objects = new Map();
  }
  async put(key, value) {
    const buf = value instanceof Uint8Array ? value.slice() : new Uint8Array(await new Response(value).arrayBuffer());
    this.objects.set(key, buf);
  }
  async get(key) {
    const buf = this.objects.get(key);
    if (!buf) return null;
    return {
      async arrayBuffer() {
        return buf.slice().buffer;
      },
    };
  }
  async delete(keys) {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) this.objects.delete(k);
  }
}

function makeHarness(envOverrides = {}) {
  const bucket = new MockR2Bucket();
  const socketsByTag = new Map();
  const ctx = {
    storage: { sql: new SqlStorageAdapter() },
    acceptWebSocket(ws, tags = []) {
      for (const t of tags) {
        if (!socketsByTag.has(t)) socketsByTag.set(t, []);
        socketsByTag.get(t).push(ws);
      }
    },
    getWebSockets(tag) {
      return socketsByTag.get(tag) || [];
    },
  };
  const env = {
    BLOBS: bucket,
    ANSX_CHUNK_KB: "4",
    ANSX_MAX_TRANSFER_MB: "1",
    ...envOverrides,
  };
  const dobj = new EdgeInboxDO(ctx, env);
  env.INBOX_DO = {
    idFromName(name) { return name; },
    get() { return dobj; },
  };
  return { dobj, bucket, env, ctx };
}

function genRsa() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 65537,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { pub: publicKey, priv: privateKey };
}

function signPss(privPem, msgBytes) {
  return crypto
    .sign("sha256", msgBytes, {
      key: privPem,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32,
    })
    .toString("base64");
}

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function authHeaders(username, privPem, method, target, body = new Uint8Array(0), overrides = {}) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(16).toString("base64url");
  const bodySha = sha256Hex(body);
  const msg = Buffer.from(`ANSX1\n${method.toUpperCase()}\n${target}\n${ts}\n${nonce}\n${bodySha}`, "utf8");
  return {
    "X-ANSX-User": username,
    "X-ANSX-Ts": ts,
    "X-ANSX-Nonce": nonce,
    "X-ANSX-Sig": signPss(privPem, msg),
    ...overrides,
  };
}

async function req(env, method, target, { user, priv, body, headers = {} } = {}) {
  const bodyBytes =
    body === undefined
      ? new Uint8Array(0)
      : body instanceof Uint8Array
      ? body
      : Buffer.from(typeof body === "string" ? body : JSON.stringify(body), "utf8");
  const h = { ...headers };
  if (user && priv) {
    Object.assign(h, authHeaders(user, priv, method, target, bodyBytes));
  }
  if (body !== undefined && !(body instanceof Uint8Array) && !h["Content-Type"]) {
    h["Content-Type"] = "application/json";
  }
  const request = new Request(`https://edge.example.test${target}`, {
    method,
    headers: h,
    body: method === "GET" || method === "HEAD" ? undefined : bodyBytes,
  });
  return worker.fetch(request, env);
}

function verifyEd25519Sth(head) {
  const rawPub = Buffer.from(head.relay_pub, "base64");
  // Wrap 32-byte raw Ed25519 key in SPKI DER prefix.
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, rawPub]),
    format: "der",
    type: "spki",
  });
  const msg = Buffer.from(`ANSX-KT-STH-v1\n${head.count}\n${head.head_hash}\n${head.updated}`, "utf8");
  const sig = Buffer.from(head.checkpoint_sig, "base64");
  return crypto.verify(null, msg, pubKey, sig);
}

// ── Tests ──

test("StreamingSha256 matches native SHA-256 across boundary sizes", () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 128, 4096, 13000]) {
    const data = crypto.randomBytes(len);
    const hasher = new StreamingSha256();
    // Feed in irregular slices to exercise buffer carry logic.
    for (let i = 0; i < data.length; i += 37) {
      hasher.update(data.subarray(i, Math.min(i + 37, data.length)));
    }
    assert.equal(hasher.digestHex(), sha256Hex(data), `mismatch at len=${len}`);
  }
});

test("Security headers, /__internal block, registration, KT Ed25519 STH, and replay defense", async () => {
  const { env } = makeHarness();

  const root = await req(env, "GET", "/");
  assert.equal(root.status, 200);
  assert.equal(root.headers.get("x-content-type-options"), "nosniff");
  assert.equal(root.headers.get("x-frame-options"), "DENY");
  assert.equal(root.headers.get("cache-control"), "no-store");
  assert.match(root.headers.get("strict-transport-security") || "", /max-age=31536000/);

  const internal = await req(env, "POST", "/__internal/cleanup");
  assert.equal(internal.status, 404);

  // Reserved username blocked
  const reserved = genRsa();
  const resResp = await req(env, "POST", "/v1/identity/register", {
    user: "sealed", priv: reserved.priv, body: { username: "sealed", public_key: reserved.pub },
  });
  assert.equal(resResp.status, 400);

  // Valid registration
  const alice = genRsa();
  const regResp = await req(env, "POST", "/v1/identity/register", {
    user: "alice", priv: alice.priv, body: { username: "alice", public_key: alice.pub },
  });
  assert.equal(regResp.status, 201);
  const regJson = await regResp.json();
  assert.equal(regJson.log_seq, 1);

  // Unauthenticated directory list denied
  assert.equal((await req(env, "GET", "/v1/identity/users")).status, 401);

  // Ed25519 Signed Tree Head verifies cryptographically
  const head = await (await req(env, "GET", "/v1/transparency/head")).json();
  assert.equal(head.count, 1);
  assert.equal(verifyEd25519Sth(head), true);

  // ML-DSA-65 registration fails closed with 503 by default
  const pqUser = genRsa();
  const pqResp = await req(env, "POST", "/v1/identity/register", {
    user: "pq_alice",
    priv: pqUser.priv,
    body: {
      username: "pq_alice",
      public_key: pqUser.pub,
      pq_public_key: crypto.randomBytes(1184).toString("base64"),
      pq_sig_public_key: crypto.randomBytes(1952).toString("base64"),
    },
  });
  assert.equal(pqResp.status, 503);

  // Nonce replay rejected with 401
  const h = authHeaders("alice", alice.priv, "GET", "/v1/identity/users");
  const r1 = await worker.fetch(new Request("https://edge.example.test/v1/identity/users", { headers: h }), env);
  assert.equal(r1.status, 200);
  const r2 = await worker.fetch(new Request("https://edge.example.test/v1/identity/users", { headers: h }), env);
  assert.equal(r2.status, 401);
});

test("Multi-chunk R2 upload, Range 206 download, ACK wipe, and instant WebSocket push", async () => {
  const { env, bucket, ctx } = makeHarness();
  const alice = genRsa();
  const bob = genRsa();

  await req(env, "POST", "/v1/identity/register", { user: "alice", priv: alice.priv, body: { username: "alice", public_key: alice.pub } });
  await req(env, "POST", "/v1/identity/register", { user: "bob", priv: bob.priv, body: { username: "bob", public_key: bob.pub } });

  // Attach mock WebSocket listener for Bob to verify instant push notification
  const pushed = [];
  ctx.acceptWebSocket({ send: (m) => pushed.push(JSON.parse(m)), close: () => {} }, ["bob"]);

  const payload = crypto.randomBytes(10_500); // 3 chunks @ 4 KB
  const sha = sha256Hex(payload);
  const createResp = await req(env, "POST", "/v1/transfers", {
    user: "alice", priv: alice.priv, body: { to: "bob", size: payload.length, sha256: sha },
  });
  assert.equal(createResp.status, 201);
  const tr = await createResp.json();
  assert.equal(tr.n_chunks, 3);

  // Upload corrupted chunk hash -> 422
  const badChunk = payload.subarray(0, tr.chunk_size);
  const badPut = await req(env, "PUT", `/v1/transfers/${tr.id}/chunks/0`, {
    user: "alice", priv: alice.priv, body: badChunk, headers: { "X-Chunk-SHA256": "0".repeat(64) },
  });
  assert.equal(badPut.status, 422);

  // Upload valid chunks
  for (let i = 0; i < tr.n_chunks; i++) {
    const slice = payload.subarray(i * tr.chunk_size, Math.min((i + 1) * tr.chunk_size, payload.length));
    const put = await req(env, "PUT", `/v1/transfers/${tr.id}/chunks/${i}`, {
      user: "alice", priv: alice.priv, body: slice, headers: { "X-Chunk-SHA256": sha256Hex(slice) },
    });
    assert.equal(put.status, 200);
  }
  assert.equal(bucket.objects.size, 3);

  // Complete -> verifies streaming SHA-256 across all R2 chunks + pushes WS event instantly
  const comp = await req(env, "POST", `/v1/transfers/${tr.id}/complete`, { user: "alice", priv: alice.priv });
  assert.equal(comp.status, 200);
  assert.equal(pushed.length, 1);
  assert.equal(pushed[0].event, "inbox_new");
  assert.equal(pushed[0].id, tr.id);

  // Resumable Range 206 download
  const r206 = await req(env, "GET", `/v1/transfers/${tr.id}/download`, {
    user: "bob", priv: bob.priv, headers: { Range: "bytes=3000-6999" },
  });
  assert.equal(r206.status, 206);
  const part = new Uint8Array(await r206.arrayBuffer());
  assert.deepEqual(Buffer.from(part), payload.subarray(3000, 7000));

  // Full download matches byte-for-byte
  const full = await req(env, "GET", `/v1/transfers/${tr.id}/download`, { user: "bob", priv: bob.priv });
  assert.equal(full.status, 200);
  assert.deepEqual(Buffer.from(await full.arrayBuffer()), payload);

  // ACK wipes R2 blobs and blocks re-download
  const ack = await req(env, "POST", `/v1/transfers/${tr.id}/ack`, { user: "bob", priv: bob.priv });
  assert.equal(ack.status, 200);
  assert.equal(bucket.objects.size, 0);
  assert.equal((await req(env, "GET", `/v1/transfers/${tr.id}/download`, { user: "bob", priv: bob.priv })).status, 409);
});

test("Sealed Sender, atomic OTPK burn, key rotation, and offline revocation", async () => {
  const { env } = makeHarness();
  const alice = genRsa();
  const bob = genRsa();

  await req(env, "POST", "/v1/identity/register", { user: "alice", priv: alice.priv, body: { username: "alice", public_key: alice.pub } });
  await req(env, "POST", "/v1/identity/register", { user: "bob", priv: bob.priv, body: { username: "bob", public_key: bob.pub } });

  // Bob mints Sealed Sender delivery token & uploads 1 signed OTPK
  const dtok = (await (await req(env, "POST", "/v1/delivery-token", { user: "bob", priv: bob.priv })).json()).delivery_token;
  const pid = crypto.randomBytes(8).toString("hex");
  const xPub = crypto.randomBytes(32).toString("base64");
  const pqPub = crypto.randomBytes(1184).toString("base64");
  const pkSig = signPss(bob.priv, Buffer.from(`ANSX-PREKEY-v1\nbob\n${pid}\n${xPub}\n${pqPub}`, "utf8"));
  const up = await req(env, "POST", "/v1/prekeys", {
    user: "bob", priv: bob.priv, body: { prekeys: [{ prekey_id: pid, x25519_pub: xPub, pq_pub: pqPub, sig: pkSig }] },
  });
  assert.equal(up.status, 200);

  // Anonymous sealed OTPK claim succeeds ONCE, second claim gets 404 (atomic burn!)
  const c1 = await req(env, "POST", "/v1/prekeys/bob/claim", { headers: { "X-ANSX-Delivery-Token": dtok } });
  assert.equal(c1.status, 200);
  assert.equal((await c1.json()).prekey_id, pid);
  const c2 = await req(env, "POST", "/v1/prekeys/bob/claim", { headers: { "X-ANSX-Delivery-Token": dtok } });
  assert.equal(c2.status, 404);

  // Anonymous Sealed Sender transfer appears with from="sealed"
  const blob = crypto.randomBytes(512);
  const sCreate = await req(env, "POST", "/v1/transfers/sealed", {
    headers: { "X-ANSX-Delivery-Token": dtok },
    body: { to: "bob", size: blob.length, sha256: sha256Hex(blob) },
  });
  assert.equal(sCreate.status, 201);
  const str = await sCreate.json();
  assert.equal((await req(env, "PUT", `/v1/transfers/${str.id}/chunks/0`, {
    headers: { "X-ANSX-Upload-Token": str.upload_token }, body: blob,
  })).status, 200);
  assert.equal((await req(env, "POST", `/v1/transfers/${str.id}/complete`, {
    headers: { "X-ANSX-Upload-Token": str.upload_token },
  })).status, 200);

  const bobInbox = await (await req(env, "GET", "/v1/inbox", { user: "bob", priv: bob.priv })).json();
  assert.equal(bobInbox.items.length, 1);
  assert.equal(bobInbox.items[0].from, "sealed");

  // Dual-signed key rotation for Alice
  const alice2 = genRsa();
  const oldFp = (await (await req(env, "GET", "/v1/identity/resolve/alice")).json()).fingerprint;
  const der2 = crypto.createPublicKey(alice2.pub).export({ type: "spki", format: "der" });
  const fp2 = sha256Hex(der2).toUpperCase().match(/.{8}/g).join(" ");
  const rotResp = await req(env, "POST", "/v1/identity/rotate", {
    user: "alice",
    priv: alice.priv,
    body: {
      new_public_key: alice2.pub,
      new_key_sig: signPss(alice2.priv, Buffer.from(`ANSX-ROTATE-v1\nalice\n${oldFp}\n${fp2}`, "utf8")),
      old_key_sig: signPss(alice.priv, Buffer.from(`ANSX-ROTATE-PROOF-v1\nalice\n${oldFp}\n${fp2}\n`, "utf8")),
    },
  });
  assert.equal(rotResp.status, 200);
  assert.equal((await (await req(env, "GET", "/v1/identity/resolve/alice")).json()).fingerprint, fp2);

  // Offline revocation certificate permanently blocks Alice
  const issuedAt = Math.floor(Date.now() / 1000);
  const revCert = {
    type: "ANSX-REVOKE-v1",
    username: "alice",
    fingerprint: fp2,
    issued_at: issuedAt,
    sig: signPss(alice2.priv, Buffer.from(`ANSX-REVOKE-v1\nalice\n${fp2}\n${issuedAt}`, "utf8")),
  };
  assert.equal((await req(env, "POST", "/v1/identity/revoke", { body: { revocation_cert: revCert } })).status, 200);
  assert.equal((await req(env, "GET", "/v1/inbox", { user: "alice", priv: alice2.priv })).status, 403);

  // KT head verifies with 4 events (register alice, register bob, rotate alice, revoke alice)
  const head = await (await req(env, "GET", "/v1/transparency/head")).json();
  assert.equal(head.count, 4);
  assert.equal(verifyEd25519Sth(head), true);
});

test("SQLite-only mode (no R2 binding): upload, Range 206, ACK wipe", async () => {
  const { env, dobj } = makeHarness({ BLOBS: undefined });
  const alice = genRsa();
  const bob = genRsa();
  await req(env, "POST", "/v1/identity/register", { user: "alice", priv: alice.priv, body: { username: "alice", public_key: alice.pub } });
  await req(env, "POST", "/v1/identity/register", { user: "bob", priv: bob.priv, body: { username: "bob", public_key: bob.pub } });

  const payload = crypto.randomBytes(9_000);
  const sha = sha256Hex(payload);
  const tr = await (await req(env, "POST", "/v1/transfers", {
    user: "alice", priv: alice.priv, body: { to: "bob", size: payload.length, sha256: sha },
  })).json();
  for (let i = 0; i < tr.n_chunks; i++) {
    const slice = payload.subarray(i * tr.chunk_size, Math.min((i + 1) * tr.chunk_size, payload.length));
    assert.equal((await req(env, "PUT", `/v1/transfers/${tr.id}/chunks/${i}`, {
      user: "alice", priv: alice.priv, body: slice, headers: { "X-Chunk-SHA256": sha256Hex(slice) },
    })).status, 200);
  }
  assert.equal((await req(env, "POST", `/v1/transfers/${tr.id}/complete`, { user: "alice", priv: alice.priv })).status, 200);
  const r206 = await req(env, "GET", `/v1/transfers/${tr.id}/download`, {
    user: "bob", priv: bob.priv, headers: { Range: "bytes=2000-5999" },
  });
  assert.equal(r206.status, 206);
  assert.deepEqual(Buffer.from(new Uint8Array(await r206.arrayBuffer())), payload.subarray(2000, 6000));
  assert.equal((await req(env, "POST", `/v1/transfers/${tr.id}/ack`, { user: "bob", priv: bob.priv })).status, 200);
  const left = dobj._one("SELECT COUNT(*) AS n FROM blob_chunks").n;
  assert.equal(Number(left), 0);
});
