// edge_inbox/src/crypto.js
// Pure Web Crypto API helpers — zero npm runtime dependencies.
// Wire-compatible with ENTANGLE's relay/server.py and relay_client.py.

const enc = new TextEncoder();

export function utf8(str) {
  return enc.encode(str);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) {
    bin += String.fromCharCode(arr[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Invalid base64");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function randomHex(byteLen = 16) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function randomBase64Url(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToBase64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function sha256Bytes(data) {
  const buf = data instanceof Uint8Array ? data : utf8(String(data));
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

// Constant-time comparison for equal- or unequal-length strings/bytes.
export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = utf8(a);
  const bb = utf8(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

// Extract DER SubjectPublicKeyInfo bytes from a PEM public key.
export function pemToSpkiDer(pem) {
  if (typeof pem !== "string" || pem.length > 4096) {
    throw new Error("Invalid PEM length");
  }
  const m = pem.match(/-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/);
  if (!m) throw new Error("Expected SPKI PUBLIC KEY PEM");
  const body = m[1].replace(/\s+/g, "");
  return base64ToBytes(body);
}

// Import an RSA SPKI public key (>= 2048 bits) for RSA-PSS-SHA256 verification.
export async function importRsaVerifyKey(pem) {
  const der = pemToSpkiDer(pem);
  const key = await crypto.subtle.importKey(
    "spki",
    der,
    { name: "RSA-PSS", hash: "SHA-256" },
    true,
    ["verify"]
  );
  const modulusLength = key.algorithm?.modulusLength || 0;
  if (modulusLength < 2048) {
    throw new Error("RSA key must be >= 2048 bits");
  }
  return { key, der, modulusLength };
}

// Matches relay/server.py fingerprint(): uppercase SHA-256 of SPKI DER in 8-char space-separated groups.
export async function rsaFingerprintFromDer(der) {
  const h = (await sha256Hex(der)).toUpperCase();
  const groups = [];
  for (let i = 0; i < 64; i += 8) groups.push(h.slice(i, i + 8));
  return groups.join(" ");
}

export async function rsaFingerprint(pem) {
  const { der } = await importRsaVerifyKey(pem);
  return rsaFingerprintFromDer(der);
}

// Exact ANSX1 canonical request signing bytes.
export function canonicalRequest(method, target, ts, nonce, bodyShaHex) {
  return utf8(`ANSX1\n${method.toUpperCase()}\n${target}\n${ts}\n${nonce}\n${bodyShaHex}`);
}

// Matches cryptography padding.PSS(MGF1(SHA256), salt_length=32) + hashes.SHA256().
export async function verifyRsaPss(publicPem, messageBytes, sigB64) {
  try {
    if (typeof sigB64 !== "string" || !sigB64 || sigB64.length > 2048) return false;
    const { key } = await importRsaVerifyKey(publicPem);
    const sig = base64ToBytes(sigB64);
    const msg = messageBytes instanceof Uint8Array ? messageBytes : utf8(String(messageBytes));
    return await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, key, sig, msg);
  } catch {
    return false;
  }
}

// Ed25519 Key Transparency STH keypair (stored as PKCS#8 base64 inside DO SQLite or env secret).
export async function generateEd25519Keypair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    privatePkcs8B64: bytesToBase64(pkcs8),
    rawPubB64: bytesToBase64(rawPub),
  };
}

export async function importEd25519Private(pkcs8B64, rawPubB64) {
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    base64ToBytes(pkcs8B64),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  return { privateKey, rawPubB64 };
}

export async function signKtCheckpoint(ktKey, count, headHash, updated) {
  const msg = utf8(`ANSX-KT-STH-v1\n${count}\n${headHash}\n${updated}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ktKey.privateKey, msg));
  return {
    count,
    head_hash: headHash,
    updated,
    relay_pub: ktKey.rawPubB64,
    checkpoint_sig: bytesToBase64(sig),
  };
}

export async function pqFingerprint(pqPk, pqSigPk) {
  if (!pqPk && !pqSigPk) return "";
  return sha256Hex(`${pqPk || ""}|${pqSigPk || ""}`);
}

// Pure-JS streaming SHA-256 so multi-MB R2 chunk verification never buffers whole files in RAM
// and works identically in Cloudflare Workers and Node.js.
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class StreamingSha256 {
  constructor() {
    this._h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this._buf = new Uint8Array(64);
    this._bufLen = 0;
    this._bytes = 0n;
    this._w = new Uint32Array(64);
  }

  _compress(block, off) {
    const w = this._w;
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = this._h;
    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    this._h[0] = (this._h[0] + a) >>> 0;
    this._h[1] = (this._h[1] + b) >>> 0;
    this._h[2] = (this._h[2] + c) >>> 0;
    this._h[3] = (this._h[3] + d) >>> 0;
    this._h[4] = (this._h[4] + e) >>> 0;
    this._h[5] = (this._h[5] + f) >>> 0;
    this._h[6] = (this._h[6] + g) >>> 0;
    this._h[7] = (this._h[7] + h) >>> 0;
  }

  update(data) {
    const chunk = data instanceof Uint8Array ? data : new Uint8Array(data);
    this._bytes += BigInt(chunk.length);
    let pos = 0;
    if (this._bufLen > 0) {
      const need = 64 - this._bufLen;
      if (chunk.length < need) {
        this._buf.set(chunk, this._bufLen);
        this._bufLen += chunk.length;
        return this;
      }
      this._buf.set(chunk.subarray(0, need), this._bufLen);
      this._compress(this._buf, 0);
      this._bufLen = 0;
      pos = need;
    }
    while (pos + 64 <= chunk.length) {
      this._compress(chunk, pos);
      pos += 64;
    }
    if (pos < chunk.length) {
      this._buf.set(chunk.subarray(pos), 0);
      this._bufLen = chunk.length - pos;
    }
    return this;
  }

  digestHex() {
    const bitLen = this._bytes * 8n;
    const pad = new Uint8Array(this._bufLen < 56 ? 64 - this._bufLen : 128 - this._bufLen);
    pad[0] = 0x80;
    const dv = new DataView(pad.buffer);
    dv.setUint32(pad.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    dv.setUint32(pad.length - 4, Number(bitLen & 0xffffffffn), false);
    // Finalize on a temporary copy so digestHex() does not mutate state if accidentally re-read.
    const tmp = new Uint8Array(this._bufLen + pad.length);
    tmp.set(this._buf.subarray(0, this._bufLen), 0);
    tmp.set(pad, this._bufLen);
    const saved = new Uint32Array(this._h);
    for (let i = 0; i < tmp.length; i += 64) this._compress(tmp, i);
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, this._h[i], false);
    this._h.set(saved);
    return bytesToHex(out);
  }
}
