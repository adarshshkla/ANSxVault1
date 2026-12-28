"""
ANSX Relay v4 — identity directory + authenticated, resumable store-and-forward transfers.

What the relay is (and is not)
  * A public directory: username -> RSA public key (+ fingerprint). Registration is self-signed
    (proof of possession of the private key) and names are first-come, immutable.
  * A mailbox: senders upload an ALREADY END-TO-END ENCRYPTED blob (the ghost map) in chunks; the
    receiver is notified through their inbox, decides whether to accept, downloads (resumable),
    verifies the hash, and acknowledges — after which the relay deletes the blob.
  * It never sees plaintext, private keys, file names or NFC data, and stores nothing longer than
    the TTL. Even a fully compromised relay can only delay or drop messages, not read them or
    silently swap a receiver's key (clients pin keys, see security_core.pin_discovered_contact).

Authentication (every non-public call)
  Headers: X-ANSX-User, X-ANSX-Ts (unix s), X-ANSX-Nonce (random), X-ANSX-Sig (base64 RSA-PSS/SHA-256)
  Signed bytes: "ANSX1\\n{METHOD}\\n{path?query}\\n{ts}\\n{nonce}\\n{sha256_hex(body)}"
  Timestamps must be within ±CLOCK_SKEW; every nonce is single-use (replay protection, persisted).

Run:  uvicorn relay.server:create_app --factory --host 0.0.0.0 --port 8000 --ws none
Env:  ANSX_RELAY_DATA (state dir), ANSX_MAX_TRANSFER_MB, ANSX_USER_QUOTA_MB, ANSX_TTL_HOURS, ...
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

logger = logging.getLogger("ansx-relay")

VERSION = "4.0.0"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
RESERVED_NAMES = frozenset({"sealed", "system", "admin", "relay", "anonymous", "root"})
ID_RE = re.compile(r"^[0-9a-f]{32}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


@dataclass
class Config:
    data_dir: str = "relay_data"
    max_transfer_bytes: int = 128 * 1024 * 1024
    user_quota_bytes: int = 512 * 1024 * 1024
    max_total_storage_bytes: int = 4 * 1024 * 1024 * 1024
    inbox_max_pending: int = 100
    sender_to_recipient_max_pending: int = 10
    ttl_seconds: int = 7 * 24 * 3600
    chunk_size: int = 256 * 1024
    clock_skew: int = 120
    register_per_ip_hour: int = 10
    transfers_per_user_hour: int = 60
    terminal_retention_seconds: int = 30 * 24 * 3600
    cleanup_interval: int = 600

    @classmethod
    def from_env(cls) -> "Config":
        e = os.environ
        max_tr = max(1024, min(2 * 1024 ** 3, int(float(e.get("ANSX_MAX_TRANSFER_MB", 128)) * 1024 * 1024)))
        user_q = max(max_tr, min(64 * 1024 ** 3, int(float(e.get("ANSX_USER_QUOTA_MB", 512)) * 1024 * 1024)))
        total_q = max(user_q, min(1024 * 1024 ** 3, int(float(e.get("ANSX_TOTAL_STORAGE_MB", 4096)) * 1024 * 1024)))
        ttl = max(60, min(365 * 24 * 3600, int(float(e.get("ANSX_TTL_HOURS", 168)) * 3600)))
        chunk = max(1024, min(64 * 1024 * 1024, int(e.get("ANSX_CHUNK_KB", 256)) * 1024))
        return cls(
            data_dir=e.get("ANSX_RELAY_DATA", "relay_data"),
            max_transfer_bytes=max_tr,
            user_quota_bytes=user_q,
            max_total_storage_bytes=total_q,
            ttl_seconds=ttl,
            chunk_size=chunk,
        )


# ─── crypto helpers ──────────────────────────────────────────────────────────

def fingerprint(public_pem: str) -> str:
    key = serialization.load_pem_public_key(public_pem.encode())
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return " ".join(h[i:i + 8] for i in range(0, 64, 8))


def canonical(method: str, target: str, ts: str, nonce: str, body_sha: str) -> bytes:
    return f"ANSX1\n{method.upper()}\n{target}\n{ts}\n{nonce}\n{body_sha}".encode()


def verify_signature(public_pem: str, message: bytes, sig_b64: str) -> bool:
    try:
        key = serialization.load_pem_public_key(public_pem.encode())
        key.verify(base64.b64decode(sig_b64, validate=True), message,
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class RateLimiter:
    """Bounded sliding-window limiter (in-process; run a single worker). Caps tracked keys to prevent OOM DoS."""

    MAX_KEYS = 16_384

    def __init__(self, max_keys: int = MAX_KEYS):
        self._hits: OrderedDict[str, deque] = OrderedDict()
        self._max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: int = 3600) -> bool:
        now = time.time()
        with self._lock:
            if len(self._hits) > 1024:
                for k in list(self._hits):
                    dq = self._hits[k]
                    while dq and dq[0] < now - window:
                        dq.popleft()
                    if not dq:
                        del self._hits[k]
            if key in self._hits:
                q = self._hits[key]
                self._hits.move_to_end(key)
            else:
                while len(self._hits) >= self._max_keys:
                    self._hits.popitem(last=False)
                q = deque()
                self._hits[key] = q
            while q and q[0] < now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


# ─── app factory ─────────────────────────────────────────────────────────────

def create_app(cfg: Optional[Config] = None) -> FastAPI:
    cfg = cfg or Config.from_env()
    blobs_dir = os.path.join(cfg.data_dir, "blobs")
    os.makedirs(blobs_dir, mode=0o700, exist_ok=True)
    if os.name == "posix":
        for _d in (cfg.data_dir, blobs_dir):
            try:
                os.chmod(_d, 0o700)
            except OSError:
                pass
    db_path = os.path.join(cfg.data_dir, "relay.db")
    limiter = RateLimiter()

    def _create_part_file(path: str, size: int) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.truncate(size)

    @contextmanager
    def db(readonly: bool = False):
        conn = sqlite3.connect(db_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")            # per connection; WAL is set once, below
        try:
            conn.execute("BEGIN DEFERRED" if readonly else "BEGIN IMMEDIATE")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    _init = sqlite3.connect(db_path, timeout=15)
    try:
        # WAL once, here, before any request: the mode is stored in the file. Switched per request instead, the first
        # requests to a new relay raced to switch it and SQLite failed one of them at once ("database is locked").
        _init.execute("PRAGMA journal_mode=WAL")
        _init.executescript("""
            CREATE TABLE IF NOT EXISTS identities (
                username TEXT PRIMARY KEY, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
                created INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                pq_public_key TEXT NOT NULL DEFAULT '',
                pq_sig_public_key TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                delivery_token_hash TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS directory_log (
                seq INTEGER PRIMARY KEY, username TEXT NOT NULL, fingerprint TEXT NOT NULL,
                created INTEGER NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
                event TEXT NOT NULL DEFAULT 'register',
                pq_fp TEXT NOT NULL DEFAULT '',
                prev_fp TEXT NOT NULL DEFAULT '',
                proof_sig TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS prekeys (
                username TEXT NOT NULL, prekey_id TEXT NOT NULL,
                x25519_pub TEXT NOT NULL, pq_pub TEXT NOT NULL, sig TEXT NOT NULL,
                pq_sig TEXT NOT NULL DEFAULT '',
                created INTEGER NOT NULL, PRIMARY KEY (username, prekey_id));
            CREATE TABLE IF NOT EXISTS transfers (
                id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
                size INTEGER NOT NULL, sha256 TEXT NOT NULL, chunk_size INTEGER NOT NULL,
                n_chunks INTEGER NOT NULL, state TEXT NOT NULL,
                created INTEGER NOT NULL, expires INTEGER NOT NULL,
                completed INTEGER, finished INTEGER,
                sealed_upload_hash TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS idx_tr_rcpt ON transfers(recipient, state);
            CREATE INDEX IF NOT EXISTS idx_tr_send ON transfers(sender, state);
            CREATE TABLE IF NOT EXISTS chunks (
                transfer_id TEXT NOT NULL, idx INTEGER NOT NULL, PRIMARY KEY (transfer_id, idx));
            CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, exp INTEGER NOT NULL);
        """)
        for ddl in (
            "ALTER TABLE identities ADD COLUMN pq_public_key TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE identities ADD COLUMN pq_sig_public_key TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE identities ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
            "ALTER TABLE identities ADD COLUMN delivery_token_hash TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE directory_log ADD COLUMN event TEXT NOT NULL DEFAULT 'register'",
            "ALTER TABLE directory_log ADD COLUMN pq_fp TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE directory_log ADD COLUMN prev_fp TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE directory_log ADD COLUMN proof_sig TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE prekeys ADD COLUMN pq_sig TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN sealed_upload_hash TEXT NOT NULL DEFAULT ''",
        ):
            try:
                _init.execute(ddl)
            except sqlite3.OperationalError:
                pass
        if _init.execute("SELECT COUNT(*) FROM directory_log").fetchone()[0] == 0:
            prev = "0" * 64
            rows = _init.execute(
                "SELECT username, fingerprint, created FROM identities ORDER BY created ASC, rowid ASC"
            ).fetchall()
            for seq_i, (u, fp_val, cr) in enumerate(rows, 1):
                eh = hashlib.sha256(f"{prev}|{seq_i}|{u}|{fp_val}|{cr}".encode()).hexdigest()
                _init.execute(
                    "INSERT INTO directory_log(seq, username, fingerprint, created, prev_hash, entry_hash, event, pq_fp) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (seq_i, u, fp_val, cr, prev, eh, "register", ""),
                )
                prev = eh
            _init.commit()
    finally:
        _init.close()
    if os.name == "posix" and os.path.exists(db_path):
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    # Persistent Ed25519 signing key for Key Transparency Signed Tree Heads (STH).
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed25519
    kt_key_path = os.path.join(cfg.data_dir, "kt_signing_key.pem")
    if os.path.exists(kt_key_path):
        if os.path.islink(kt_key_path):
            raise RuntimeError("Refusing to load kt_signing_key.pem through a symbolic link.")
        with open(kt_key_path, "rb") as _kf:
            kt_priv = serialization.load_pem_private_key(_kf.read(), password=None)
    else:
        kt_priv = _ed25519.Ed25519PrivateKey.generate()
        kt_pem = kt_priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _kt_tmp = f"{kt_key_path}.tmp.{secrets.token_hex(6)}"
        try:
            _fd = os.open(_kt_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(_fd, "wb") as _kf:
                _kf.write(kt_pem)
            os.replace(_kt_tmp, kt_key_path)
        finally:
            if os.path.lexists(_kt_tmp):
                try:
                    os.unlink(_kt_tmp)
                except OSError:
                    pass
    kt_pub_b64 = base64.b64encode(
        kt_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode()

    def _pq_fingerprint(pq_pk: str, pq_sig_pk: str) -> str:
        if not (pq_pk or pq_sig_pk):
            return ""
        return hashlib.sha256(f"{pq_pk}|{pq_sig_pk}".encode("utf-8")).hexdigest()

    def _trusted_proxy_nets() -> list:
        import ipaddress
        raw = os.environ.get("ANSX_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")
        nets = []
        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        return nets

    def _ip_in_nets(raw_ip: str, nets: list) -> bool:
        import ipaddress
        if raw_ip == "localhost":
            return True
        try:
            ip = ipaddress.ip_address(raw_ip)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            return any(ip in n for n in nets)
        except ValueError:
            return False

    def _client_ip(request: Request) -> str:
        """
        Resolve real client IP behind a trusted reverse proxy (Tailscale Funnel, Cloudflared, Render)
        ONLY when ANSX_TRUST_PROXY=1 AND the direct peer is in ANSX_TRUSTED_PROXIES (default loopback).
        Walks X-Forwarded-For right-to-left, skipping trusted proxy hops so callers cannot spoof it.
        """
        direct = request.client.host if request.client else "?"
        if os.environ.get("ANSX_TRUST_PROXY") == "1":
            nets = _trusted_proxy_nets()
            if _ip_in_nets(direct, nets):
                xff = request.headers.get("x-forwarded-for", "")
                if xff:
                    import ipaddress
                    for part in reversed([p.strip() for p in xff.split(",") if p.strip()]):
                        try:
                            ip = ipaddress.ip_address(part)
                            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                                ip = ip.ipv4_mapped
                            if not ip.is_loopback and not ip.is_private and not any(ip in n for n in nets):
                                return str(ip)
                        except ValueError:
                            continue
                    first = xff.split(",")[0].strip()
                    if first:
                        return first
        return direct

    def sign_kt_checkpoint(count: int, head_hash: str, updated: int) -> dict:
        msg = f"ANSX-KT-STH-v1\n{count}\n{head_hash}\n{updated}".encode("utf-8")
        sig_b64 = base64.b64encode(kt_priv.sign(msg)).decode()
        return {
            "count": count,
            "head_hash": head_hash,
            "updated": updated,
            "relay_pub": kt_pub_b64,
            "checkpoint_sig": sig_b64,
        }

    def append_kt_entry(c, username: str, fp: str, ts: int, event: str = "register",
                        pq_pk: str = "", pq_sig_pk: str = "",
                        prev_fp: str = "", proof_sig: str = "") -> tuple[int, str]:
        last = c.execute("SELECT seq, entry_hash FROM directory_log ORDER BY seq DESC LIMIT 1").fetchone()
        next_seq = (last["seq"] + 1) if last else 1
        prev_hash = last["entry_hash"] if last else ("0" * 64)
        pq_fp = _pq_fingerprint(pq_pk, pq_sig_pk)
        if proof_sig:
            raw = f"{prev_hash}|{next_seq}|{event}|{username}|{fp}|{pq_fp}|{prev_fp}|{proof_sig}|{ts}".encode()
        elif pq_fp:
            raw = f"{prev_hash}|{next_seq}|{event}|{username}|{fp}|{pq_fp}|{ts}".encode()
        elif event == "register":
            raw = f"{prev_hash}|{next_seq}|{username}|{fp}|{ts}".encode()
        else:
            raw = f"{prev_hash}|{next_seq}|{event}|{username}|{fp}|{ts}".encode()
        entry_hash = hashlib.sha256(raw).hexdigest()
        c.execute(
            "INSERT INTO directory_log(seq, username, fingerprint, created, prev_hash, entry_hash, event, pq_fp, prev_fp, proof_sig) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (next_seq, username, fp, ts, prev_hash, entry_hash, event, pq_fp, prev_fp, proof_sig),
        )
        return next_seq, entry_hash

    def blob_path(tid: str, ext: str = "bin") -> str:
        if ext not in ("bin", "part") or not re.fullmatch(r"[0-9a-f]{16,64}", tid):
            raise HTTPException(400, "Invalid transfer ID.")
        base = os.path.normpath(os.path.realpath(os.path.join(cfg.data_dir, "blobs")))
        full = os.path.normpath(os.path.realpath(os.path.join(base, f"{tid}.{ext}")))
        if not full.startswith(base + os.sep):
            raise HTTPException(400, "Invalid blob path.")
        return full

    def rm_blob(tid: str) -> None:
        for ext in ("bin", "part"):
            try:
                os.remove(blob_path(tid, ext))
            except FileNotFoundError:
                pass
            except PermissionError as exc:
                logger.warning("Could not remove blob %s.%s yet: %s", tid, ext, exc)

    async def read_bounded_body(request: Request, max_bytes: int) -> bytes:
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) < 0 or int(cl) > max_bytes:
                    raise HTTPException(413, "Request body too large.")
            except ValueError:
                raise HTTPException(400, "Invalid Content-Length.")
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(413, "Request body too large.")
            chunks.append(chunk)
        return b"".join(chunks)

    def _audit(event: str, *, warn: bool = False, **fields) -> None:
        """Emit structured, newline-sanitized security audit logs (never include secrets/signatures/tokens)."""
        def _clean(val) -> str:
            s = str(val).replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
            return s[:128]

        kv = " ".join(f"{k}={_clean(v)}" for k, v in fields.items() if v not in (None, ""))
        msg = f"[AUDIT] event={_clean(event)}" + (f" {kv}" if kv else "")
        if warn:
            logger.warning("%s", msg)
        else:
            logger.info("%s", msg)

    # ── authentication ───────────────────────────────────────────────────────
    async def authenticate(request: Request, public_pem: Optional[str] = None,
                           max_body_bytes: int = 65536, prefetched_body: Optional[bytes] = None) -> tuple[str, bytes]:
        """Returns (username, body). `public_pem` is given only for self-signed registration."""
        h = request.headers
        ip = _client_ip(request)
        user, ts, nonce, sig = (h.get("x-ansx-user", ""), h.get("x-ansx-ts", ""),
                                h.get("x-ansx-nonce", ""), h.get("x-ansx-sig", ""))
        if not (NAME_RE.match(user) and ts.isdigit() and NONCE_RE.match(nonce) and sig):
            _audit("auth_fail", warn=True, reason="malformed_headers", ip=ip, path=request.url.path)
            raise HTTPException(401, "Missing or malformed authentication headers.")
        if user.lower() in RESERVED_NAMES:
            _audit("auth_fail", warn=True, reason="reserved_username", user=user, ip=ip, path=request.url.path)
            raise HTTPException(403, "Reserved username.")
        if abs(time.time() - int(ts)) > cfg.clock_skew:
            _audit("auth_fail", warn=True, reason="clock_skew", user=user, ip=ip, path=request.url.path)
            raise HTTPException(401, "Timestamp outside the allowed window (check your clock).")
        body = prefetched_body if prefetched_body is not None else await read_bounded_body(request, max_body_bytes)
        target = request.url.path + (("?" + request.url.query) if request.url.query else "")
        msg = canonical(request.method, target, ts, nonce, hashlib.sha256(body).hexdigest())

        if public_pem is None:
            with db(readonly=True) as c:
                row = c.execute("SELECT public_key, status FROM identities WHERE username=?", (user,)).fetchone()
            if not row:
                _audit("auth_fail", warn=True, reason="unknown_user", user=user, ip=ip, path=request.url.path)
                raise HTTPException(401, "Unknown user.")
            if row["status"] != "active":
                _audit("auth_fail", warn=True, reason="revoked_user", user=user, ip=ip, path=request.url.path)
                raise HTTPException(403, "This identity has been revoked.")
            public_pem = row["public_key"]
        if not await asyncio.to_thread(verify_signature, public_pem, msg, sig):
            _audit("auth_fail", warn=True, reason="bad_signature", user=user, ip=ip, path=request.url.path)
            raise HTTPException(401, "Bad signature.")
        with db() as c:   # only AFTER the signature is valid, so strangers cannot flood the table
            try:
                c.execute("INSERT INTO nonces(nonce, exp) VALUES (?,?)", (nonce, int(time.time()) + 2 * cfg.clock_skew + 60))
            except sqlite3.IntegrityError:
                _audit("auth_fail", warn=True, reason="nonce_replay", user=user, ip=ip, path=request.url.path)
                raise HTTPException(401, "Replayed request.")
            c.execute("UPDATE identities SET last_seen=? WHERE username=?", (int(time.time()), user))
        return user, body

    def get_transfer(c, tid: str):
        if not ID_RE.match(tid):
            raise HTTPException(404, "No such transfer.")
        row = c.execute("SELECT * FROM transfers WHERE id=?", (tid,)).fetchone()
        if not row:
            raise HTTPException(404, "No such transfer.")
        return row

    def import_json(body: bytes) -> dict:
        import json
        try:
            data = json.loads(body or b"{}")
            if not isinstance(data, dict):
                raise ValueError
            return data
        except ValueError:
            raise HTTPException(400, "Body must be a JSON object.")

    # ── lifecycle / cleanup ──────────────────────────────────────────────────
    def cleanup() -> dict:
        now = int(time.time())
        expired = purged = 0
        with db() as c:
            for r in c.execute("SELECT id FROM transfers WHERE state IN ('uploading','verifying','ready') AND expires < ?", (now,)).fetchall():
                rm_blob(r["id"])
                c.execute("UPDATE transfers SET state='expired', finished=?, sealed_upload_hash='' WHERE id=?", (now, r["id"]))
                c.execute("DELETE FROM chunks WHERE transfer_id=?", (r["id"],))
                expired += 1
            cur = c.execute("DELETE FROM transfers WHERE state NOT IN ('uploading','verifying','ready') AND finished < ?",
                            (now - cfg.terminal_retention_seconds,))
            purged = cur.rowcount
            c.execute("DELETE FROM nonces WHERE exp < ?", (now,))
        return {"expired": expired, "purged": purged}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async def loop():
            while True:
                await asyncio.sleep(cfg.cleanup_interval)
                try:
                    cleanup()
                except Exception:
                    logger.exception("cleanup failed")
        task = asyncio.create_task(loop())
        yield
        task.cancel()

    app = FastAPI(title="ANSX Relay", version=VERSION, lifespan=lifespan)
    app.state.cleanup = cleanup
    app.state.cfg = cfg

    _AUDIT_MUTATIONS = frozenset({
        "/v1/identity/register",
        "/v1/identity/rotate",
        "/v1/identity/revoke",
        "/v1/delivery-token",
        "/v1/transfers/sealed",
    })

    @app.middleware("http")
    async def _security_headers_and_audit(request: Request, call_next):
        response = await call_next(request)
        # OWASP ASVS 5.0 V4/V17 strict API response security headers
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Pragma", "no-cache")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        is_https = request.url.scheme == "https"
        if not is_https and os.environ.get("ANSX_TRUST_PROXY") == "1":
            direct = request.client.host if request.client else ""
            if _ip_in_nets(direct, _trusted_proxy_nets()):
                xfp = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
                is_https = xfp == "https"
        if is_https:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        # OWASP ASVS 5.0 V14 structured security event auditing (zero secrets logged)
        st = response.status_code
        path = request.url.path
        if st == 429:
            _audit("rate_limited", warn=True, ip=_client_ip(request), method=request.method, path=path, status=st)
        elif request.method == "POST" and path in _AUDIT_MUTATIONS and 200 <= st < 300:
            _audit("security_mutation", ip=_client_ip(request), method=request.method, path=path, status=st)
        elif st == 422 and path.endswith("/complete"):
            _audit("transfer_hash_mismatch", warn=True, ip=_client_ip(request), path=path, status=st)
        return response

    # ── public ───────────────────────────────────────────────────────────────
    @app.get("/")
    def root():
        return {"node": "ANSX Relay", "status": "online", "version": VERSION}

    @app.get("/v1/limits")
    def limits():
        return {"max_transfer_bytes": cfg.max_transfer_bytes, "chunk_size": cfg.chunk_size,
                "ttl_seconds": cfg.ttl_seconds, "user_quota_bytes": cfg.user_quota_bytes}

    @app.get("/v1/identity/users")
    async def list_users(request: Request):
        user, _ = await authenticate(request)
        if not limiter.allow(f"dir:{user}", 1800):
            raise HTTPException(429, "Too many directory requests.")
        with db(readonly=True) as c:
            rows = c.execute(
                "SELECT username, created AS registered_at FROM identities WHERE status='active' ORDER BY created"
            ).fetchall()
        return {"users": [dict(r) for r in rows]}

    @app.get("/v1/identity/resolve/{username}")
    def resolve(username: str, request: Request):
        ip = _client_ip(request)
        if not limiter.allow(f"dir:{ip}", 1800):
            raise HTTPException(429, "Too many directory requests.")
        with db(readonly=True) as c:
            row = c.execute(
                "SELECT username, public_key, fingerprint, pq_public_key, pq_sig_public_key, status "
                "FROM identities WHERE username=?",
                (username,),
            ).fetchone()
        if not row:
            raise HTTPException(404, f"Operator '{username}' not found.")
        return dict(row)

    @app.get("/v1/transparency/head")
    def transparency_head(request: Request):
        ip = _client_ip(request)
        if not limiter.allow(f"dir:{ip}", 1800):
            raise HTTPException(429, "Too many directory requests.")
        with db(readonly=True) as c:
            row = c.execute("SELECT seq, entry_hash, created FROM directory_log ORDER BY seq DESC LIMIT 1").fetchone()
        if not row:
            return sign_kt_checkpoint(0, "0" * 64, 0)
        return sign_kt_checkpoint(row["seq"], row["entry_hash"], row["created"])

    @app.get("/v1/transparency/log")
    def transparency_log(request: Request, since: int = 0, limit: int = 500):
        ip = _client_ip(request)
        if not limiter.allow(f"dir:{ip}", 1800):
            raise HTTPException(429, "Too many directory requests.")
        since = max(0, since)
        limit = max(1, min(limit, 500))
        with db(readonly=True) as c:
            rows = c.execute(
                "SELECT seq, username, fingerprint, created, prev_hash, entry_hash, event, pq_fp, prev_fp, proof_sig "
                "FROM directory_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (since, limit),
            ).fetchall()
            head = c.execute("SELECT seq, entry_hash, created FROM directory_log ORDER BY seq DESC LIMIT 1").fetchone()
        sth = sign_kt_checkpoint(head["seq"], head["entry_hash"], head["created"]) if head else sign_kt_checkpoint(0, "0" * 64, 0)
        return {"entries": [dict(r) for r in rows], **sth}

    def _validate_opt_pq(pq_pk, expected_bytes: int, label: str) -> str:
        if not pq_pk:
            return ""
        if not isinstance(pq_pk, str) or len(pq_pk) > 4096:
            raise HTTPException(400, f"Invalid {label}.")
        try:
            if len(base64.b64decode(pq_pk, validate=True)) != expected_bytes:
                raise ValueError
        except Exception:
            raise HTTPException(400, f"{label} must be a base64-encoded {expected_bytes}-byte key.")
        return pq_pk

    def _verify_pq_sig_pop(pq_sig_pk: str, pop_msg: bytes, pq_sig_pop: str) -> None:
        if not pq_sig_pk:
            return
        try:
            import engine as _eng
            has_pq_sig = _eng.pq_sig_available()
        except Exception:
            has_pq_sig = False
        if not has_pq_sig:
            raise HTTPException(
                503,
                "Relay cannot verify ML-DSA-65 proof-of-possession (native OpenSSL >= 3.5 engine unavailable).",
            )
        if not isinstance(pq_sig_pop, str) or not pq_sig_pop or len(pq_sig_pop) > 8192:
            raise HTTPException(400, "Missing or invalid ML-DSA-65 proof-of-possession signature (pq_sig_pop).")
        try:
            pub_raw = base64.b64decode(pq_sig_pk, validate=True)
            sig_raw = base64.b64decode(pq_sig_pop, validate=True)
        except Exception:
            raise HTTPException(400, "Malformed base64 in pq_sig_pop.")
        if not _eng.pq_sig_verify(pub_raw, pop_msg, sig_raw):
            raise HTTPException(400, "Invalid ML-DSA-65 proof-of-possession signature for pq_sig_public_key.")

    @app.post("/v1/identity/register", status_code=201)
    async def register(request: Request):
        ip = _client_ip(request)
        if not limiter.allow(f"reg:{ip}", cfg.register_per_ip_hour):
            raise HTTPException(429, "Too many registrations from this address.")
        # The body carries the public key; the signature must verify against THAT key (proof of possession).
        body = await read_bounded_body(request, 16384)
        data = import_json(body)
        username, pem = data.get("username"), data.get("public_key")
        if not (isinstance(username, str) and NAME_RE.match(username) and ".." not in username):
            raise HTTPException(400, "Invalid username.")
        if username.lower() in RESERVED_NAMES:
            raise HTTPException(400, "Reserved username.")
        if request.headers.get("x-ansx-user") != username:
            raise HTTPException(400, "X-ANSX-User must equal the username being registered.")
        try:
            key = serialization.load_pem_public_key(pem.encode()) if isinstance(pem, str) and len(pem) <= 4096 else None
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                raise ValueError
            fp = fingerprint(pem)
        except Exception:
            raise HTTPException(400, "public_key must be an RSA public key (>= 2048 bits, PEM).")
        pq_pk = _validate_opt_pq(data.get("pq_public_key", ""), 1184, "pq_public_key")
        pq_sig_pk = _validate_opt_pq(data.get("pq_sig_public_key", ""), 1952, "pq_sig_public_key")
        if pq_sig_pk:
            pq_reg_msg = f"ANSX-PQ-REG-v1\n{username}\n{fp}\n{pq_sig_pk}".encode("utf-8")
            _verify_pq_sig_pop(pq_sig_pk, pq_reg_msg, str(data.get("pq_sig_pop", "")))
        await authenticate(request, public_pem=pem, prefetched_body=body)
        now = int(time.time())
        with db() as c:
            if c.execute("SELECT 1 FROM identities WHERE LOWER(username)=LOWER(?)", (username,)).fetchone():
                raise HTTPException(409, f"Identity '{username}' is already registered.")
            try:
                c.execute(
                    "INSERT INTO identities(username, public_key, fingerprint, created, last_seen, "
                    "pq_public_key, pq_sig_public_key, status) VALUES (?,?,?,?,?,?,?,'active')",
                    (username, pem, fp, now, now, pq_pk, pq_sig_pk),
                )
            except sqlite3.IntegrityError:
                raise HTTPException(409, f"Identity '{username}' is already registered.")
            next_seq, entry_hash = append_kt_entry(
                c, username, fp, now, event="register", pq_pk=pq_pk, pq_sig_pk=pq_sig_pk
            )
        logger.info("registered %s (%s) [log#%d]", username, fp[:17], next_seq)
        return {"status": "registered", "username": username, "fingerprint": fp,
                "log_seq": next_seq, "log_head": entry_hash}

    @app.post("/v1/identity/rotate")
    async def rotate_keys(request: Request):
        user, body = await authenticate(request, max_body_bytes=16384)
        if not limiter.allow(f"rot:{user}", 10):
            raise HTTPException(429, "Too many key rotations this hour.")
        data = import_json(body)
        new_pem = data.get("new_public_key")
        new_sig = data.get("new_key_sig", "")
        old_key_sig = str(data.get("old_key_sig", "") or "")
        try:
            key = serialization.load_pem_public_key(new_pem.encode()) if isinstance(new_pem, str) and len(new_pem) <= 4096 else None
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                raise ValueError
            new_fp = fingerprint(new_pem)
        except Exception:
            raise HTTPException(400, "new_public_key must be a valid RSA public key (>= 2048 bits, PEM).")
        pq_pk = _validate_opt_pq(data.get("pq_public_key", ""), 1184, "pq_public_key")
        pq_sig_pk = _validate_opt_pq(data.get("pq_sig_public_key", ""), 1952, "pq_sig_public_key")
        with db(readonly=True) as c:
            row = c.execute("SELECT public_key, fingerprint, status FROM identities WHERE username=?", (user,)).fetchone()
        if not row:
            raise HTTPException(404, "Unknown user.")
        if row["status"] != "active":
            raise HTTPException(403, "This identity has been revoked.")
        old_fp = row["fingerprint"]
        pop_msg = f"ANSX-ROTATE-v1\n{user}\n{old_fp}\n{new_fp}".encode("utf-8")
        if not await asyncio.to_thread(verify_signature, new_pem, pop_msg, str(new_sig)):
            raise HTTPException(400, "Invalid proof-of-possession signature for new_public_key.")
        pq_fp = _pq_fingerprint(pq_pk, pq_sig_pk)
        old_proof_msg = f"ANSX-ROTATE-PROOF-v1\n{user}\n{old_fp}\n{new_fp}\n{pq_fp}".encode("utf-8")
        if not old_key_sig or len(old_key_sig) > 2048 or not await asyncio.to_thread(
            verify_signature, row["public_key"], old_proof_msg, old_key_sig
        ):
            raise HTTPException(400, "Missing or invalid old-key rotation proof signature (old_key_sig).")
        if pq_sig_pk:
            pq_rot_msg = f"ANSX-ROTATE-v1\n{user}\n{old_fp}\n{new_fp}\n{pq_sig_pk}".encode("utf-8")
            _verify_pq_sig_pop(pq_sig_pk, pq_rot_msg, str(data.get("pq_sig_pop", "")))
        now = int(time.time())
        with db() as c:
            cur = c.execute(
                "UPDATE identities SET public_key=?, fingerprint=?, pq_public_key=?, pq_sig_public_key=?, last_seen=? "
                "WHERE username=? AND status='active' AND fingerprint=?",
                (new_pem, new_fp, pq_pk, pq_sig_pk, now, user, old_fp),
            )
            if cur.rowcount != 1:
                raise HTTPException(409, "Identity state changed concurrently; rotation rejected.")
            c.execute("DELETE FROM prekeys WHERE username=?", (user,))
            next_seq, entry_hash = append_kt_entry(
                c, user, new_fp, now, event="rotate", pq_pk=pq_pk, pq_sig_pk=pq_sig_pk,
                prev_fp=old_fp, proof_sig=old_key_sig,
            )
        logger.info("rotated keys for %s (%s) [log#%d]", user, new_fp[:17], next_seq)
        return {"status": "rotated", "username": user, "fingerprint": new_fp,
                "log_seq": next_seq, "log_head": entry_hash}

    @app.post("/v1/identity/revoke")
    async def revoke_identity(request: Request):
        ip = _client_ip(request)
        if not limiter.allow(f"rev:{ip}", 30):
            raise HTTPException(429, "Too many revocation requests.")
        body = await read_bounded_body(request, 16384)
        data = import_json(body)
        cert = data.get("revocation_cert")
        if isinstance(cert, dict):
            user = cert.get("username", "")
            cert_fp = cert.get("fingerprint", "")
            issued_at = cert.get("issued_at")
            cert_sig = cert.get("sig", "")
            if not (isinstance(user, str) and NAME_RE.match(user) and isinstance(issued_at, int) and cert.get("type") == "ANSX-REVOKE-v1"):
                raise HTTPException(400, "Malformed revocation certificate.")
            with db(readonly=True) as c:
                row = c.execute("SELECT public_key, fingerprint, status FROM identities WHERE username=?", (user,)).fetchone()
            if not row:
                raise HTTPException(404, "Unknown user.")
            if row["status"] == "revoked":
                return {"status": "revoked", "username": user}
            if row["fingerprint"] != cert_fp:
                raise HTTPException(400, "Revocation certificate fingerprint does not match registered key.")
            msg = f"ANSX-REVOKE-v1\n{user}\n{cert_fp}\n{issued_at}".encode("utf-8")
            if not await asyncio.to_thread(verify_signature, row["public_key"], msg, str(cert_sig)):
                raise HTTPException(401, "Invalid revocation certificate signature.")
            fp = row["fingerprint"]
        else:
            user, _ = await authenticate(request, prefetched_body=body)
            with db(readonly=True) as c:
                row = c.execute("SELECT fingerprint, status FROM identities WHERE username=?", (user,)).fetchone()
            if not row or row["status"] != "active":
                return {"status": "revoked", "username": user}
            fp = row["fingerprint"]
        now = int(time.time())
        with db() as c:
            cur = c.execute(
                "UPDATE identities SET status='revoked', delivery_token_hash='' "
                "WHERE username=? AND status='active' AND fingerprint=?",
                (user, fp),
            )
            if cur.rowcount != 1:
                latest = c.execute("SELECT status FROM identities WHERE username=?", (user,)).fetchone()
                if latest and latest["status"] == "revoked":
                    return {"status": "revoked", "username": user}
                raise HTTPException(409, "Identity state changed concurrently; revocation rejected.")
            c.execute("DELETE FROM prekeys WHERE username=?", (user,))
            next_seq, entry_hash = append_kt_entry(c, user, fp, now, event="revoke")
        logger.warning("revoked identity %s (%s) [log#%d]", user, fp[:17], next_seq)
        return {"status": "revoked", "username": user, "fingerprint": fp,
                "log_seq": next_seq, "log_head": entry_hash}

    @app.post("/v1/identity/heartbeat")
    async def heartbeat(request: Request):
        user, _ = await authenticate(request)
        return {"status": "ok", "username": user}

    # ── forward-secret one-time prekeys (PQXDH) ──────────────────────────────
    @app.post("/v1/prekeys")
    async def upload_prekeys(request: Request):
        user, body = await authenticate(request, max_body_bytes=512 * 1024)
        if not limiter.allow(f"pkup:{user}", 60):
            raise HTTPException(429, "Too many prekey uploads this hour.")
        data = import_json(body)
        items = data.get("prekeys")
        if not isinstance(items, list) or not (1 <= len(items) <= 50):
            raise HTTPException(400, "prekeys must be a list of 1..50 items.")
        with db(readonly=True) as c:
            id_row = c.execute("SELECT public_key, pq_sig_public_key FROM identities WHERE username=?", (user,)).fetchone()
        pub_pem = id_row["public_key"]
        pq_sig_pub_b64 = id_row["pq_sig_public_key"] or ""
        try:
            import engine as _eng
            has_pq_sig = _eng.pq_sig_available()
        except Exception:
            has_pq_sig = False
        if pq_sig_pub_b64 and not has_pq_sig:
            raise HTTPException(
                503,
                "Relay cannot verify ML-DSA-65 prekey signature (native OpenSSL >= 3.5 engine unavailable).",
            )
        pq_sig_pub_raw = base64.b64decode(pq_sig_pub_b64, validate=True) if pq_sig_pub_b64 else b""
        validated = []
        for it in items:
            if not isinstance(it, dict):
                raise HTTPException(400, "Malformed prekey item.")
            pid = it.get("prekey_id", "")
            x_b64 = it.get("x25519_pub", "")
            pq_b64 = it.get("pq_pub", "")
            sig_b64 = it.get("sig", "")
            pq_sig_b64 = str(it.get("pq_sig", "") or "")
            if not (isinstance(pid, str) and re.fullmatch(r"[0-9a-f]{16}", pid)):
                raise HTTPException(400, "Invalid prekey_id.")
            _validate_opt_pq(x_b64, 32, "x25519_pub")
            _validate_opt_pq(pq_b64, 1184, "pq_pub")
            msg = f"ANSX-PREKEY-v1\n{user}\n{pid}\n{x_b64}\n{pq_b64}".encode("utf-8")
            if not await asyncio.to_thread(verify_signature, pub_pem, msg, str(sig_b64)):
                raise HTTPException(400, f"Invalid signature on prekey {pid}.")
            if pq_sig_pub_raw:
                if not pq_sig_b64 or len(pq_sig_b64) > 8192:
                    raise HTTPException(400, f"Missing ML-DSA-65 signature (pq_sig) on prekey {pid}.")
                try:
                    pq_sig_raw = base64.b64decode(pq_sig_b64, validate=True)
                except Exception:
                    raise HTTPException(400, f"Malformed ML-DSA-65 signature on prekey {pid}.")
                if not _eng.pq_sig_verify(pq_sig_pub_raw, msg, pq_sig_raw):
                    raise HTTPException(400, f"Invalid ML-DSA-65 signature on prekey {pid}.")
            validated.append((pid, x_b64, pq_b64, sig_b64, pq_sig_b64))
        now = int(time.time())
        with db() as c:
            cur_n = c.execute("SELECT COUNT(*) n FROM prekeys WHERE username=?", (user,)).fetchone()["n"]
            if cur_n + len(validated) > 100:
                raise HTTPException(409, "Prekey pool limit (100) exceeded.")
            for pid, x_b64, pq_b64, sig_b64, pq_sig_b64 in validated:
                c.execute(
                    "INSERT OR IGNORE INTO prekeys(username, prekey_id, x25519_pub, pq_pub, sig, pq_sig, created) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (user, pid, x_b64, pq_b64, sig_b64, pq_sig_b64, now),
                )
            total = c.execute("SELECT COUNT(*) n FROM prekeys WHERE username=?", (user,)).fetchone()["n"]
        return {"stored": len(validated), "count": total}

    @app.get("/v1/prekeys/count")
    async def prekey_count(request: Request):
        user, _ = await authenticate(request)
        with db(readonly=True) as c:
            n = c.execute("SELECT COUNT(*) n FROM prekeys WHERE username=?", (user,)).fetchone()["n"]
        return {"count": n}

    @app.post("/v1/prekeys/{username}/claim")
    async def claim_prekey(username: str, request: Request):
        delivery_tok = request.headers.get("x-ansx-delivery-token", "")
        if delivery_tok and not request.headers.get("x-ansx-user"):
            # Anonymous Sealed Sender prekey claim — prevents timing correlation between
            # an authenticated prekey claim and a subsequent sealed upload!
            if len(delivery_tok) > 128:
                raise HTTPException(401, "Malformed X-ANSX-Delivery-Token.")
            ip = _client_ip(request)
            if not limiter.allow(f"pksealed:{ip}", 120) or not limiter.allow(f"pksealedpair:{ip}:{username}", 10):
                raise HTTPException(429, "Too many sealed prekey claims for this recipient; try again later.")
            tok_hash = hashlib.sha256(delivery_tok.encode("utf-8")).hexdigest()
            with db() as c:
                target = c.execute(
                    "SELECT status, delivery_token_hash FROM identities WHERE username=?", (username,)
                ).fetchone()
                if not target:
                    raise HTTPException(404, f"Operator '{username}' not found.")
                if target["status"] != "active":
                    raise HTTPException(403, f"Operator '{username}' is revoked.")
                if not target["delivery_token_hash"] or not secrets.compare_digest(target["delivery_token_hash"], tok_hash):
                    raise HTTPException(403, "Invalid delivery token.")
                row = c.execute(
                    "SELECT prekey_id, x25519_pub, pq_pub, sig, pq_sig FROM prekeys "
                    "WHERE username=? ORDER BY created ASC, rowid ASC LIMIT 1",
                    (username,),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "No one-time prekeys available.")
                c.execute("DELETE FROM prekeys WHERE username=? AND prekey_id=?", (username, row["prekey_id"]))
            return dict(row)

        caller, _ = await authenticate(request)
        if not limiter.allow(f"pkclaim:{caller}", 120) or not limiter.allow(f"pkpair:{caller}:{username}", 10):
            raise HTTPException(429, "Too many prekey claims for this recipient; try again later.")
        with db() as c:
            target = c.execute("SELECT status FROM identities WHERE username=?", (username,)).fetchone()
            if not target:
                raise HTTPException(404, f"Operator '{username}' not found.")
            if target["status"] != "active":
                raise HTTPException(403, f"Operator '{username}' is revoked.")
            row = c.execute(
                "SELECT prekey_id, x25519_pub, pq_pub, sig, pq_sig FROM prekeys "
                "WHERE username=? ORDER BY created ASC, rowid ASC LIMIT 1",
                (username,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "No one-time prekeys available.")
            c.execute("DELETE FROM prekeys WHERE username=? AND prekey_id=?", (username, row["prekey_id"]))
        return dict(row)

    # ── sealed sender delivery tokens ────────────────────────────────────────
    @app.post("/v1/delivery-token")
    async def create_delivery_token(request: Request):
        user, _ = await authenticate(request)
        if not limiter.allow(f"dtok:{user}", 30):
            raise HTTPException(429, "Too many delivery token rotations this hour.")
        token = secrets.token_urlsafe(32)
        tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with db() as c:
            c.execute("UPDATE identities SET delivery_token_hash=? WHERE username=?", (tok_hash, user))
        return {"delivery_token": token}

    @app.post("/v1/transfers/sealed", status_code=201)
    async def create_sealed_transfer(request: Request):
        ip = _client_ip(request)
        if not limiter.allow(f"sealed:{ip}", cfg.transfers_per_user_hour):
            raise HTTPException(429, "Too many sealed transfers this hour.")
        delivery_tok = request.headers.get("x-ansx-delivery-token", "")
        if not delivery_tok or len(delivery_tok) > 128:
            raise HTTPException(401, "Missing X-ANSX-Delivery-Token.")
        body = await read_bounded_body(request, 65536)
        data = import_json(body)
        to, size, sha = data.get("to"), data.get("size"), data.get("sha256")
        if not (isinstance(to, str) and isinstance(size, int) and not isinstance(size, bool)
                and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
            raise HTTPException(400, "Need to (str), size (int), sha256 (64 hex).")
        if not 1 <= size <= cfg.max_transfer_bytes:
            raise HTTPException(413, f"Size must be 1..{cfg.max_transfer_bytes} bytes.")
        tok_hash = hashlib.sha256(delivery_tok.encode("utf-8")).hexdigest()
        upload_token = secrets.token_urlsafe(24)
        upload_hash = hashlib.sha256(upload_token.encode("utf-8")).hexdigest()
        tid = secrets.token_hex(16)
        now = int(time.time())
        n_chunks = -(-size // cfg.chunk_size)
        with db() as c:
            rcpt = c.execute(
                "SELECT status, delivery_token_hash FROM identities WHERE username=?", (to,)
            ).fetchone()
            if not rcpt:
                raise HTTPException(404, f"Recipient '{to}' is not registered.")
            if rcpt["status"] != "active":
                raise HTTPException(403, f"Recipient '{to}' is revoked.")
            if not rcpt["delivery_token_hash"] or not secrets.compare_digest(rcpt["delivery_token_hash"], tok_hash):
                raise HTTPException(403, "Invalid delivery token.")
            total_used = c.execute("SELECT COALESCE(SUM(size),0) s FROM transfers WHERE state IN ('uploading','verifying','ready')").fetchone()["s"]
            if total_used + size > cfg.max_total_storage_bytes:
                raise HTTPException(507, "Relay storage is full; try again later.")
            sealed_stats = c.execute(
                "SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM transfers WHERE sender='sealed' AND recipient=? AND state IN ('uploading','verifying','ready')",
                (to,),
            ).fetchone()
            if sealed_stats["s"] + size > cfg.user_quota_bytes:
                raise HTTPException(413, "Recipient's sealed-transfer quota is full; try again later.")
            if sealed_stats["n"] >= cfg.sender_to_recipient_max_pending:
                raise HTTPException(429, "Too many pending sealed transfers to this recipient; wait until some are picked up.")
            pending = c.execute("SELECT COUNT(*) n FROM transfers WHERE recipient=? AND state IN ('uploading','verifying','ready')", (to,)).fetchone()["n"]
            if pending >= cfg.inbox_max_pending:
                raise HTTPException(429, "Recipient inbox is full.")
            c.execute(
                "INSERT INTO transfers(id,sender,recipient,size,sha256,chunk_size,n_chunks,state,created,expires,sealed_upload_hash) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (tid, "sealed", to, size, sha, cfg.chunk_size, n_chunks, "uploading", now, now + cfg.ttl_seconds, upload_hash),
            )
        _create_part_file(blob_path(tid, "part"), size)
        return {"id": tid, "chunk_size": cfg.chunk_size, "n_chunks": n_chunks,
                "expires_at": now + cfg.ttl_seconds, "upload_token": upload_token}

    # ── transfers ────────────────────────────────────────────────────────────
    @app.post("/v1/transfers", status_code=201)
    async def create_transfer(request: Request):
        user, body = await authenticate(request)
        data = import_json(body)
        to, size, sha = data.get("to"), data.get("size"), data.get("sha256")
        if not (isinstance(to, str) and isinstance(size, int) and not isinstance(size, bool)
                and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)):
            raise HTTPException(400, "Need to (str), size (int), sha256 (64 hex).")
        if not 1 <= size <= cfg.max_transfer_bytes:
            raise HTTPException(413, f"Size must be 1..{cfg.max_transfer_bytes} bytes.")
        if not limiter.allow(f"tr:{user}", cfg.transfers_per_user_hour):
            raise HTTPException(429, "Too many transfers this hour.")
        tid = secrets.token_hex(16)
        now = int(time.time())
        n_chunks = -(-size // cfg.chunk_size)
        with db() as c:
            rcpt = c.execute("SELECT status FROM identities WHERE username=?", (to,)).fetchone()
            if not rcpt:
                raise HTTPException(404, f"Recipient '{to}' is not registered.")
            if rcpt["status"] != "active":
                raise HTTPException(403, f"Recipient '{to}' is revoked.")
            total_used = c.execute("SELECT COALESCE(SUM(size),0) s FROM transfers WHERE state IN ('uploading','verifying','ready')").fetchone()["s"]
            if total_used + size > cfg.max_total_storage_bytes:
                raise HTTPException(507, "Relay storage is full; try again later.")
            used = c.execute("SELECT COALESCE(SUM(size),0) s FROM transfers WHERE sender=? AND state IN ('uploading','verifying','ready')", (user,)).fetchone()["s"]
            if used + size > cfg.user_quota_bytes:
                raise HTTPException(413, "Your pending-transfer quota is full; wait for deliveries or cancel some.")
            from_sender = c.execute("SELECT COUNT(*) n FROM transfers WHERE sender=? AND recipient=? AND state IN ('uploading','verifying','ready')",
                                    (user, to)).fetchone()["n"]
            if from_sender >= cfg.sender_to_recipient_max_pending:
                raise HTTPException(429, "Too many pending transfers to this recipient; wait until some are picked up.")
            pending = c.execute("SELECT COUNT(*) n FROM transfers WHERE recipient=? AND state IN ('uploading','verifying','ready')", (to,)).fetchone()["n"]
            if pending >= cfg.inbox_max_pending:
                raise HTTPException(429, "Recipient inbox is full.")
            c.execute("INSERT INTO transfers(id,sender,recipient,size,sha256,chunk_size,n_chunks,state,created,expires) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (tid, user, to, size, sha, cfg.chunk_size, n_chunks, "uploading", now, now + cfg.ttl_seconds))
        _create_part_file(blob_path(tid, "part"), size)
        return {"id": tid, "chunk_size": cfg.chunk_size, "n_chunks": n_chunks, "expires_at": now + cfg.ttl_seconds}

    async def _auth_upload(tid: str, request: Request, max_body_bytes: int = 65536) -> tuple[str, bytes]:
        """Authorize either a standard signed sender or a Sealed Sender holding the transfer's upload token."""
        utok = request.headers.get("x-ansx-upload-token", "")
        if utok:
            if len(utok) > 128:
                raise HTTPException(403, "Invalid upload token.")
            body = await read_bounded_body(request, max_body_bytes)
            uhash = hashlib.sha256(utok.encode("utf-8")).hexdigest()
            with db(readonly=True) as c:
                t = get_transfer(c, tid)
                if t["sender"] != "sealed" or not t["sealed_upload_hash"] or not secrets.compare_digest(t["sealed_upload_hash"], uhash):
                    raise HTTPException(403, "Invalid upload token.")
            return "sealed", body
        user, body = await authenticate(request, max_body_bytes=max_body_bytes)
        if user.lower() == "sealed":
            raise HTTPException(403, "Reserved username.")
        return user, body

    @app.put("/v1/transfers/{tid}/chunks/{idx}")
    async def put_chunk(tid: str, idx: int, request: Request):
        user, body = await _auth_upload(tid, request, max_body_bytes=cfg.chunk_size)
        rl_key = f"chunk:{tid}" if user == "sealed" else f"chunk:{user}"
        if not limiter.allow(rl_key, 20000):
            raise HTTPException(429, "Too many chunk uploads this hour.")
        with db() as c:
            t = get_transfer(c, tid)
            if t["sender"] != user:
                raise HTTPException(403, "Not your transfer.")
            if t["state"] != "uploading":
                raise HTTPException(409, f"Transfer is {t['state']}.")
            if not 0 <= idx < t["n_chunks"]:
                raise HTTPException(400, "Chunk index out of range.")
            expected = t["chunk_size"] if idx < t["n_chunks"] - 1 else t["size"] - t["chunk_size"] * (t["n_chunks"] - 1)
            if len(body) != expected:
                raise HTTPException(400, f"Chunk must be exactly {expected} bytes.")
            want = request.headers.get("x-chunk-sha256")
            if want and hashlib.sha256(body).hexdigest() != want.lower():
                raise HTTPException(422, "Chunk hash mismatch (corrupted in transit); resend.")
            if t["expires"] < time.time():
                raise HTTPException(410, "Transfer expired.")
            with open(blob_path(tid, "part"), "r+b") as f:
                f.seek(idx * t["chunk_size"])
                f.write(body)
            c.execute("INSERT OR IGNORE INTO chunks(transfer_id, idx) VALUES (?,?)", (tid, idx))
        return {"ok": True, "idx": idx}

    @app.get("/v1/transfers/{tid}")
    async def transfer_status(tid: str, request: Request):
        user, _ = await authenticate(request)
        with db(readonly=True) as c:
            t = get_transfer(c, tid)
            if t["sender"] == "sealed" and user != t["recipient"]:
                raise HTTPException(403, "Not your transfer.")
            if user not in (t["sender"], t["recipient"]):
                raise HTTPException(403, "Not your transfer.")
            out = {"id": tid, "state": t["state"], "size": t["size"], "sha256": t["sha256"],
                   "n_chunks": t["n_chunks"], "chunk_size": t["chunk_size"],
                   "created": t["created"], "expires": t["expires"], "finished": t["finished"]}
            if user == t["sender"]:
                out["recipient"] = t["recipient"]
                out["received"] = [r["idx"] for r in c.execute("SELECT idx FROM chunks WHERE transfer_id=? ORDER BY idx", (tid,))]
            else:
                out["sender"] = t["sender"]
        return out

    def _hash_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()

    @app.post("/v1/transfers/{tid}/complete")
    async def complete(tid: str, request: Request):
        user, _ = await _auth_upload(tid, request)
        # Atomically transition state uploading -> verifying so concurrent put_chunk() cannot mutate
        # the .part file while _hash_file() is computing the whole-file SHA-256 (TOCTOU defense).
        with db() as c:
            t = get_transfer(c, tid)
            if t["sender"] != user:
                raise HTTPException(403, "Not your transfer.")
            if t["state"] == "ready":
                return {"state": "ready"}          # idempotent
            if t["state"] != "uploading":
                raise HTTPException(409, f"Transfer is {t['state']}.")
            have = c.execute("SELECT COUNT(*) n FROM chunks WHERE transfer_id=?", (tid,)).fetchone()["n"]
            if have != t["n_chunks"]:
                missing = sorted(set(range(t["n_chunks"])) - {r["idx"] for r in c.execute("SELECT idx FROM chunks WHERE transfer_id=?", (tid,))})
                raise HTTPException(409, f"Missing chunks: {missing[:20]}")
            want_sha, expected_size = t["sha256"], t["size"]
            c.execute("UPDATE transfers SET state='verifying' WHERE id=? AND state='uploading'", (tid,))
        try:
            # Hash the locked .part blob off the event loop and without holding SQLite's write lock.
            actual_sha = await asyncio.to_thread(_hash_file, blob_path(tid, "part"))
        except BaseException:
            with db() as c:
                c.execute("UPDATE transfers SET state='uploading' WHERE id=? AND state='verifying'", (tid,))
            raise
        with db() as c:
            t = get_transfer(c, tid)
            if t["state"] == "ready":
                return {"state": "ready"}
            if t["state"] != "verifying":
                raise HTTPException(409, f"Transfer is {t['state']}.")
            if actual_sha != want_sha:
                if not limiter.allow(f"hashfail:{tid}", 3):
                    c.execute("UPDATE transfers SET state='cancelled', finished=?, sealed_upload_hash='' WHERE id=?", (int(time.time()), tid))
                    c.execute("DELETE FROM chunks WHERE transfer_id=?", (tid,))
                    rm_blob(tid)
                    return JSONResponse({"detail": "Repeated whole-file hash mismatch; transfer cancelled."}, status_code=422)
                c.execute("DELETE FROM chunks WHERE transfer_id=?", (tid,))
                c.execute("UPDATE transfers SET state='uploading' WHERE id=?", (tid,))
                _create_part_file(blob_path(tid, "part"), expected_size)
                return JSONResponse({"detail": "Whole-file hash mismatch; upload discarded, please resend."}, status_code=422)
            os.replace(blob_path(tid, "part"), blob_path(tid, "bin"))
            c.execute("UPDATE transfers SET state='ready', completed=?, sealed_upload_hash='' WHERE id=?", (int(time.time()), tid))
        return {"state": "ready"}

    def _summaries(rows, add_fields):
        return [dict({"id": r["id"], "size": r["size"], "sha256": r["sha256"], "created": r["created"],
                      "expires": r["expires"], "state": r["state"]}, **add_fields(r)) for r in rows]

    @app.get("/v1/inbox")
    async def inbox(request: Request):
        user, _ = await authenticate(request)
        with db(readonly=True) as c:
            rows = c.execute("""SELECT t.*, i.fingerprint AS sender_fp FROM transfers t
                                LEFT JOIN identities i ON i.username = t.sender
                                WHERE t.recipient=? AND t.state='ready' AND t.expires>=? ORDER BY t.completed, t.rowid""",
                             (user, int(time.time()))).fetchall()
        return {"items": _summaries(rows, lambda r: {"from": r["sender"], "sender_fingerprint": r["sender_fp"]})}

    @app.get("/v1/outbox")
    async def outbox(request: Request):
        user, _ = await authenticate(request)
        with db(readonly=True) as c:
            rows = c.execute("SELECT * FROM transfers WHERE sender=? ORDER BY created DESC, rowid DESC LIMIT 50", (user,)).fetchall()
        return {"items": _summaries(rows, lambda r: {"to": r["recipient"], "finished": r["finished"]})}

    @app.get("/v1/transfers/{tid}/download")
    async def download(tid: str, request: Request):
        user, _ = await authenticate(request)
        with db(readonly=True) as c:
            t = get_transfer(c, tid)
            if t["recipient"] != user:
                raise HTTPException(403, "Not your transfer.")
            if t["state"] != "ready":
                raise HTTPException(409, f"Transfer is {t['state']}.")
            if t["expires"] < time.time():
                raise HTTPException(410, "Transfer expired.")
        size, start, end, status = t["size"], 0, t["size"] - 1, 200
        rng = request.headers.get("range")
        if rng:
            m = re.fullmatch(r"bytes=(\d+)-(\d*)", rng.strip())
            if not m:
                raise HTTPException(416, "Unsupported Range.")
            start = int(m.group(1))
            end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            if start > end or start >= size:
                return Response(status_code=416, headers={"Content-Range": f"bytes */{size}"})
            status = 206
        path = blob_path(tid)
        try:
            fh = open(path, "rb")
        except FileNotFoundError:
            raise HTTPException(409, "Transfer blob is no longer available.")

        def stream():
            with fh:
                fh.seek(start)
                left = end - start + 1
                while left > 0:
                    block = fh.read(min(1 << 20, left))
                    if not block:
                        break
                    left -= len(block)
                    yield block

        headers = {"Accept-Ranges": "bytes", "Content-Length": str(end - start + 1), "X-Transfer-SHA256": t["sha256"]}
        if status == 206:
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        return StreamingResponse(stream(), status_code=status, media_type="application/octet-stream", headers=headers)

    def _finish(tid: str, user: str, role: str, new_state: str, allowed: tuple):
        with db() as c:
            t = get_transfer(c, tid)
            if role == "sender" and t["sender"] == "sealed":
                raise HTTPException(403, "Not your transfer.")
            if t[role] != user:
                raise HTTPException(403, "Not your transfer.")
            if t["state"] not in allowed:
                raise HTTPException(409, f"Transfer is {t['state']}.")
            c.execute("UPDATE transfers SET state=?, finished=?, sealed_upload_hash='' WHERE id=?", (new_state, int(time.time()), tid))
            c.execute("DELETE FROM chunks WHERE transfer_id=?", (tid,))
        rm_blob(tid)
        return {"state": new_state}

    @app.post("/v1/transfers/{tid}/ack")
    async def ack(tid: str, request: Request):
        user, _ = await authenticate(request)
        return _finish(tid, user, "recipient", "delivered", ("ready",))

    @app.post("/v1/transfers/{tid}/reject")
    async def reject(tid: str, request: Request):
        user, _ = await authenticate(request)
        return _finish(tid, user, "recipient", "rejected", ("ready",))

    @app.delete("/v1/transfers/{tid}")
    async def cancel(tid: str, request: Request):
        user, _ = await authenticate(request)
        return _finish(tid, user, "sender", "cancelled", ("uploading", "ready"))

    @app.exception_handler(HTTPException)
    async def _http_exc(request: Request, exc: HTTPException):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    return app
