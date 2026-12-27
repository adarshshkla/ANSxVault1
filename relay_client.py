"""
relay_client.py — A.N.Sx Vault | client for the ANSX relay (relay/server.py)

No Qt in here: the GUI wraps it in threads (transfer.py), tests drive it directly.

  * Every request is signed with the operator's RSA key (RSA-PSS/SHA-256) over
    method, path, timestamp, single-use nonce and body hash; the relay rejects replays.
  * Uploads are chunked and RESUMABLE: on any failure the client asks the relay which chunks
    it already holds and sends only the rest. Each chunk carries its SHA-256.
  * Downloads use HTTP Range into a .part file, are RESUMABLE, and are verified against the
    SHA-256 the sender committed to BEFORE the receiver acknowledges (and the relay deletes) the blob.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Callable, Optional
from urllib.parse import quote

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

logger = logging.getLogger(__name__)
_KT_PIN_LOCK = threading.Lock()

Progress = Callable[[int, int], None]          # (bytes_done, bytes_total)
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024


def _valid_tid(tid: str) -> str:
    if not isinstance(tid, str) or not _ID_RE.fullmatch(tid):
        raise RelayError(400, "Invalid transfer ID from relay.")
    return tid


def _valid_user(username: str) -> str:
    if not isinstance(username, str) or not _NAME_RE.fullmatch(username) or ".." in username:
        raise RelayError(400, "Invalid username.")
    return quote(username, safe="")


class RelayError(Exception):
    def __init__(self, status: int, detail: str):
        self.status, self.detail = status, detail
        super().__init__(f"[{status}] {detail}")

    @property
    def retryable(self) -> bool:
        return self.status in (0, 408, 425, 429, 500, 502, 503, 504)


class Cancelled(Exception):
    pass


def _canonical(method: str, target: str, ts: str, nonce: str, body_sha: str) -> bytes:
    return f"ANSX1\n{method.upper()}\n{target}\n{ts}\n{nonce}\n{body_sha}".encode()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class RelayClient:
    def __init__(self, base_url: str, username: Optional[str] = None, private_pem: Optional[str] = None,
                 timeout: tuple = (8, 60), retries: int = 4, session: Optional[requests.Session] = None):
        self.base = base_url.rstrip("/")
        self.username = username
        self._private_pem = private_pem
        self._key = (serialization.load_pem_private_key(private_pem.encode(), password=None)
                     if private_pem else None)
        self.timeout, self.retries = timeout, retries
        self.http = session or requests.Session()

    # ── signing / transport ──────────────────────────────────────────────────
    def _sign_headers(self, method: str, target: str, body: bytes, username: Optional[str] = None) -> dict:
        if self._key is None:
            raise RelayError(401, "No private key loaded (log in with your NFC card first).")
        ts, nonce = str(int(time.time())), secrets.token_urlsafe(18)
        msg = _canonical(method, target, ts, nonce, hashlib.sha256(body).hexdigest())
        sig = self._key.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return {"X-ANSX-User": username or self.username or "", "X-ANSX-Ts": ts, "X-ANSX-Nonce": nonce,
                "X-ANSX-Sig": base64.b64encode(sig).decode()}

    def _request(self, method: str, target: str, *, body: bytes = b"", auth: bool = True,
                 headers: Optional[dict] = None, stream: bool = False, cancel: Optional[Callable] = None):
        last: Optional[RelayError] = None
        for attempt in range(self.retries + 1):
            if cancel and cancel():
                raise Cancelled()
            h = dict(headers or {})
            if auth:
                h.update(self._sign_headers(method, target, body))   # fresh nonce every attempt
            try:
                r = self.http.request(method, self.base + target, data=body or None, headers=h,
                                      timeout=self.timeout, stream=stream, allow_redirects=False)
            except requests.RequestException as exc:
                last = RelayError(0, f"network error: {exc}")
            else:
                if 300 <= r.status_code < 400:
                    r.close()
                    raise RelayError(r.status_code, "Relay returned an unexpected HTTP redirect (blocked for security).")
                if r.status_code < 400:
                    return r
                try:
                    detail = r.json().get("detail", r.text)
                except ValueError:
                    detail = r.text[:200]
                last = RelayError(r.status_code, str(detail))
                r.close()
            if not last.retryable or attempt == self.retries:
                raise last
            time.sleep(min(0.5 * 2 ** attempt, 8))
        raise last  # pragma: no cover

    def _json(self, method: str, target: str, payload: Optional[dict] = None, **kw) -> dict:
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = dict(kw.pop("headers", None) or {})
        if payload is not None:
            headers.setdefault("Content-Type", "application/json")
        return self._request(method, target, body=body, headers=headers or None, **kw).json()

    # ── directory ────────────────────────────────────────────────────────────
    def ping(self) -> bool:
        try:
            r = self.http.get(self.base + "/", timeout=(4, 6), allow_redirects=False)
            return 200 <= r.status_code < 300
        except requests.RequestException:
            return False

    def limits(self) -> dict:
        return self._json("GET", "/v1/limits", auth=False)

    def register(self, public_pem: str, pq_public_key: str = "", pq_sig_public_key: str = "",
                 pq_sig_private_key: str = "") -> dict:
        payload = {"username": self.username, "public_key": public_pem}
        if pq_public_key:
            payload["pq_public_key"] = pq_public_key
        if pq_sig_public_key:
            payload["pq_sig_public_key"] = pq_sig_public_key
            priv_b64 = pq_sig_private_key
            if not priv_b64 and self._private_pem:
                from security_core import SecurityCore
                priv_b64 = SecurityCore.unlocked_pq_sig_private_for(self._private_pem)
            if priv_b64:
                try:
                    import engine
                    from security_core import public_key_fingerprint
                    if engine.pq_sig_available():
                        fp = public_key_fingerprint(public_pem)
                        msg = f"ANSX-PQ-REG-v1\n{self.username}\n{fp}\n{pq_sig_public_key}".encode("utf-8")
                        sig = engine.pq_sig_sign(base64.b64decode(priv_b64), msg)
                        payload["pq_sig_pop"] = base64.b64encode(sig).decode()
                except Exception:
                    pass
        return self._json("POST", "/v1/identity/register", payload)

    def rotate_keys(self, new_public_pem: str, new_private_pem: str,
                    new_pq_public_key: str = "", new_pq_sig_public_key: str = "",
                    new_pq_sig_private_key: str = "") -> dict:
        """
        Rotate identity keys on the relay with triple proof-of-possession:
        old RSA key proof_sig (verifiable by pinned peers offline against KT), new RSA key PoP, and new ML-DSA-65 PoP.
        """
        from security_core import public_key_fingerprint
        if self._key is None:
            raise RelayError(401, "No private key loaded.")
        cur = self.resolve(self.username or "")
        old_fp = cur["fingerprint"]
        new_fp = public_key_fingerprint(new_public_pem)
        pq_fp = (
            hashlib.sha256(f"{new_pq_public_key}|{new_pq_sig_public_key}".encode("utf-8")).hexdigest()
            if (new_pq_public_key or new_pq_sig_public_key) else ""
        )
        new_key = serialization.load_pem_private_key(new_private_pem.encode(), password=None)
        pop_msg = f"ANSX-ROTATE-v1\n{self.username}\n{old_fp}\n{new_fp}".encode("utf-8")
        new_sig = base64.b64encode(
            new_key.sign(pop_msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        ).decode()
        proof_msg = f"ANSX-ROTATE-PROOF-v1\n{self.username}\n{old_fp}\n{new_fp}\n{pq_fp}".encode("utf-8")
        old_proof_sig = base64.b64encode(
            self._key.sign(proof_msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        ).decode()
        payload = {
            "new_public_key": new_public_pem,
            "new_key_sig": new_sig,
            "old_key_sig": old_proof_sig,
            "pq_public_key": new_pq_public_key,
            "pq_sig_public_key": new_pq_sig_public_key,
        }
        if new_pq_sig_public_key:
            priv_b64 = new_pq_sig_private_key
            if not priv_b64:
                from security_core import SecurityCore
                priv_b64 = SecurityCore.unlocked_pq_sig_private_for(new_private_pem)
            if priv_b64:
                try:
                    import engine
                    if engine.pq_sig_available():
                        pq_msg = f"ANSX-ROTATE-v1\n{self.username}\n{old_fp}\n{new_fp}\n{new_pq_sig_public_key}".encode("utf-8")
                        sig = engine.pq_sig_sign(base64.b64decode(priv_b64), pq_msg)
                        payload["pq_sig_pop"] = base64.b64encode(sig).decode()
                except Exception:
                    pass
        res = self._json("POST", "/v1/identity/rotate", payload)
        self._key = new_key
        self._private_pem = new_private_pem
        return res

    def revoke_identity(self, revocation_cert: Optional[dict] = None) -> dict:
        """Revoke this identity on the relay (authenticated or using an offline pre-signed revocation cert)."""
        if revocation_cert is not None:
            return self._json("POST", "/v1/identity/revoke", {"revocation_cert": revocation_cert}, auth=False)
        return self._json("POST", "/v1/identity/revoke", {})

    def heartbeat(self) -> dict:
        return self._json("POST", "/v1/identity/heartbeat", {})

    def resolve(self, username: str) -> dict:
        return self._json("GET", f"/v1/identity/resolve/{_valid_user(username)}", auth=False)

    def users(self) -> list[str]:
        return [u["username"] for u in self._json("GET", "/v1/identity/users")["users"]]

    # ── forward-secret one-time prekeys (PQXDH) ──────────────────────────────
    def upload_prekeys(self, prekeys: list[dict]) -> dict:
        return self._json("POST", "/v1/prekeys", {"prekeys": prekeys})

    def prekey_count(self) -> int:
        return int(self._json("GET", "/v1/prekeys/count").get("count", 0))

    def claim_prekey(self, username: str) -> Optional[dict]:
        """Atomically pop one signed ephemeral (X25519 + ML-KEM-768) prekey for `username`, or None if depleted."""
        try:
            return self._json("POST", f"/v1/prekeys/{_valid_user(username)}/claim", {})
        except RelayError as exc:
            if exc.status == 404:
                return None
            raise

    def claim_prekey_sealed(self, username: str, delivery_token: str) -> Optional[dict]:
        """
        Atomically pop one signed one-time prekey for `username` WITHOUT revealing the sender's identity,
        authorized solely by `delivery_token` (eliminates prekey-claim -> sealed-upload correlation).
        """
        try:
            return self._json(
                "POST", f"/v1/prekeys/{_valid_user(username)}/claim", {},
                auth=False, headers={"X-ANSX-Delivery-Token": delivery_token},
            )
        except RelayError as exc:
            if exc.status == 404:
                return None
            raise

    # ── sealed sender (metadata-private delivery tokens) ─────────────────────
    def create_delivery_token(self) -> str:
        return str(self._json("POST", "/v1/delivery-token", {})["delivery_token"])

    def send_file_sealed(self, path: str, to: str, delivery_token: str,
                         progress: Optional[Progress] = None,
                         cancel: Optional[Callable[[], bool]] = None) -> str:
        """
        Upload an E2E-encrypted package WITHOUT identifying the sender to the relay (Sealed Sender).
        Authorized solely by the recipient's `delivery_token`; the recipient verifies the real sender
        cryptographically inside the encrypted manifest via RSA-PSS + ML-DSA-65.
        """
        size, digest = os.path.getsize(path), sha256_file(path)
        created = self._json(
            "POST", "/v1/transfers/sealed",
            {"to": to, "size": size, "sha256": digest},
            auth=False,
            headers={"X-ANSX-Delivery-Token": delivery_token},
            cancel=cancel,
        )
        tid, chunk = _valid_tid(created["id"]), created["chunk_size"]
        upload_tok = created["upload_token"]
        sent = 0
        with open(path, "rb") as f:
            idx = 0
            while True:
                if cancel and cancel():
                    raise Cancelled()
                block = f.read(chunk)
                if not block:
                    break
                self._request(
                    "PUT", f"/v1/transfers/{tid}/chunks/{idx}", body=block, auth=False,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-Chunk-SHA256": hashlib.sha256(block).hexdigest(),
                        "X-ANSX-Upload-Token": upload_tok,
                    },
                    cancel=cancel,
                )
                sent += len(block)
                if progress:
                    progress(min(sent, size), size)
                idx += 1
        self._json("POST", f"/v1/transfers/{tid}/complete", {}, auth=False,
                   headers={"X-ANSX-Upload-Token": upload_tok})
        if progress:
            progress(size, size)
        return tid

    # ── key transparency (signed tree head + client-pinned anti-rollback) ────
    def transparency_head(self) -> dict:
        return self._json("GET", "/v1/transparency/head", auth=False)

    @staticmethod
    def _verify_checkpoint_sig(head: dict) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519
        pub_b64 = head.get("relay_pub", "")
        sig_b64 = head.get("checkpoint_sig", "")
        if not (pub_b64 and sig_b64):
            return False
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
            msg = f"ANSX-KT-STH-v1\n{head['count']}\n{head['head_hash']}\n{head.get('updated', 0)}".encode("utf-8")
            pub.verify(base64.b64decode(sig_b64, validate=True), msg)
            return True
        except (ValueError, TypeError, KeyError, InvalidSignature):
            return False

    def verify_transparency_log(self, pin_store_path: Optional[str] = None) -> tuple[bool, int, str]:
        """
        Independently walk and cryptographically verify the relay's append-only key transparency hash chain,
        verify the relay's Ed25519 Signed Tree Head (STH), and enforce anti-rollback / anti-rewrite consistency
        against locally pinned checkpoints (`pin_store_path` if given).
        Returns (valid, entry_count, head_hash).
        """
        head_doc = self.transparency_head()
        # Fail closed against STH signature stripping: /v1/transparency/head must always carry a valid Ed25519 STH.
        if not self._verify_checkpoint_sig(head_doc):
            return False, 0, ""

        pinned = None
        if pin_store_path:
            with _KT_PIN_LOCK:
                if os.path.exists(pin_store_path):
                    try:
                        with open(pin_store_path, "r") as f:
                            all_pins_rd = json.load(f)
                        pinned = all_pins_rd.get(self.base) if isinstance(all_pins_rd, dict) else None
                    except Exception:
                        return False, 0, ""

        if pinned:
            if pinned.get("relay_pub") and head_doc.get("relay_pub") != pinned["relay_pub"]:
                return False, 0, ""
            if int(head_doc.get("count", -1)) < int(pinned.get("count", 0)):
                return False, 0, ""

        prev = "0" * 64
        seq = 0
        pinned_seq = int(pinned["count"]) if pinned else 0
        pinned_hash = pinned.get("head_hash", "") if pinned else ""
        matched_pin = (pinned_seq == 0)

        while True:
            page = self._json("GET", f"/v1/transparency/log?since={seq}&limit=500", auth=False)
            entries = page.get("entries") or []
            if not entries:
                ok = (
                    prev == page.get("head_hash", "0" * 64) == head_doc.get("head_hash", "0" * 64)
                    and seq == int(head_doc.get("count", -1))
                    and matched_pin
                )
                break
            for e in entries:
                seq += 1
                if e.get("seq") != seq or e.get("prev_hash") != prev:
                    return False, seq, prev
                ev = e.get("event", "register")
                pq_fp = e.get("pq_fp", "") or ""
                proof_sig = e.get("proof_sig", "") or ""
                prev_fp = e.get("prev_fp", "") or ""
                if proof_sig:
                    raw = f"{prev}|{e['seq']}|{ev}|{e['username']}|{e['fingerprint']}|{pq_fp}|{prev_fp}|{proof_sig}|{e['created']}".encode()
                elif pq_fp:
                    raw = f"{prev}|{e['seq']}|{ev}|{e['username']}|{e['fingerprint']}|{pq_fp}|{e['created']}".encode()
                elif ev == "register":
                    raw = f"{prev}|{e['seq']}|{e['username']}|{e['fingerprint']}|{e['created']}".encode()
                else:
                    raw = f"{prev}|{e['seq']}|{ev}|{e['username']}|{e['fingerprint']}|{e['created']}".encode()
                expected = hashlib.sha256(raw).hexdigest()
                if e.get("entry_hash") != expected:
                    return False, seq, prev
                prev = expected
                if pinned_seq and seq == pinned_seq:
                    if prev != pinned_hash:
                        return False, seq, prev
                    matched_pin = True
            if len(entries) < 500:
                ok = (
                    prev == page.get("head_hash", prev) == head_doc.get("head_hash", prev)
                    and seq == int(head_doc.get("count", -1))
                    and matched_pin
                )
                break

        if ok and pin_store_path:
            with _KT_PIN_LOCK:
                all_pins: dict = {}
                if os.path.exists(pin_store_path):
                    try:
                        with open(pin_store_path, "r") as f:
                            loaded = json.load(f)
                        if isinstance(loaded, dict):
                            all_pins = loaded
                    except Exception:
                        all_pins = {}
                cur_pin = all_pins.get(self.base)
                # Never regress an already-newer checkpoint written concurrently by another thread
                if not (isinstance(cur_pin, dict) and int(cur_pin.get("count", 0)) > seq):
                    all_pins[self.base] = {
                        "count": seq,
                        "head_hash": prev,
                        "relay_pub": head_doc.get("relay_pub", ""),
                    }
                    os.makedirs(os.path.dirname(pin_store_path) or ".", mode=0o700, exist_ok=True)
                    tmp = f"{pin_store_path}.tmp.{secrets.token_hex(6)}"
                    try:
                        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd, "w") as f:
                            json.dump(all_pins, f, indent=2)
                        os.replace(tmp, pin_store_path)
                    finally:
                        if os.path.lexists(tmp):
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
        return ok, seq, prev

    # ── sending ──────────────────────────────────────────────────────────────
    def send_file(self, path: str, to: str, progress: Optional[Progress] = None,
                  cancel: Optional[Callable[[], bool]] = None, resume_id: Optional[str] = None) -> str:
        """Upload `path` to `to`'s inbox. Returns the transfer id once the relay has verified the whole file."""
        size, digest = os.path.getsize(path), sha256_file(path)
        if resume_id:
            resume_id = _valid_tid(resume_id)
            info = self._json("GET", f"/v1/transfers/{resume_id}")
            if info["sha256"] != digest or info["size"] != size or info.get("recipient") != to or info["state"] != "uploading":
                raise RelayError(409, "The pending upload does not match this file/recipient; start a new send.")
            tid, chunk = resume_id, info["chunk_size"]
        else:
            created = self._json("POST", "/v1/transfers", {"to": to, "size": size, "sha256": digest}, cancel=cancel)
            tid, chunk = _valid_tid(created["id"]), created["chunk_size"]
        self.last_transfer_id = tid

        done = set(self._json("GET", f"/v1/transfers/{tid}")["received"])
        sent = min(size, len(done) * chunk)
        with open(path, "rb") as f:
            idx = 0
            while True:
                if cancel and cancel():
                    raise Cancelled()
                block = f.read(chunk)
                if not block:
                    break
                if idx not in done:
                    self._request("PUT", f"/v1/transfers/{tid}/chunks/{idx}", body=block,
                                  headers={"Content-Type": "application/octet-stream",
                                           "X-Chunk-SHA256": hashlib.sha256(block).hexdigest()}, cancel=cancel)
                    sent += len(block)
                if progress:
                    progress(min(sent, size), size)
                idx += 1
        self._json("POST", f"/v1/transfers/{tid}/complete", {})
        if progress:
            progress(size, size)
        return tid

    def outbox(self) -> list[dict]:
        return self._json("GET", "/v1/outbox")["items"]

    def cancel_transfer(self, tid: str) -> dict:
        return self._json("DELETE", f"/v1/transfers/{_valid_tid(tid)}")

    def status(self, tid: str) -> dict:
        return self._json("GET", f"/v1/transfers/{_valid_tid(tid)}")

    # ── receiving ────────────────────────────────────────────────────────────
    def inbox(self) -> list[dict]:
        return self._json("GET", "/v1/inbox")["items"]

    def download(self, item: dict, dest_path: str, progress: Optional[Progress] = None,
                 cancel: Optional[Callable[[], bool]] = None) -> str:
        """
        Download an inbox item to `dest_path` (resuming any .part file), verify its SHA-256,
        and only then acknowledge it. Raises RelayError(422) on a hash mismatch (nothing is kept).
        """
        tid = _valid_tid(item.get("id", ""))
        size = item.get("size")
        want = item.get("sha256", "")
        if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= _MAX_DOWNLOAD_BYTES:
            raise RelayError(413, "Transfer size from relay is invalid or too large.")
        if not isinstance(want, str) or not _SHA_RE.fullmatch(want):
            raise RelayError(400, "Transfer hash metadata from relay is malformed.")
        part = dest_path + ".part"
        os.makedirs(os.path.dirname(dest_path) or ".", mode=0o700, exist_ok=True)
        if os.path.islink(part):
            raise RelayError(400, "Refusing to write download through a symbolic link.")
        have = os.path.getsize(part) if os.path.exists(part) else 0
        if have > size:
            os.remove(part)
            have = 0
        stalls = 0
        while have < size:
            before = have
            headers = {"Range": f"bytes={have}-"} if have else {}
            r = self._request("GET", f"/v1/transfers/{tid}/download", headers=headers, stream=True, cancel=cancel)
            try:
                # If we asked for a Range resume and the relay returned 200 (full file), truncate instead of appending.
                if have > 0 and r.status_code == 200:
                    have = 0
                flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if have else os.O_TRUNC) | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(part, flags, 0o600)
                with os.fdopen(fd, "wb") as out:
                    for block in r.iter_content(1 << 16):
                        if cancel and cancel():
                            raise Cancelled()
                        if have + len(block) > size:
                            raise RelayError(413, "Relay sent more bytes than declared; download aborted.")
                        out.write(block)
                        have += len(block)
                        if progress:
                            progress(have, size)
            except RelayError:
                if os.path.exists(part):
                    try:
                        os.remove(part)
                    except OSError:
                        pass
                raise
            except requests.RequestException as exc:      # dropped mid-stream: loop resumes with Range
                logger.warning("download interrupted at %d/%d: %s", have, size, exc)
                time.sleep(1)
            finally:
                r.close()
            stalls = stalls + 1 if have == before else 0
            if stalls >= 5:
                raise RelayError(0, "Download stalled (no progress after 5 attempts).")
        if sha256_file(part) != want:
            os.remove(part)
            raise RelayError(422, "Downloaded data does not match the sender's SHA-256; discarded.")
        os.replace(part, dest_path)
        self._json("POST", f"/v1/transfers/{tid}/ack", {})
        return dest_path

    def reject(self, tid: str) -> dict:
        return self._json("POST", f"/v1/transfers/{_valid_tid(tid)}/reject", {})
