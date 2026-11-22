"""
vault_service.py — A.N.Sx Vault | the three things a person actually does, with no GUI code in sight.

  protect(file)                      encrypt + split into 12 pieces, store them, make a secure `.ansx` package
  rewrap_for(entry, receiver_key)    re-encrypt a package so ONLY the receiver can open it
  reconstruct(package, out_file)     rebuild the original file from a package you can open

Every package is signed by the person who made it (hybrid RSA-PSS + ML-DSA-65 over the manifest, the signer's name
and the recipient's key fingerprint), so the receiver can tell who really sent it and a package cannot be re-sealed
for someone else under the original sender's name. Compact binary `.ansx` packages are the default (eliminating image
parsing overhead); legacy PNG packages remain readable transparently.

Every function reports progress through a callback `progress(label: str, percent: int)` and raises
VaultError with a message that is safe to show to a non-technical person.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import logging
import os
import shutil
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import courier
import engine
import paths
from cloud_dispatcher import CloudDispatcher
from ghost_map import GhostMap, GhostMapError
from security_core import (
    IdentityError, SecurityCore, VaultLedger, public_key_fingerprint, safe_name, validate_delivery_token,
)

logger = logging.getLogger(__name__)
Progress = Callable[[str, int], None]
_engine_lock = threading.Lock()          # the native engine wipes its output folder; one run at a time


# Without cloud storage every piece travels inside the compact binary `.ansx` package (~2x raw size:
# RS(12,8) 1.5x + base64 1.33x). The relay accepts packages up to 128 MB, so cap inline files at 40 MB.
INLINE_PACKAGE_RATIO = 2
INLINE_FILE_LIMIT = 40 * 1024 * 1024


_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


def safe_filename(name: str, default: str = "received_file") -> str:
    """
    The file name inside a package is chosen by the SENDER, so it is untrusted: keep only a plain base
    name (no folders, no control/bidi-spoofing characters, no Windows-reserved names, bounded length).
    """
    import unicodedata
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = "".join(
        ch for ch in name
        if ch >= " " and ch not in '<>:"|?*\x7f' and unicodedata.category(ch) not in ("Cc", "Cf", "Cs")
    ).strip(" .")
    stem = name.rsplit(".", 1)[0].lower()
    if not name or stem in _RESERVED or set(name) <= {"."}:
        return default
    if len(name) > 120:
        base, dot, ext = name.rpartition(".")
        name = (base[:100] + dot + ext[:15]) if dot and len(ext) <= 15 else name[:120]
    return name


def unique_path(directory: str, name: str) -> str:
    """directory/name, or directory/name (2) … if that already exists (including dangling symlinks). Never overwrites."""
    base, ext = os.path.splitext(name)
    candidate, n = os.path.join(directory, name), 2
    while os.path.lexists(candidate):
        candidate = os.path.join(directory, f"{base} ({n}){ext}")
        n += 1
    return candidate


def move_private_file(src: str, dst: str) -> None:
    """Move a decrypted/rebuilt file safely to `dst` with 0600 permissions, handling cross-filesystem moves."""
    import errno
    if os.name == "posix":
        try:
            os.chmod(src, 0o600)
        except OSError:
            pass
    try:
        os.replace(src, dst)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        tmp_dst = dst + f".tmp.{os.urandom(4).hex()}"
        try:
            fd = os.open(tmp_dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out_f, open(src, "rb") as in_f:
                shutil.copyfileobj(in_f, out_f, 1 << 20)
            os.replace(tmp_dst, dst)
        finally:
            if os.path.lexists(tmp_dst):
                try:
                    os.unlink(tmp_dst)
                except OSError:
                    pass
        try:
            os.unlink(src)
        except OSError:
            pass


class VaultError(Exception):
    """A failure whose message can be shown to the user as-is."""


class Cancelled(VaultError):
    pass


@dataclass
class ProtectResult:
    entry: dict
    cloud: int = 0
    inline: int = 12
    upload_errors: dict = field(default_factory=dict)
    storage_configured: bool = False


def _noop(label: str, pct: int) -> None:
    pass


def _friendly_engine_error(exc: "engine.EngineError") -> str:
    friendly = {
        -1: "The file could not be read. Is it still there, and can you open it?",
        -4: "Could not write temporary files. Is your disk full?",
        -5: "This file is too large (the limit is 2 GB).",
        -10: "Not enough intact pieces to rebuild the file (at least 8 of 12 are needed).",
        -11: "The pieces do not match the key. They may be damaged, altered, or from a different package.",
        -12: "The rebuilt data is damaged.",
        -13: "Could not save the rebuilt file. Choose a different location.",
    }
    return friendly.get(exc.code, str(exc))


# ── sender signatures (Classical RSA-PSS + Hybrid Post-Quantum ML-DSA-65) ─────────────────────────
_SIG_ALG = "RSA-PSS-SHA256"
_SIG_ALG_HYBRID_PQ = "RSA-PSS-SHA256+ML-DSA-65"
_SIG_DOMAIN = b"ANSX package signature v1\n"
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
KeyLookup = Callable[[str], Optional[tuple]]          # name -> (public_pem, trust[, pq_sig_pub_b64]) or None


def _signed_bytes(manifest: dict, signer: str, recipient_fp: str) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "signature"}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return _SIG_DOMAIN + f"{signer}\n{recipient_fp}\n{digest}".encode()


def _public_pem_of(private_pem: str) -> str:
    key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")


def sign_manifest(manifest: dict, identity: dict, recipient_public_pem: str) -> dict:
    """
    A copy of `manifest` signed by `identity` for exactly this recipient (any older signature is replaced).
    Uses hybrid RSA-PSS-SHA256 + NIST FIPS 204 ML-DSA-65 whenever the identity holds an ML-DSA-65 signing key.
    """
    signer, private_pem = (identity or {}).get("operator"), (identity or {}).get("private_key")
    if not (signer and private_pem):
        raise VaultError("Your identity is locked. Unlock the app and try again.")
    recipient_fp = public_key_fingerprint(recipient_public_pem)
    msg = _signed_bytes(manifest, signer, recipient_fp)
    key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    sig = key.sign(msg, _PSS, hashes.SHA256())
    signed = {k: v for k, v in manifest.items() if k != "signature"}

    pq_sig_priv = (identity or {}).get("pq_sig_private_key", "")
    if pq_sig_priv and engine.pq_sig_available():
        pq_sig = engine.pq_sig_sign(base64.b64decode(pq_sig_priv, validate=True), msg)
        signed["signature"] = {
            "alg": _SIG_ALG_HYBRID_PQ,
            "signer": signer,
            "recipient": recipient_fp,
            "sig": base64.b64encode(sig).decode(),
            "pq_sig": base64.b64encode(pq_sig).decode(),
        }
    else:
        signed["signature"] = {
            "alg": _SIG_ALG,
            "signer": signer,
            "recipient": recipient_fp,
            "sig": base64.b64encode(sig).decode(),
        }
    return signed


def known_sender_key(name: str) -> Optional[tuple]:
    """(public_pem, trust, pq_sig_pub) for an identity on this computer ("local") or a saved contact ("verified"/"unverified")."""
    try:
        own = SecurityCore.load_identity_for_user(name)
    except Exception:
        own = None
    if own and own.get("public_key"):
        return own["public_key"], "local", own.get("pq_sig_public_key", "")
    info = SecurityCore.get_contact_info(name)
    if info and info.get("public_key"):
        return info["public_key"], "verified" if info.get("verified") else "unverified", info.get("pq_sig_public_key", "")
    return None


def known_sender_pq_sig_key(name: str, expected_rsa_pub: str = "") -> str:
    """Return the pinned/local base64 ML-DSA-65 public key for `name` (only if RSA pub matches when given), or ''."""
    try:
        own = SecurityCore.load_identity_for_user(name)
    except Exception:
        own = None
    if own and own.get("pq_sig_public_key"):
        if not expected_rsa_pub or own.get("public_key") == expected_rsa_pub:
            return own["pq_sig_public_key"]
    info = SecurityCore.get_contact_info(name)
    if info and info.get("pq_sig_public_key"):
        if not expected_rsa_pub or info.get("public_key") == expected_rsa_pub:
            return info["pq_sig_public_key"]
    return ""


def check_sender(manifest: dict, private_pem: str, lookup: KeyLookup = known_sender_key,
                 expected_sender: Optional[str] = None, require_signature: bool = False) -> dict:
    """
    Who signed this package? Returns {"signer", "status"} with status
      local      | signature matches an identity on this computer (yours, or someone who shares it)
      verified   | signature matches a key you verified
      unverified | signature matches a saved key you have not compared fingerprints for yet
      unknown    | signed, but you have no saved key for the signer, so it could not be checked
      unsigned   | made by an older version
    Raises VaultError, before anything is downloaded or rebuilt, when the signature is forged or altered, was made
    for a different recipient (forwarded), fails hybrid ML-DSA-65 verification, or names someone other than `expected_sender`.
    """
    block = manifest.get("signature")
    if not block:
        if expected_sender or require_signature:
            who = expected_sender or "a relay sender"
            raise VaultError(f"This package claims to come from {who}, but it has no sender signature. It was not opened.")
        return {"signer": "", "status": "unsigned"}
    forged = VaultError("This package's sender signature is invalid. It may have been forged or altered, so it was not opened.")
    alg = block.get("alg") if isinstance(block, dict) else None
    if not isinstance(block, dict) or alg not in (_SIG_ALG, _SIG_ALG_HYBRID_PQ):
        raise forged
    signer = block.get("signer", "")
    try:
        safe_name(signer)
    except IdentityError:
        raise forged from None
    if expected_sender and signer != expected_sender:
        raise VaultError(f"This package claims to come from {expected_sender}, but it was signed by {signer}. "
                         "It was not opened.")
    if block.get("recipient") != public_key_fingerprint(_public_pem_of(private_pem)):
        raise VaultError(f"This package was signed by {signer} for someone else and passed on to you. It was not opened.")
    known = lookup(signer)
    if not known:
        if require_signature:
            raise VaultError(
                f"This package claims to be signed by {signer}, whose public key is unknown. "
                "Refusing to open without verifying the sender's signature."
            )
        return {"signer": signer, "status": "unknown"}
    if len(known) >= 3:
        public_pem, trust, pq_sig_pub = known[0], known[1], known[2] or ""
    else:
        public_pem, trust = known[0], known[1]
        pq_sig_pub = known_sender_pq_sig_key(signer, expected_rsa_pub=public_pem)
    if not pq_sig_pub:
        pq_sig_pub = known_sender_pq_sig_key(signer, expected_rsa_pub=public_pem)
    msg = _signed_bytes(manifest, signer, block["recipient"])
    try:
        serialization.load_pem_public_key(public_pem.encode("utf-8")).verify(
            base64.b64decode(block.get("sig", ""), validate=True), msg, _PSS, hashes.SHA256())
    except (InvalidSignature, ValueError, TypeError):
        raise VaultError(f"This package's signature does not match {signer}'s saved key. It may have been forged "
                         "or altered, so it was not opened.") from None
    if alg == _SIG_ALG_HYBRID_PQ:
        if pq_sig_pub and engine.pq_sig_available():
            try:
                pq_sig_raw = base64.b64decode(block.get("pq_sig", ""), validate=True)
                pq_pub_raw = base64.b64decode(pq_sig_pub, validate=True)
                if not engine.pq_sig_verify(pq_pub_raw, msg, pq_sig_raw):
                    raise InvalidSignature
            except Exception:
                raise VaultError(
                    f"This package's post-quantum ML-DSA-65 signature does not match {signer}'s saved key. "
                    "It may have been forged or altered, so it was not opened."
                ) from None
        elif not block.get("pq_sig"):
            raise forged
    elif pq_sig_pub and engine.pq_sig_available():
        raise VaultError(
            f"This package omitted {signer}'s post-quantum ML-DSA-65 signature (possible downgrade attack). "
            "It was not opened."
        )
    return {"signer": signer, "status": trust}


def protect(file_path: str, identity: dict, progress: Progress = _noop,
            dispatcher: Optional[CloudDispatcher] = None,
            cancel: Callable[[], bool] = lambda: False,
            stego_png: bool = False) -> ProtectResult:
    """Encrypt and split `file_path`, store the pieces, and create the owner's compact `.ansx` package."""
    public_pem = (identity or {}).get("public_key")
    if not public_pem:
        raise VaultError("Your identity is locked. Unlock the app and try again.")
    if not os.path.isfile(file_path):
        raise VaultError("That file no longer exists.")
    size = os.path.getsize(file_path)
    if size == 0:
        raise VaultError("The file is empty; there is nothing to protect.")

    dispatcher = dispatcher or CloudDispatcher()
    if not dispatcher.configured and size > INLINE_FILE_LIMIT:
        raise VaultError(
            f"This file is {size / 1048576:.0f} MB. Without cloud storage the largest file that can be protected and sent is "
            f"{INLINE_FILE_LIMIT // 1048576} MB, because every piece travels inside the package. "
            "Add a cloud storage account in Settings and try again.")
    key = os.urandom(32).hex()
    work = os.path.join(paths.tmp_dir(), "protect_" + os.urandom(6).hex())
    os.makedirs(work, mode=0o700)
    try:
        progress("Encrypting and splitting your file…", 5)
        try:
            with _engine_lock:
                engine.shatter(file_path, key, out_dir=work)
        except engine.EngineError as exc:
            raise VaultError(_friendly_engine_error(exc)) from exc
        if cancel():
            raise Cancelled("Cancelled.")

        urls: dict = {}
        if dispatcher.configured:
            progress("Storing pieces in your cloud storage…", 25)
            per_shard = [0] * 11
            lock = threading.Lock()

            def on_progress(idx: int, pct: int) -> None:
                with lock:
                    per_shard[idx] = pct
                    total = sum(per_shard) / 11
                progress("Storing pieces in your cloud storage…", 25 + int(total * 0.55))

            threads = []
            for i in range(11):
                t = threading.Thread(
                    target=dispatcher.upload_shard,
                    args=(i, os.path.join(work, f"fragment_{i + 1}.ansx"), on_progress), daemon=True)
                threads.append(t)
                t.start()
            for t in threads:
                t.join()
            urls = dict(dispatcher.uploaded_urls)
            if cancel():
                raise Cancelled("Cancelled.")

        progress("Creating your secure package…", 85)
        try:
            manifest = courier.build_manifest(file_path, key, work, urls, dict(dispatcher.refs))
            if (identity or {}).get("private_key"):
                manifest = sign_manifest(manifest, identity, public_pem)
            payload = json.dumps(manifest)
            pq_pub = (identity or {}).get("pq_public_key", "") if engine.pq_available() else ""
            ext = ".png" if stego_png else ".ansx"
            package_path = os.path.join(paths.outbox_dir(), f"package_{os.urandom(5).hex()}{ext}")
            GhostMap.seal_to_file(
                payload, public_pem, package_path,
                receiver_pq_pub_b64=pq_pub, stego_png=stego_png,
            )   # sealed to YOU
        except (courier.CourierError, GhostMapError, OSError) as exc:
            raise VaultError(f"Could not create the secure package: {exc}") from exc

        n_inline = len(manifest["shard_payload"])
        entry = VaultLedger.add_entry(
            os.path.basename(file_path), package_path,
            datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            size=size, storage={"cloud": len(urls), "inline": n_inline}, owner=(identity or {}).get("operator"))
        progress("Done", 100)
        return ProtectResult(entry=entry, cloud=len(urls), inline=n_inline,
                             upload_errors=dict(dispatcher.errors), storage_configured=dispatcher.configured)
    finally:
        shutil.rmtree(work, ignore_errors=True)         # no plaintext-derived leftovers on disk


def open_package(package_path: str, private_pem: str, pq_private_b64: str = "",
                 prekey_resolver=None, prekey_consumer=None) -> dict:
    """Decrypt a secure package (`.ansx` binary or legacy `.png`, Mode 2/3/4) and return its manifest."""
    if not private_pem:
        raise VaultError("Your identity is locked. Unlock the app first.")
    pq_priv = pq_private_b64 or SecurityCore.unlocked_pq_private_for(private_pem)
    if prekey_resolver is None:
        prekey_resolver = SecurityCore.unlocked_prekey_resolver_for(private_pem)
    if prekey_consumer is None:
        prekey_consumer = SecurityCore.unlocked_prekey_consumer_for(private_pem)
    try:
        return json.loads(GhostMap.open_from_file(
            private_pem, package_path, pq_private_b64=pq_priv,
            prekey_resolver=prekey_resolver, prekey_consumer=prekey_consumer,
        ))
    except GhostMapError as exc:
        raise VaultError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise VaultError("That file is not a valid secure package.") from exc


def cloud_pieces(entry: dict, private_pem: str, pq_private_b64: str = "") -> list[dict]:
    """Where this file's pieces are in cloud storage ({"target", "key"} each). The list is sealed in the package."""
    manifest = open_package(entry["ghost_map_path"], private_pem, pq_private_b64=pq_private_b64)
    return [dict(ref) for _i, ref in sorted((manifest.get("cloud_refs") or {}).items(), key=lambda kv: int(kv[0]))]


def delete_cloud_pieces(entry: dict, private_pem: str, dispatcher: Optional[CloudDispatcher] = None,
                        pq_private_b64: str = "") -> dict:
    """
    Delete a protected file's pieces from cloud storage. Returns {"total", "deleted", "problems"}. The local package is
    left alone: it is the only record of where the pieces are, so it must survive until every piece is really gone.
    """
    refs = cloud_pieces(entry, private_pem, pq_private_b64=pq_private_b64)
    if not refs:
        return {"total": 0, "deleted": 0, "problems": []}
    deleted, problems = (dispatcher or CloudDispatcher()).delete(refs)
    return {"total": len(refs), "deleted": deleted, "problems": problems}


def rewrap_for(entry: dict, identity: dict, receiver_public_pem: str,
               dispatcher: Optional[CloudDispatcher] = None, dest_dir: Optional[str] = None,
               receiver_pq_pub_b64: str = "", receiver_prekey: Optional[dict] = None,
               stego_png: bool = False, sender_delivery_token: str = "") -> str:
    """
    Open one of MY packages and seal a new compact `.ansx` copy for the receiver only:
      - Mode 4 (Forward-Secret PQXDH: RSA + X25519 + ML-KEM-768) when `receiver_prekey` is provided,
      - Mode 3 (Hybrid PQ: RSA + ML-KEM-768) when `receiver_pq_pub_b64` is provided,
      - Mode 2 (RSA-OAEP + AES-256-GCM) fallback for legacy peers.
    Optionally embeds `sender_delivery_token` inside the signed encrypted manifest so the recipient
    learns our Sealed Sender delivery token without exposing it to the relay.
    """
    manifest = open_package(
        entry["ghost_map_path"],
        (identity or {}).get("private_key", ""),
        pq_private_b64=(identity or {}).get("pq_private_key", ""),
    )
    manifest = courier.refresh_manifest_urls(manifest, dispatcher or CloudDispatcher())
    manifest.pop("cloud_refs", None)                                        # never leak internal bucket/key refs to receivers
    tok = validate_delivery_token(sender_delivery_token) if sender_delivery_token else ""
    if tok:
        manifest["sender_delivery_token"] = tok
    else:
        manifest.pop("sender_delivery_token", None)
    manifest = sign_manifest(manifest, identity, receiver_public_pem)      # signed after the links are refreshed
    payload = json.dumps(manifest)
    out_dir = dest_dir or paths.outbox_dir()
    ext = ".png" if stego_png else ".ansx"
    out = os.path.join(out_dir, f"send_{os.urandom(5).hex()}{ext}")
    use_prekey = receiver_prekey if (receiver_prekey and engine.pq_available()) else None
    use_pq = receiver_pq_pub_b64 if (not use_prekey and receiver_pq_pub_b64 and engine.pq_available()) else ""
    try:
        GhostMap.seal_to_file(
            payload, receiver_public_pem, out,
            receiver_pq_pub_b64=use_pq, receiver_prekey=use_prekey,
            stego_png=stego_png,
        )
    except (GhostMapError, OSError) as exc:
        raise VaultError(f"Could not prepare the package for the receiver: {exc}") from exc
    return out


def rewrap_local_entry(entry: dict, old_identity: dict, new_identity: dict) -> str:
    """
    Re-seal one of the operator's own local vault entries from `old_identity` to `new_identity`
    during key rotation, preserving `cloud_refs` and updating `VaultLedger` atomically.
    """
    old_path = entry["ghost_map_path"]
    manifest = open_package(
        old_path,
        (old_identity or {}).get("private_key", ""),
        pq_private_b64=(old_identity or {}).get("pq_private_key", ""),
    )
    new_pub = (new_identity or {}).get("public_key", "")
    if not new_pub:
        raise VaultError("New identity is missing its public key.")
    manifest = sign_manifest(manifest, new_identity, new_pub)
    payload = json.dumps(manifest)
    pq_pub = (new_identity or {}).get("pq_public_key", "") if engine.pq_available() else ""
    new_path = os.path.join(paths.outbox_dir(), f"package_{os.urandom(5).hex()}.ansx")
    try:
        GhostMap.seal_to_file(payload, new_pub, new_path, receiver_pq_pub_b64=pq_pub)
    except (GhostMapError, OSError) as exc:
        raise VaultError(f"Could not re-seal '{entry.get('original_filename', '')}': {exc}") from exc
    if not VaultLedger.update_entry_path(entry["id"], new_path, owner=(new_identity or {}).get("operator")):
        try:
            os.remove(new_path)
        except OSError:
            pass
        raise VaultError("Could not update vault ledger entry during key rotation.")
    if old_path != new_path and os.path.exists(old_path):
        try:
            os.remove(old_path)
        except OSError:
            pass
    return new_path


def reconstruct(package_path: str, private_pem: str, out_path: str, progress: Progress = _noop,
                dispatcher: Optional[CloudDispatcher] = None, lookup: KeyLookup = known_sender_key,
                expected_sender: Optional[str] = None, pq_private_b64: str = "",
                prekey_resolver=None, prekey_consumer=None, require_signature: bool = False) -> dict:
    """
    Rebuild the original file. Returns {"original_file", "pieces", "size", "signer", "signature",
    "sender_delivery_token"}; the sender's signature is checked (see check_sender) before any piece is fetched.
    """
    progress("Opening the secure package…", 10)
    manifest = open_package(
        package_path, private_pem, pq_private_b64=pq_private_b64,
        prekey_resolver=prekey_resolver, prekey_consumer=prekey_consumer,
    )
    sender = check_sender(manifest, private_pem, lookup, expected_sender, require_signature=require_signature)
    # Only refresh presigned URLs using THIS machine's storage credentials for locally-created packages.
    if sender.get("status") == "local":
        manifest = courier.refresh_manifest_urls(manifest, dispatcher or CloudDispatcher())
    key = manifest.get("ephemeral_key", "")
    if not key:
        raise VaultError("This package does not contain a key.")

    # Only accept a piggybacked Sealed Sender delivery token from a cryptographically verified signature.
    sender_dtok = ""
    if sender.get("status") in ("verified", "unverified", "local") and manifest.get("sender_delivery_token"):
        try:
            sender_dtok = validate_delivery_token(manifest["sender_delivery_token"])
        except IdentityError:
            sender_dtok = ""

    work = os.path.join(paths.tmp_dir(), "restore_" + os.urandom(6).hex())
    try:
        progress("Collecting and checking the pieces…", 35)
        try:
            pieces = courier.fetch_shards(manifest, work)
        except courier.CourierError as exc:
            raise VaultError(str(exc)) from exc
        progress("Rebuilding your file…", 70)
        try:
            with _engine_lock:
                engine.unshatter(work, out_path, key)
        except engine.EngineError as exc:
            raise VaultError(_friendly_engine_error(exc)) from exc
        progress("Done", 100)
        return {
            "original_file": safe_filename(manifest.get("original_file", "")),
            "pieces": pieces,
            "size": os.path.getsize(out_path),
            "signer": sender["signer"],
            "signature": sender["status"],
            "sender_delivery_token": sender_dtok,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)
