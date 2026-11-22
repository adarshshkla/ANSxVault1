"""
courier.py — A.N.Sx Vault | manifest building, re-wrapping for a receiver, and shard retrieval

Manifest (JSON, lives ONLY inside an RSA+AES-GCM encrypted ghost map):
  {"version": 2, "original_file", "ephemeral_key", "shard_count": 12,
   "shard_sha256": {"1": hex, ...},
   "cloud_urls":   {"0": https-url, ...}      # 0-based shard index -> presigned URL
   "cloud_refs":   {"0": {"target","key"}}    # lets the owner re-presign
   "shard_payload": {"fragment_12.ansx": base64, ...}}   # shards carried inline
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

SHARD_NAME_RE = re.compile(r"^fragment_(1[0-2]|[1-9])\.ansx$")
K_DATA = 8
_MAX_SHARD_BYTES = 2 * 1024 ** 3


class CourierError(RuntimeError):
    pass


def _resolve_safe_shard_url(url: str) -> Optional[tuple]:
    """
    Validate a shard URL and resolve its IP once (prevents DNS-rebinding TOCTOU).
    Returns (parsed, pinned_ip) or None if unsafe.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    allow_local = os.environ.get("ANSX_ALLOW_LOCALHOST_SHARDS") == "1"
    is_loopback_name = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "http":
        if not (allow_local and is_loopback_name):
            return None
    elif parsed.scheme != "https":
        return None

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    if not infos:
        return None
    pinned_ip = None
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
        except ValueError:
            return None
        if ip.is_loopback and allow_local:
            pinned_ip = pinned_ip or str(ip)
            continue
        if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return None
        pinned_ip = pinned_ip or str(ip)
    return (parsed, pinned_ip) if pinned_ip else None


def _is_safe_shard_url(url: str) -> bool:
    return _resolve_safe_shard_url(url) is not None


def _pinned_get(url: str, parsed, pinned_ip: str):
    """Connect directly to `pinned_ip` while preserving TLS SNI, certificate hostname verification, and Host header."""
    import requests
    from requests.adapters import HTTPAdapter
    from urllib.parse import urlunparse

    host = parsed.hostname
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunparse((parsed.scheme, pinned_netloc, parsed.path, parsed.params, parsed.query, ""))

    class _PinnedTLSAdapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            if parsed.scheme == "https":
                kwargs["assert_hostname"] = host
                kwargs["server_hostname"] = host
            return super().init_poolmanager(*args, **kwargs)

    session = requests.Session()
    session.mount(f"{parsed.scheme}://", _PinnedTLSAdapter())
    return session, session.get(
        pinned_url, headers={"Host": parsed.netloc}, stream=True, timeout=(10, 60), allow_redirects=False
    )


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(original_file: str, key: str, shard_dir: str,
                   cloud_urls: dict, cloud_refs: dict) -> dict:
    """Shards that made it to cloud storage are referenced; every other shard travels inline."""
    hashes, inline = {}, {}
    present = 0
    for i in range(1, 13):
        path = os.path.join(shard_dir, f"fragment_{i}.ansx")
        if not os.path.exists(path):
            continue
        present += 1
        hashes[str(i)] = _sha256(path)
        if (i - 1) not in cloud_urls:
            with open(path, "rb") as f:
                inline[f"fragment_{i}.ansx"] = base64.b64encode(f.read()).decode()
    if present < 12:
        raise CourierError(f"Only {present}/12 shards found in {shard_dir}.")
    return {
        "version": 2, "original_file": os.path.basename(original_file), "ephemeral_key": key,
        "shard_count": 12, "shard_sha256": hashes,
        "cloud_urls": {str(k): v for k, v in cloud_urls.items()},
        "cloud_refs": {str(k): v for k, v in cloud_refs.items()},
        "shard_payload": inline,
    }


def refresh_manifest_urls(manifest: dict, dispatcher) -> dict:
    """Re-issue expiring presigned URLs (only possible if this machine holds the storage credentials)."""
    refs = manifest.get("cloud_refs") or {}
    if refs and dispatcher is not None and dispatcher.configured:
        fresh = dispatcher.refresh_urls(refs)
        manifest["cloud_urls"].update({str(k): v for k, v in fresh.items()})
    return manifest


def _download(url: str, dest: str, expected_sha: Optional[str]) -> bool:
    resolved = _resolve_safe_shard_url(url)
    if not resolved:
        logger.warning("[Fetch] Refusing unsafe or non-HTTPS shard URL.")
        return False
    parsed, pinned_ip = resolved
    h = hashlib.sha256()
    total = 0
    session = None
    try:
        session, resp = _pinned_get(url, parsed, pinned_ip)
        with resp as r:
            if 300 <= r.status_code < 400:
                logger.warning("[Fetch] Refusing HTTP redirect from shard URL.")
                return False
            r.raise_for_status()
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    total += len(chunk)
                    if total > _MAX_SHARD_BYTES:
                        raise CourierError("shard too large")
                    h.update(chunk)
                    f.write(chunk)
    except Exception as exc:
        logger.warning("[Fetch] Download failed: %s", exc)
        if os.path.exists(dest):
            try:
                os.remove(dest)
            except OSError:
                pass
        return False
    finally:
        if session is not None:
            session.close()
    if expected_sha and h.hexdigest() != expected_sha:
        logger.error("[Fetch] Hash mismatch for %s; discarding.", os.path.basename(dest))
        os.remove(dest)
        return False
    return True


def fetch_shards(manifest: dict, dest_dir: str) -> int:
    """
    Materialise the shards described by `manifest` into a FRESH `dest_dir`.
    Inline shards are validated by name (no path traversal) and hash; cloud shards are
    downloaded over HTTPS and hash-checked. Returns the number of valid shards.
    Raises CourierError if fewer than K are valid.
    """
    if os.path.isdir(dest_dir):
        shutil.rmtree(dest_dir)
    os.makedirs(dest_dir, mode=0o700)
    hashes = manifest.get("shard_sha256") or {}
    require_hashes = int(manifest.get("version", 2) or 2) >= 2
    sha_re = re.compile(r"^[0-9a-f]{64}$")
    good = set()

    for fname, b64 in (manifest.get("shard_payload") or {}).items():
        m = SHARD_NAME_RE.match(fname)
        if not m:
            raise CourierError(f"Manifest contains an illegal shard name: {fname!r}")
        if not isinstance(b64, str) or len(b64) > 256 * 1024 * 1024:
            raise CourierError(f"Inline shard {fname!r} is malformed or too large.")
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception:
            logger.error("[Fetch] Inline shard %s has invalid base64; skipped.", fname)
            continue
        idx = m.group(1)
        expected_sha = hashes.get(idx)
        if require_hashes and (not isinstance(expected_sha, str) or not sha_re.fullmatch(expected_sha)):
            logger.error("[Fetch] Missing or invalid shard_sha256 for inline shard %s; skipped.", fname)
            continue
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            logger.error("[Fetch] Inline shard %s failed its hash check; skipped.", fname)
            continue
        fd = os.open(os.path.join(dest_dir, fname), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        good.add(int(idx))

    for k, url in (manifest.get("cloud_urls") or {}).items():
        try:
            idx = int(k) + 1
        except (TypeError, ValueError):
            continue
        if idx in good or not 1 <= idx <= 12 or not isinstance(url, str):
            continue
        expected_sha = hashes.get(str(idx))
        if require_hashes and (not isinstance(expected_sha, str) or not sha_re.fullmatch(expected_sha)):
            logger.error("[Fetch] Missing or invalid shard_sha256 for cloud shard %d; skipped.", idx)
            continue
        if _download(url, os.path.join(dest_dir, f"fragment_{idx}.ansx"), expected_sha):
            good.add(idx)

    if len(good) < K_DATA:
        raise CourierError(f"Only {len(good)} valid shards could be retrieved; {K_DATA} are required.")
    return len(good)
