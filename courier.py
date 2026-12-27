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
import concurrent.futures
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
import threading
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

SHARD_NAME_RE = re.compile(r"^fragment_(1[0-2]|[1-9])\.ansx$")
K_DATA = 8
MAX_PARALLEL_DOWNLOADS = 12
_MAX_SHARD_BYTES = 2 * 1024 ** 3
_STREAM_CHUNK_BYTES = 16 * 1024


class _CancelRegistry:
    """Thread-safe registry of active HTTP responses/sessions so quorum abort closes sockets immediately."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: list = []
        self.cancelled = threading.Event()

    def register(self, session, resp) -> bool:
        with self._lock:
            if self.cancelled.is_set():
                return False
            self._items.append((session, resp))
            return True

    @staticmethod
    def _extract_socket(resp) -> Optional[socket.socket]:
        """Locate the underlying OS socket across urllib3/http.client (which detaches conn.sock into fp.raw._sock)."""
        raw = getattr(resp, "raw", None)
        if raw is None:
            return None
        fp = getattr(raw, "_fp", None)
        inner_fp = getattr(fp, "fp", None)
        io_raw = getattr(inner_fp, "raw", None)
        for cand in (
            getattr(io_raw, "_sock", None),
            getattr(getattr(raw, "_connection", None), "sock", None),
            getattr(getattr(raw, "connection", None), "sock", None),
        ):
            if cand is not None:
                return cand
        return None

    def cancel_all(self) -> None:
        self.cancelled.set()
        with self._lock:
            items = self._items
            self._items = []
        for session, resp in items:
            sock = self._extract_socket(resp)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
            try:
                resp.close()
            except Exception:
                pass
            try:
                session.close()
            except Exception:
                pass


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


def _remove_quiet(path: str) -> None:
    try:
        if os.path.lexists(path):
            os.remove(path)
    except OSError:
        pass


def _download_stream(
    url: str,
    dest: str,
    expected_sha: Optional[str],
    stop_event: Optional[threading.Event] = None,
    cancel_registry: Optional[_CancelRegistry] = None,
) -> bool:
    """
    Download a single shard over DNS-pinned HTTPS with streaming SHA-256 verification and
    cooperative mid-stream cancellation via `stop_event` / `cancel_registry`. Writes to a
    temporary `.part` file and atomically promotes to `dest` only when intact and not cancelled.
    """
    if stop_event is not None and stop_event.is_set():
        return False
    resolved = _resolve_safe_shard_url(url)
    if not resolved:
        logger.warning("[Fetch] Refusing unsafe or non-HTTPS shard URL.")
        return False
    if stop_event is not None and stop_event.is_set():
        return False
    parsed, pinned_ip = resolved
    h = hashlib.sha256()
    total = 0
    session = None
    tmp_dest = f"{dest}.part.{threading.get_ident()}"
    try:
        session, resp = _pinned_get(url, parsed, pinned_ip)
        if cancel_registry is not None and not cancel_registry.register(session, resp):
            try:
                resp.close()
            except Exception:
                pass
            return False
        with resp as r:
            if 300 <= r.status_code < 400:
                logger.warning("[Fetch] Refusing HTTP redirect from shard URL.")
                return False
            r.raise_for_status()
            if stop_event is not None and stop_event.is_set():
                return False
            fd = os.open(tmp_dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                for chunk in r.iter_content(_STREAM_CHUNK_BYTES):
                    if stop_event is not None and stop_event.is_set():
                        return False
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > _MAX_SHARD_BYTES:
                        raise CourierError("shard too large")
                    h.update(chunk)
                    f.write(chunk)
    except Exception as exc:
        if stop_event is not None and stop_event.is_set():
            return False
        logger.warning("[Fetch] Download failed: %s", exc)
        return False
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        if stop_event is not None and stop_event.is_set():
            _remove_quiet(tmp_dest)
    if stop_event is not None and stop_event.is_set():
        _remove_quiet(tmp_dest)
        return False
    if expected_sha and h.hexdigest() != expected_sha:
        logger.error("[Fetch] Hash mismatch for %s; discarding.", os.path.basename(dest))
        _remove_quiet(tmp_dest)
        return False
    try:
        os.replace(tmp_dest, dest)
    except OSError:
        _remove_quiet(tmp_dest)
        return False
    return True


def _download(url: str, dest: str, expected_sha: Optional[str]) -> bool:
    return _download_stream(url, dest, expected_sha, stop_event=None)


_DEFAULT_DOWNLOAD = _download


def fetch_shards(manifest: dict, dest_dir: str, *, quorum: Optional[int] = None) -> int:
    """
    Materialise shards described by `manifest` into a FRESH `dest_dir` using parallel
    Byzantine Quorum Racing:
      - Inline shards are validated first by name (no path traversal) and SHA-256.
      - Remaining cloud shards are raced concurrently over DNS-pinned HTTPS.
      - Any corrupted/tampered shard (SHA-256 mismatch) or failing/slow server is discarded
        seamlessly while healthy shards keep racing.
      - The instant `quorum` valid shards (default `K_DATA = 8`) are collected, remaining
        in-flight downloads are signalled to cancel and we return immediately without
        waiting for slow tail servers.
    Raises CourierError if fewer than `K_DATA` valid shards are retrieved.
    """
    target_quorum = K_DATA if quorum is None else max(K_DATA, min(12, int(quorum)))
    if os.path.isdir(dest_dir):
        shutil.rmtree(dest_dir)
    os.makedirs(dest_dir, mode=0o700)
    hashes = manifest.get("shard_sha256") or {}
    require_hashes = int(manifest.get("version", 2) or 2) >= 2
    sha_re = re.compile(r"^[0-9a-f]{64}$")
    good: set[int] = set()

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
        fd = os.open(os.path.join(dest_dir, fname), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        good.add(int(idx))

    if len(good) >= target_quorum:
        return len(good)

    tasks: list[tuple[int, str, Optional[str]]] = []
    seen_idx = set(good)
    for k, url in (manifest.get("cloud_urls") or {}).items():
        try:
            idx = int(k) + 1
        except (TypeError, ValueError):
            continue
        if idx in seen_idx or not 1 <= idx <= 12 or not isinstance(url, str):
            continue
        expected_sha = hashes.get(str(idx))
        if require_hashes and (not isinstance(expected_sha, str) or not sha_re.fullmatch(expected_sha)):
            logger.error("[Fetch] Missing or invalid shard_sha256 for cloud shard %d; skipped.", idx)
            continue
        seen_idx.add(idx)
        tasks.append((idx, url, expected_sha))

    if tasks:
        cancel_registry = _CancelRegistry()
        stop_event = cancel_registry.cancelled
        use_stream = _download is _DEFAULT_DOWNLOAD

        def _worker(idx: int, url: str, expected_sha: Optional[str]) -> tuple[int, bool]:
            dest = os.path.join(dest_dir, f"fragment_{idx}.ansx")
            if use_stream:
                ok = _download_stream(url, dest, expected_sha, stop_event=stop_event, cancel_registry=cancel_registry)
            else:
                ok = False if stop_event.is_set() else _download(url, dest, expected_sha)
            return idx, bool(ok)

        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(tasks), MAX_PARALLEL_DOWNLOADS),
            thread_name_prefix="ansx-quorum",
        )
        futures: dict[concurrent.futures.Future, int] = {}
        try:
            for idx, url, expected_sha in tasks:
                fut = pool.submit(_worker, idx, url, expected_sha)
                futures[fut] = idx
            for fut in concurrent.futures.as_completed(futures):
                try:
                    idx, ok = fut.result()
                except Exception as exc:
                    logger.warning("[Fetch] Shard worker error for fragment_%d: %s", futures[fut], exc)
                    continue
                if ok:
                    good.add(idx)
                    if len(good) >= target_quorum:
                        # Early-cancel remaining slow/tail downloads and close active sockets immediately.
                        cancel_registry.cancel_all()
                        for pending in futures:
                            if not pending.done():
                                pending.cancel()
                        break
        finally:
            cancel_registry.cancel_all()
            pool.shutdown(wait=False, cancel_futures=True)
            try:
                for entry in os.listdir(dest_dir):
                    if ".part." in entry:
                        _remove_quiet(os.path.join(dest_dir, entry))
            except OSError:
                pass

    if len(good) < K_DATA:
        raise CourierError(f"Only {len(good)} valid shards could be retrieved; {K_DATA} are required.")
    return len(good)
