"""
tests/test_quorum_racing.py — Real loopback HTTP tests for Byzantine Quorum Racing (8-of-12 + early-cancel).

Every test runs real HTTP shard servers on 127.0.0.1 with ANSX_ALLOW_LOCALHOST_SHARDS=1 and
verifies reconstruction byte-for-byte with the native AES-256-GCM + RS(12,8) engine.
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import courier
import engine


def _make_shards(tmp_path, size: int = 32_768):
    src = tmp_path / "payload.bin"
    raw = os.urandom(size)
    src.write_bytes(raw)
    shard_dir = tmp_path / "shards"
    key = os.urandom(32).hex()
    engine.shatter(str(src), key, out_dir=str(shard_dir))
    shard_bytes = {}
    shard_sha = {}
    for i in range(1, 13):
        data = (shard_dir / f"fragment_{i}.ansx").read_bytes()
        shard_bytes[i] = data
        shard_sha[str(i)] = hashlib.sha256(data).hexdigest()
    return raw, key, shard_dir, shard_bytes, shard_sha


def _start_shard_server(shard_bytes: dict[int, bytes], behaviors: dict[int, dict]):
    """
    Start a multi-threaded HTTP server serving `/fragment_{i}.ansx`.
    `behaviors[i]` may specify:
      - delay: float seconds before responding
      - status: HTTP status code (default 200)
      - tamper: bool (flip 1 byte)
      - trickle: bool (stream slowly in small chunks to test mid-stream cancellation)
      - on_request: callable(idx)
    """
    hits: dict[int, int] = {}
    hits_lock = threading.Lock()
    stop_all = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def do_GET(self):  # noqa: N802
            name = self.path.lstrip("/")
            if not name.startswith("fragment_") or not name.endswith(".ansx"):
                self.send_response(404)
                self.end_headers()
                return
            idx = int(name[len("fragment_"):-len(".ansx")])
            with hits_lock:
                hits[idx] = hits.get(idx, 0) + 1
            cfg = behaviors.get(idx, {})
            if cfg.get("on_request"):
                cfg["on_request"](idx)
            delay = float(cfg.get("delay", 0.0))
            if delay > 0:
                stop_all.wait(timeout=delay)
            status = int(cfg.get("status", 200))
            if status != 200:
                self.send_response(status)
                self.end_headers()
                return
            data = bytearray(shard_bytes[idx])
            if cfg.get("tamper"):
                data[len(data) // 2] ^= 0xFF
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            try:
                if cfg.get("trickle"):
                    # Trickle bytes slowly so quorum early-cancel aborts mid-stream.
                    step = max(1, len(data) // 20)
                    for off in range(0, len(data), step):
                        if stop_all.is_set():
                            return
                        self.wfile.write(data[off:off + step])
                        self.wfile.flush()
                        stop_all.wait(timeout=0.15)
                else:
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    def close():
        stop_all.set()
        srv.shutdown()
        srv.server_close()

    base = f"http://127.0.0.1:{port}"
    return base, hits, close


def _manifest(base: str, shard_sha: dict[str, str], key: str) -> dict:
    return {
        "version": 2,
        "original_file": "payload.bin",
        "ephemeral_key": key,
        "shard_count": 12,
        "shard_sha256": shard_sha,
        "cloud_urls": {str(i): f"{base}/fragment_{i + 1}.ansx" for i in range(12)},
        "cloud_refs": {},
        "shard_payload": {},
    }


def test_quorum_racing_early_cancels_slow_tail_servers(tmp_path, monkeypatch):
    monkeypatch.setenv("ANSX_ALLOW_LOCALHOST_SHARDS", "1")
    raw, key, _sd, shard_bytes, shard_sha = _make_shards(tmp_path)

    # Shards 9..12 stall for 4 seconds; shards 1..8 respond immediately.
    behaviors = {i: {"delay": 4.0} for i in (9, 10, 11, 12)}
    base, _hits, close = _start_shard_server(shard_bytes, behaviors)
    try:
        dl = tmp_path / "dl"
        t0 = time.monotonic()
        got = courier.fetch_shards(_manifest(base, shard_sha, key), str(dl))
        elapsed = time.monotonic() - t0
        assert got == courier.K_DATA
        assert elapsed < 1.5, f"expected early-cancel well under 4s tail, took {elapsed:.2f}s"
        # No partial temp files left behind; rebuild matches original byte-for-byte.
        assert not [p for p in os.listdir(dl) if ".part." in p]
        out = tmp_path / "rebuilt.bin"
        engine.unshatter(str(dl), str(out), key)
        assert out.read_bytes() == raw
    finally:
        close()


def test_byzantine_tamper_and_dead_node_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("ANSX_ALLOW_LOCALHOST_SHARDS", "1")
    raw, key, _sd, shard_bytes, shard_sha = _make_shards(tmp_path)

    # 3 fast Byzantine nodes flip bytes; 1 node returns HTTP 500; remaining 8 are valid.
    behaviors = {
        1: {"tamper": True},
        2: {"tamper": True},
        3: {"tamper": True},
        4: {"status": 500},
        **{i: {"delay": 0.05} for i in range(5, 13)},
    }
    base, _hits, close = _start_shard_server(shard_bytes, behaviors)
    try:
        dl = tmp_path / "dl"
        got = courier.fetch_shards(_manifest(base, shard_sha, key), str(dl))
        assert got == courier.K_DATA
        # Tampered/dead fragments must never land in dest_dir.
        files = sorted(os.listdir(dl))
        assert files == sorted(f"fragment_{i}.ansx" for i in range(5, 13))
        out = tmp_path / "rebuilt.bin"
        engine.unshatter(str(dl), str(out), key)
        assert out.read_bytes() == raw
    finally:
        close()


def test_mid_stream_trickle_abort_leaves_no_part_files(tmp_path, monkeypatch):
    monkeypatch.setenv("ANSX_ALLOW_LOCALHOST_SHARDS", "1")
    raw, key, _sd, shard_bytes, shard_sha = _make_shards(tmp_path)

    # Shards 9..12 trickle slowly (~3s total); shards 1..8 finish immediately.
    behaviors = {i: {"trickle": True} for i in (9, 10, 11, 12)}
    base, _hits, close = _start_shard_server(shard_bytes, behaviors)
    try:
        dl = tmp_path / "dl"
        t0 = time.monotonic()
        got = courier.fetch_shards(_manifest(base, shard_sha, key), str(dl))
        elapsed = time.monotonic() - t0
        assert got == courier.K_DATA
        assert elapsed < 1.5, f"expected mid-stream cancel, took {elapsed:.2f}s"
        out = tmp_path / "rebuilt.bin"
        engine.unshatter(str(dl), str(out), key)
        assert out.read_bytes() == raw
        time.sleep(0.25)
        assert not [p for p in os.listdir(dl) if ".part." in p]
    finally:
        close()


def test_quorum_raises_when_more_than_four_shards_are_bad(tmp_path, monkeypatch):
    monkeypatch.setenv("ANSX_ALLOW_LOCALHOST_SHARDS", "1")
    _raw, key, _sd, shard_bytes, shard_sha = _make_shards(tmp_path)

    behaviors = {
        1: {"tamper": True},
        2: {"tamper": True},
        3: {"tamper": True},
        4: {"status": 500},
        5: {"status": 503},
    }
    base, _hits, close = _start_shard_server(shard_bytes, behaviors)
    try:
        with pytest.raises(courier.CourierError, match="Only 7 valid shards"):
            courier.fetch_shards(_manifest(base, shard_sha, key), str(tmp_path / "dl"))
    finally:
        close()


def test_inline_quorum_short_circuits_cloud_requests(tmp_path, monkeypatch):
    monkeypatch.setenv("ANSX_ALLOW_LOCALHOST_SHARDS", "1")
    raw, key, shard_dir, shard_bytes, shard_sha = _make_shards(tmp_path)
    base, hits, close = _start_shard_server(shard_bytes, {})
    try:
        m = courier.build_manifest(
            str(tmp_path / "payload.bin"),
            key,
            str(shard_dir),
            {i: f"{base}/fragment_{i + 1}.ansx" for i in range(8, 12)},  # 4 cloud, 8 inline
            {},
        )
        dl = tmp_path / "dl"
        assert courier.fetch_shards(m, str(dl)) == courier.K_DATA
        assert hits == {}, f"expected zero cloud hits when 8 inline shards satisfy quorum, got {hits}"
        out = tmp_path / "rebuilt.bin"
        engine.unshatter(str(dl), str(out), key)
        assert out.read_bytes() == raw
    finally:
        close()
