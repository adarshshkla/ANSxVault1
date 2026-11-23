#!/usr/bin/env python3
"""
experiments/run_experiments.py
ANSxVault IEEE-paper experiment harness — Parts 1-4.

Part 1  Functional correctness  : shatter → unshatter round-trip at 5 file sizes,
                                   with deliberate shard corruption/deletion tests.
Part 2  Shatter/Unshatter timing: wall-clock + CPU-time for each file size,
                                   TIMINGS_REPS repetitions each.
Part 3  Storage overhead        : raw vs. sharded byte counts, per-shard breakdown,
                                   GhostMap carrier image overhead.
Part 4  GhostMap embed/extract  : timing for ghost-map operations.

Nothing here touches the network or any real cloud target.
All new files are written under experiments/scratch/ (auto-cleaned between runs).

Usage:
    python experiments/run_experiments.py [--reps N]

Results are written to:
    experiments/results_correctness.json
    experiments/results_timing.json
    experiments/results_storage.json
    experiments/results_ghostmap.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import shutil
import ssl
import sys
import tempfile
import time
import traceback

# ---------------------------------------------------------------------------
# Make root importable (experiments/ lives one level below the project root)
# ---------------------------------------------------------------------------
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

EXP_DIR   = os.path.dirname(os.path.abspath(__file__))
SCRATCH   = os.path.join(EXP_DIR, "scratch")

# ---------------------------------------------------------------------------
# Constants / tunables
# ---------------------------------------------------------------------------
# File sizes to test (bytes)
TEST_SIZES = {
    "1KB":   1 * 1024,
    "64KB":  64 * 1024,
    "1MB":   1 * 1024 ** 2,
    "10MB":  10 * 1024 ** 2,
    "100MB": 100 * 1024 ** 2,
}
DEFAULT_REPS  = 5       # timing repetitions per size
K_DATA        = 8       # minimum shards needed for reconstruction
N_SHARDS      = 12      # total shards produced
SHARD_NAMES   = [f"fragment_{i}.ansx" for i in range(1, N_SHARDS + 1)]
TEST_KEY      = "ieee_experiment_test_key_2024"
TEST_2F       = ""      # empty second factor
RSA_BITS      = 2048


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_payload(size: int, seed: int = 0) -> bytes:
    """Deterministic pseudo-random bytes of a given length."""
    rng = random.Random(seed)
    block = 65536
    out = bytearray()
    while len(out) < size:
        out += bytes([rng.randint(0, 255) for _ in range(min(block, size - len(out)))])
    return bytes(out)


def _tmp_dir(tag: str) -> str:
    d = os.path.join(SCRATCH, tag)
    os.makedirs(d, exist_ok=True)
    return d


def _clean_scratch():
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)


def _write_payload(tag: str, size: int) -> str:
    """Write a deterministic test file; return its path."""
    path = os.path.join(SCRATCH, f"input_{tag}.bin")
    with open(path, "wb") as f:
        f.write(_make_payload(size))
    return path


def _measure(fn) -> tuple[float, float, object]:
    """Wall-clock (s) and process CPU (s) for fn(); returns (wall, cpu, result)."""
    t0_wall = time.perf_counter()
    t0_cpu  = time.process_time()
    result  = fn()
    cpu     = time.process_time()  - t0_cpu
    wall    = time.perf_counter() - t0_wall
    return wall, cpu, result


def _shard_sizes(shard_dir: str) -> dict[str, int]:
    out = {}
    for name in SHARD_NAMES:
        p = os.path.join(shard_dir, name)
        if os.path.exists(p):
            out[name] = os.path.getsize(p)
    return out


# ---------------------------------------------------------------------------
# Engine import guard
# ---------------------------------------------------------------------------
try:
    import engine
    if not engine.available():
        print("[FATAL] shatter.dll is not available. Run: python build_engine.py", file=sys.stderr)
        sys.exit(1)
except ImportError as exc:
    print(f"[FATAL] Could not import engine.py: {exc}", file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------------------
# GhostMap RSA key pair (generated once per run)
# ---------------------------------------------------------------------------
def _gen_rsa_pair() -> tuple[str, str]:
    """Return (private_pem, public_pem) as strings."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    priv = rsa.generate_private_key(
        public_exponent=65537, key_size=RSA_BITS, backend=default_backend()
    )
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ).decode()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return priv_pem, pub_pem


# ---------------------------------------------------------------------------
# PART 1 — Functional correctness
# ---------------------------------------------------------------------------

def _correctness_round_trip(label: str, size: int) -> dict:
    tag     = f"p1_{label}"
    in_path = _write_payload(tag, size)
    shd_dir = _tmp_dir(f"{tag}_shards")
    out_path = os.path.join(SCRATCH, f"recovered_{tag}.bin")
    original_hash = _sha256_file(in_path)

    try:
        engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir)
        shard_count = len([n for n in os.listdir(shd_dir) if n.endswith(".ansx")])
        engine.unshatter(shd_dir, out_path, TEST_KEY, TEST_2F)
        recovered_hash = _sha256_file(out_path)
        return {
            "pass": recovered_hash == original_hash,
            "original_hash":  original_hash,
            "recovered_hash": recovered_hash,
            "shards_produced": shard_count,
            "error": None,
        }
    except Exception as exc:
        return {"pass": False, "error": str(exc), "shards_produced": 0}
    finally:
        shutil.rmtree(shd_dir, ignore_errors=True)
        for p in (in_path, out_path):
            try: os.remove(p)
            except OSError: pass


def _correctness_wrong_key(label: str, size: int) -> dict:
    tag     = f"p1wk_{label}"
    in_path = _write_payload(tag, size)
    shd_dir = _tmp_dir(f"{tag}_shards")
    out_path = os.path.join(SCRATCH, f"wrong_{tag}.bin")
    try:
        engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir)
        engine.unshatter(shd_dir, out_path, "WRONG_KEY", TEST_2F)
        # If we get here without exception the authentication failed to catch corruption
        return {"pass": False, "note": "unshatter succeeded with wrong key — AUTH BYPASS", "error": None}
    except engine.EngineError as exc:
        # Expected: -11 = authentication failed
        return {"pass": exc.code == -11, "note": f"EngineError code={exc.code}", "error": str(exc)}
    except Exception as exc:
        return {"pass": False, "note": "unexpected exception", "error": str(exc)}
    finally:
        shutil.rmtree(shd_dir, ignore_errors=True)
        for p in (in_path, out_path):
            try: os.remove(p)
            except OSError: pass


def _correctness_erasure(label: str, size: int, delete_count: int) -> dict:
    """Delete `delete_count` shards and verify reconstruction still works (needs <= N-K=4)."""
    tag     = f"p1er_{label}_d{delete_count}"
    in_path = _write_payload(tag, size)
    shd_dir = _tmp_dir(f"{tag}_shards")
    out_path = os.path.join(SCRATCH, f"era_{tag}.bin")
    original_hash = _sha256_file(in_path)
    try:
        engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir)
        # Delete first `delete_count` shards
        deleted = []
        for name in SHARD_NAMES[:delete_count]:
            p = os.path.join(shd_dir, name)
            if os.path.exists(p):
                os.remove(p)
                deleted.append(name)
        engine.unshatter(shd_dir, out_path, TEST_KEY, TEST_2F)
        recovered_hash = _sha256_file(out_path)
        should_pass = delete_count <= (N_SHARDS - K_DATA)
        return {
            "pass": (recovered_hash == original_hash) == should_pass,
            "recovered": recovered_hash == original_hash,
            "deleted": deleted,
            "should_recover": should_pass,
            "error": None,
        }
    except engine.EngineError as exc:
        should_pass = delete_count <= (N_SHARDS - K_DATA)
        # Reconstruction should fail only when delete_count > tolerance
        return {
            "pass": not should_pass,
            "recovered": False,
            "deleted_count": delete_count,
            "should_recover": should_pass,
            "error": str(exc),
        }
    except Exception as exc:
        return {"pass": False, "error": str(exc)}
    finally:
        shutil.rmtree(shd_dir, ignore_errors=True)
        for p in (in_path, out_path):
            try: os.remove(p)
            except OSError: pass


def _correctness_corruption(label: str, size: int, corrupt_count: int) -> dict:
    """Flip bytes in `corrupt_count` shards (within CRC-protected data region)."""
    tag     = f"p1cr_{label}_c{corrupt_count}"
    in_path = _write_payload(tag, size)
    shd_dir = _tmp_dir(f"{tag}_shards")
    out_path = os.path.join(SCRATCH, f"cor_{tag}.bin")
    original_hash = _sha256_file(in_path)
    try:
        engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir)
        corrupted = []
        for name in SHARD_NAMES[:corrupt_count]:
            p = os.path.join(shd_dir, name)
            if os.path.exists(p):
                with open(p, "r+b") as f:
                    f.seek(60)  # past the 52-byte header
                    b = f.read(4)
                    if b:
                        f.seek(60)
                        f.write(bytes(x ^ 0xFF for x in b))
                        corrupted.append(name)
        engine.unshatter(shd_dir, out_path, TEST_KEY, TEST_2F)
        recovered_hash = _sha256_file(out_path)
        # RS code can correct up to 4 corrupted shards (erasure tolerance)
        should_pass = corrupt_count <= (N_SHARDS - K_DATA)
        return {
            "pass": (recovered_hash == original_hash) == should_pass,
            "recovered": recovered_hash == original_hash,
            "corrupted": corrupted,
            "should_recover": should_pass,
            "error": None,
        }
    except engine.EngineError as exc:
        should_pass = corrupt_count <= (N_SHARDS - K_DATA)
        return {
            "pass": not should_pass,
            "recovered": False,
            "corrupted_count": corrupt_count,
            "should_recover": should_pass,
            "error": str(exc),
        }
    except Exception as exc:
        return {"pass": False, "error": str(exc)}
    finally:
        shutil.rmtree(shd_dir, ignore_errors=True)
        for p in (in_path, out_path):
            try: os.remove(p)
            except OSError: pass


def run_part1() -> dict:
    print("\n=== PART 1: Functional Correctness ===")
    results = {"timestamp": _ts(), "tests": {}}

    for label, size in TEST_SIZES.items():
        print(f"  [1a] Round-trip {label}...", end=" ", flush=True)
        r = _correctness_round_trip(label, size)
        results["tests"][f"round_trip_{label}"] = r
        print("PASS" if r["pass"] else f"FAIL ({r.get('error')})")

    # Wrong-key only on small/medium (fast)
    for label in ("1KB", "1MB"):
        size = TEST_SIZES[label]
        print(f"  [1b] Wrong-key {label}...", end=" ", flush=True)
        r = _correctness_wrong_key(label, size)
        results["tests"][f"wrong_key_{label}"] = r
        print("PASS" if r["pass"] else f"FAIL ({r.get('error')})")

    # Erasure tolerance: delete 1, 2, 4 (within tolerance) and 5 (beyond tolerance)
    for del_count in (1, 2, 4, 5):
        label = "1MB"
        size  = TEST_SIZES[label]
        print(f"  [1c] Erasure delete={del_count} ({label})...", end=" ", flush=True)
        r = _correctness_erasure(label, size, del_count)
        results["tests"][f"erasure_d{del_count}_{label}"] = r
        print("PASS" if r["pass"] else f"FAIL ({r.get('error')})")

    # Corruption tolerance: corrupt 1, 4, 5 shards
    for cor_count in (1, 4, 5):
        label = "1MB"
        size  = TEST_SIZES[label]
        print(f"  [1d] Corruption corrupt={cor_count} ({label})...", end=" ", flush=True)
        r = _correctness_corruption(label, size, cor_count)
        results["tests"][f"corruption_c{cor_count}_{label}"] = r
        print("PASS" if r["pass"] else f"FAIL ({r.get('error')})")

    total = len(results["tests"])
    passed = sum(1 for v in results["tests"].values() if v.get("pass"))
    results["summary"] = {"total": total, "passed": passed, "failed": total - passed}
    print(f"  Correctness: {passed}/{total} passed")
    return results


# ---------------------------------------------------------------------------
# PART 2 — Performance Timings
# ---------------------------------------------------------------------------

def _time_shatter(in_path: str, shd_dir: str) -> tuple[float, float]:
    os.makedirs(shd_dir, exist_ok=True)
    w, c, _ = _measure(lambda: engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir))
    return w, c


def _time_unshatter(shd_dir: str, out_path: str) -> tuple[float, float]:
    w, c, _ = _measure(lambda: engine.unshatter(shd_dir, out_path, TEST_KEY, TEST_2F))
    return w, c


def run_part2(reps: int = DEFAULT_REPS) -> dict:
    print(f"\n=== PART 2: Performance Timings ({reps} reps each) ===")
    results = {"timestamp": _ts(), "reps": reps, "sizes": {}}

    for label, size in TEST_SIZES.items():
        print(f"  [{label}]", end="", flush=True)
        shatter_wall   = []
        shatter_cpu    = []
        unshatter_wall = []
        unshatter_cpu  = []
        end_to_end_wall = []

        for rep in range(reps):
            print(f" {rep+1}", end="", flush=True)
            in_path  = _write_payload(f"p2_{label}_{rep}", size)
            shd_dir  = _tmp_dir(f"p2_{label}_{rep}_shards")
            out_path = os.path.join(SCRATCH, f"p2_out_{label}_{rep}.bin")
            try:
                e2e_start = time.perf_counter()

                sw, sc = _time_shatter(in_path, shd_dir)
                shatter_wall.append(sw)
                shatter_cpu.append(sc)

                uw, uc = _time_unshatter(shd_dir, out_path)
                unshatter_wall.append(uw)
                unshatter_cpu.append(uc)

                end_to_end_wall.append(time.perf_counter() - e2e_start)
            except Exception as exc:
                print(f"\n    ERROR rep {rep}: {exc}")
            finally:
                shutil.rmtree(shd_dir, ignore_errors=True)
                for p in (in_path, out_path):
                    try: os.remove(p)
                    except OSError: pass

        def _stats(vals: list) -> dict:
            if not vals:
                return {}
            vals = sorted(vals)
            n = len(vals)
            mean = sum(vals) / n
            variance = sum((v - mean) ** 2 for v in vals) / n
            return {
                "mean_s":   round(mean, 6),
                "min_s":    round(vals[0], 6),
                "max_s":    round(vals[-1], 6),
                "median_s": round(vals[n // 2], 6),
                "stddev_s": round(variance ** 0.5, 6),
                "samples":  vals,
            }

        throughput_shatter = []
        throughput_unshatter = []
        for w in shatter_wall:
            if w > 0:
                throughput_shatter.append(size / w / 1e6)
        for w in unshatter_wall:
            if w > 0:
                throughput_unshatter.append(size / w / 1e6)

        results["sizes"][label] = {
            "file_size_bytes": size,
            "shatter": {
                "wall": _stats(shatter_wall),
                "cpu":  _stats(shatter_cpu),
                "throughput_MB_s": _stats(throughput_shatter),
            },
            "unshatter": {
                "wall": _stats(unshatter_wall),
                "cpu":  _stats(unshatter_cpu),
                "throughput_MB_s": _stats(throughput_unshatter),
            },
            "end_to_end_wall": _stats(end_to_end_wall),
        }
        print()

    return results


# ---------------------------------------------------------------------------
# PART 3 — Storage overhead
# ---------------------------------------------------------------------------

def run_part3() -> dict:
    print("\n=== PART 3: Storage Overhead ===")
    results = {"timestamp": _ts(), "sizes": {}}

    for label, size in TEST_SIZES.items():
        print(f"  [{label}]...", end=" ", flush=True)
        tag     = f"p3_{label}"
        in_path = _write_payload(tag, size)
        shd_dir = _tmp_dir(f"{tag}_shards")
        try:
            engine.shatter(in_path, TEST_KEY, TEST_2F, shd_dir)
            per_shard = _shard_sizes(shd_dir)
            total_shard = sum(per_shard.values())
            overhead_ratio = total_shard / size if size > 0 else 0
            overhead_pct   = (total_shard - size) / size * 100 if size > 0 else 0

            results["sizes"][label] = {
                "original_bytes":      size,
                "total_shard_bytes":   total_shard,
                "shard_count":         len(per_shard),
                "overhead_ratio":      round(overhead_ratio, 4),
                "overhead_percent":    round(overhead_pct, 2),
                "per_shard_bytes":     per_shard,
                "mean_shard_bytes":    round(total_shard / len(per_shard), 1) if per_shard else 0,
                "min_shard_bytes":     min(per_shard.values()) if per_shard else 0,
                "max_shard_bytes":     max(per_shard.values()) if per_shard else 0,
                "header_size_bytes":   52,
                "aes_gcm_tag_bytes":   16,
                "nonce_bytes":         12,
                "rs_parity_shards":    N_SHARDS - K_DATA,
            }
            print(f"ratio={overhead_ratio:.3f}x  +{overhead_pct:.1f}%")
        except Exception as exc:
            results["sizes"][label] = {"error": str(exc)}
            print(f"ERROR: {exc}")
        finally:
            shutil.rmtree(shd_dir, ignore_errors=True)
            try: os.remove(in_path)
            except OSError: pass

    return results


# ---------------------------------------------------------------------------
# PART 4 — GhostMap timing
# ---------------------------------------------------------------------------

def run_part4(reps: int = DEFAULT_REPS) -> dict:
    print(f"\n=== PART 4: GhostMap Embed/Extract Timing ({reps} reps) ===")

    try:
        from ghost_map import GhostMap
    except ImportError as exc:
        return {"error": f"Cannot import ghost_map: {exc}"}

    priv_pem, pub_pem = _gen_rsa_pair()
    results = {"timestamp": _ts(), "rsa_bits": RSA_BITS, "reps": reps, "sizes": {}}

    # Payloads of different sizes embedded into GhostMap
    gm_payloads = {
        "tiny_manifest":   json.dumps({"key": "x" * 32, "shards": 12}),
        "medium_manifest": json.dumps({"key": "y" * 32, "shards": 12,
                                       "cloud_urls": {str(i): "https://example.com/" + "a" * 100 for i in range(12)},
                                       "shard_sha256": {str(i): "a" * 64 for i in range(1, 13)}}),
    }

    for payload_label, payload_str in gm_payloads.items():
        embed_wall   = []
        extract_wall = []

        payload_bytes = len(payload_str.encode())
        carrier_side  = GhostMap.required_side(payload_bytes + 700)
        carrier_path  = os.path.join(SCRATCH, f"gm_carrier_{payload_label}.png")
        ghost_path    = os.path.join(SCRATCH, f"gm_out_{payload_label}.png")

        print(f"  [{payload_label}]  carrier={carrier_side}×{carrier_side}px  payload={payload_bytes}B", end="", flush=True)

        # Make one carrier (reused across reps for embed; extract reuses ghost each time)
        GhostMap.make_carrier(carrier_path, payload_bytes)

        for rep in range(reps):
            print(f" {rep+1}", end="", flush=True)
            try:
                # Embed
                w, _, _ = _measure(lambda: GhostMap.hide_payload_in_image(
                    payload_str, pub_pem, carrier_path, ghost_path))
                embed_wall.append(w)

                # Extract
                w, _, _ = _measure(lambda: GhostMap.extract_payload_from_image(
                    priv_pem, ghost_path))
                extract_wall.append(w)
            except Exception as exc:
                print(f"\n    ERROR rep {rep}: {exc}")

        def _st(vals):
            if not vals: return {}
            vals = sorted(vals)
            n = len(vals)
            mean = sum(vals) / n
            return {
                "mean_s":   round(mean, 6),
                "min_s":    round(vals[0], 6),
                "max_s":    round(vals[-1], 6),
                "median_s": round(vals[n // 2], 6),
                "stddev_s": round(((sum((v - mean) ** 2 for v in vals) / n) ** 0.5), 6),
            }

        # Image size overhead
        carrier_bytes = os.path.getsize(carrier_path) if os.path.exists(carrier_path) else 0
        ghost_bytes   = os.path.getsize(ghost_path)   if os.path.exists(ghost_path)   else 0

        results["sizes"][payload_label] = {
            "payload_bytes":      payload_bytes,
            "carrier_pixels":     carrier_side * carrier_side,
            "carrier_image_bytes": carrier_bytes,
            "ghost_image_bytes":  ghost_bytes,
            "image_overhead_bytes": ghost_bytes - carrier_bytes,
            "embed":   _st(embed_wall),
            "extract": _st(extract_wall),
        }
        print()

        for p in (carrier_path, ghost_path):
            try: os.remove(p)
            except OSError: pass

    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _write(fname: str, data: dict) -> None:
    path = os.path.join(EXP_DIR, fname)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"  -> {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="ANSxVault IEEE experiment harness")
    parser.add_argument("--reps", type=int, default=DEFAULT_REPS,
                        help=f"Timing repetitions per size (default {DEFAULT_REPS})")
    parser.add_argument("--skip-100mb", action="store_true",
                        help="Skip the 100 MB test (saves ~2 minutes)")
    args = parser.parse_args()

    sizes = dict(TEST_SIZES)
    if args.skip_100mb:
        sizes.pop("100MB", None)
        # Monkey-patch so all parts share the same set
        import experiments.run_experiments as _self  # noqa: F401
        _self.TEST_SIZES = sizes  # type: ignore[attr-defined]

    _clean_scratch()

    print("ANSxVault — IEEE Experiment Harness")
    print(f"Engine available: {engine.available()}")
    print(f"Sizes: {list(sizes.keys())}")
    print(f"Reps:  {args.reps}")

    # ── Part 1: Correctness (written immediately so report can show partial data) ──
    results_p1 = run_part1()
    _write("results_correctness.json", results_p1)

    # ── Part 2: Timing ────────────────────────────────────────────────────────────
    results_p2 = run_part2(args.reps)
    _write("results_timing.json", results_p2)

    # ── Part 3: Storage overhead ──────────────────────────────────────────────────
    results_p3 = run_part3()
    _write("results_storage.json", results_p3)

    # ── Part 4: GhostMap timing ───────────────────────────────────────────────────
    results_p4 = run_part4(args.reps)
    _write("results_ghostmap.json", results_p4)

    # Also run the environment capture
    try:
        import experiments.capture_environment as ce
        ce.main()
    except Exception:
        pass

    print("\nDone. Results in experiments/")
    # Print summary
    p1s = results_p1["summary"]
    print(f"  Correctness: {p1s['passed']}/{p1s['total']} passed")
    all_passed = p1s["failed"] == 0
    if not all_passed:
        print("  FAILED TESTS:")
        for k, v in results_p1["tests"].items():
            if not v.get("pass"):
                print(f"    {k}: {v.get('error')}")


if __name__ == "__main__":
    main()
