# ANSxVault — IEEE Experiment Harness

This directory contains the measurement harness used for the
**"Experimental Setup and Results"** section of the IEEE paper.

## Quick start

```bash
# 1. Make sure the native engine is built
python build_engine.py

# 2. Run ALL experiments (Parts 0-4)
python experiments/run_experiments.py

# 3. Generate the Markdown report + LaTeX table fragments
python experiments/generate_report.py
```

Add `--reps N` to change the number of timing repetitions (default 5).  
Add `--skip-100mb` to skip the largest payload (saves ~2 min).

## Files

| File | Purpose |
|------|---------|
| `capture_environment.py` | Part 0 — captures OS/CPU/RAM/Python/compiler/OpenSSL/zlib into `environment.json` |
| `run_experiments.py`     | Parts 1-4 — correctness, timing, storage overhead, GhostMap timing |
| `generate_report.py`     | Reads JSON results → `report_summary.md` + `tables.tex` |
| `environment.json`       | (generated) Environment snapshot |
| `results_correctness.json` | (generated) Part 1 results |
| `results_timing.json`    | (generated) Part 2 results |
| `results_storage.json`   | (generated) Part 3 results |
| `results_ghostmap.json`  | (generated) Part 4 results |
| `report_summary.md`      | (generated) Human-readable Markdown report |
| `tables.tex`             | (generated) LaTeX table fragments |
| `scratch/`               | (generated, auto-cleaned) Temp files used during experiments |

## What is measured

### Part 1 — Functional Correctness
- Round-trip (shatter → unshatter) at 1 KB, 64 KB, 1 MB, 10 MB, 100 MB
- Wrong-key rejection (expects `EngineError` code -11)
- Erasure tolerance: delete 1, 2, 4, 5 shards (first 4 must recover, 5th must fail)
- Corruption tolerance: flip bytes in 1, 4, 5 shards

### Part 2 — Performance Timings
- Wall-clock + process CPU time for `shatter` and `unshatter` at each file size
- Statistics: mean, median, min, max, std dev, throughput (MB/s)

### Part 3 — Storage Overhead
- Original file bytes vs. sum of all 12 shard bytes
- Overhead ratio, per-shard breakdown, mean/min/max shard size
- Annotated with fixed-cost components (52-byte header, 16-byte GCM tag, 12-byte nonce)

### Part 4 — GhostMap Embed/Extract
- Carrier image generation time (one-off)
- `hide_payload_in_image` wall-clock timing (RSA-OAEP wrap + AES-256-GCM + LSB embed)
- `extract_payload_from_image` wall-clock timing (LSB extract + RSA-OAEP unwrap + AES-256-GCM decrypt)
- Image byte overhead (carrier PNG vs. ghost-map PNG)

## Constraints

- **Production pipeline is NOT modified.** `shatter_engine.cpp`, `vault_service.py`,
  `courier.py`, `ghost_map.py`, `cloud_dispatcher.py`, `relay_client.py`, and
  `relay/server.py` are called only via their public APIs.
- No network I/O — all shard storage is local, all cloud dispatcher calls are bypassed.
- All temp files live under `experiments/scratch/` and are cleaned before each run.
