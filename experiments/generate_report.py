#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
experiments/generate_report.py
Post-process the JSON results files and emit:
  - A human-readable console summary
  - LaTeX table fragments ready to paste into an IEEE paper
  - experiments/report_summary.md  (Markdown)

Usage:
    python experiments/generate_report.py
"""
from __future__ import annotations

import json
import os
import sys

EXP_DIR = os.path.dirname(os.path.abspath(__file__))


def _load(fname: str) -> dict | None:
    p = os.path.join(EXP_DIR, fname)
    if not os.path.exists(p):
        print(f"[WARN] {fname} not found - run run_experiments.py first", file=sys.stderr)
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def _env_section(env: dict | None) -> str:
    if not env:
        return "Environment: not captured\n"
    o = env.get("os", {})
    c = env.get("cpu", {})
    py = env.get("python", {})
    comp = env.get("compiler", {})
    lines = [
        "## Environment",
        f"- **OS**: {o.get('full', 'N/A')}",
        f"- **CPU**: {c.get('model', 'N/A')}",
        f"- **Cores**: {c.get('physical_cores', '?')} physical / {c.get('logical_cores', '?')} logical",
        f"- **RAM**: {env.get('ram_gb', '?')} GB",
        f"- **Python**: {py.get('version', 'N/A').splitlines()[0]}",
        f"- **Compiler**: {comp.get('version', 'N/A')}",
        f"- **OpenSSL**: {env.get('openssl_version', 'N/A')}",
        f"- **zlib**: {env.get('zlib_version', 'N/A')}",
        "",
    ]
    return "\n".join(lines)


def _correctness_section(p1: dict | None) -> tuple[str, str]:
    """Return (markdown, latex)."""
    if not p1:
        return "## Correctness\nNo data.\n", ""

    md_lines = ["## Correctness Results", ""]
    latex_rows = []

    tests = p1.get("tests", {})

    # Round-trip table
    md_lines += [
        "### Round-Trip Tests",
        "",
        "| File Size | Original SHA-256 (first 16 B) | Recovered SHA-256 (first 16 B) | Match |",
        "|-----------|-------------------------------|-------------------------------|-------|",
    ]
    size_order = {"1KB": 1, "64KB": 2, "1MB": 3, "10MB": 4, "100MB": 5}
    rt_items = [
        (k, v) for k, v in tests.items() if k.startswith("round_trip_")
    ]
    rt_items.sort(key=lambda item: size_order.get(item[0].replace("round_trip_", ""), 99))

    for k, v in rt_items:
        label = k.replace("round_trip_", "")
        orig  = v.get("original_hash", "")[:16] + "..."
        rec   = v.get("recovered_hash", "")[:16] + "..."
        match = "PASS" if v.get("pass") else "FAIL"
        checkmark = "\\cmark" if v.get("pass") else "\\xmark"
        md_lines.append(f"| {label} | `{orig}` | `{rec}` | {match} |")
        latex_rows.append(f"  {label} & \\texttt{{{orig}}} & \\texttt{{{rec}}} & {checkmark} \\\\")

    md_lines += [""]

    # Erasure table
    md_lines += [
        "### Erasure-Tolerance Tests (1 MB file)",
        "",
        "| Shards Deleted | Within Tolerance? | Recovered? | Pass |",
        "|---------------|-------------------|-----------|------|",
    ]
    for k, v in sorted(tests.items()):
        if not k.startswith("erasure_"):
            continue
        dc = k.split("_d")[1].split("_")[0]
        tol = "Yes (<=4)" if int(dc) <= 4 else "No (>4)"
        rec = "Yes" if v.get("recovered") else "No"
        ok  = "PASS" if v.get("pass") else "FAIL"
        md_lines.append(f"| {dc} | {tol} | {rec} | {ok} |")

    md_lines += [""]

    # Wrong-key
    md_lines += [
        "### Wrong-Key Rejection",
        "",
        "| File Size | Rejected? | Error code |",
        "|-----------|-----------|------------|",
    ]
    for k, v in sorted(tests.items()):
        if not k.startswith("wrong_key_"):
            continue
        label = k.replace("wrong_key_", "")
        ok    = "PASS (Rejected)" if v.get("pass") else "FAIL (NOT rejected)"
        note  = v.get("note", "")
        md_lines.append(f"| {label} | {ok} | {note} |")

    md_lines += [""]

    summ = p1.get("summary", {})
    md_lines.append(f"**Overall: {summ.get('passed')}/{summ.get('total')} tests passed**")
    md_lines.append("")

    latex = (
        "% --- Correctness table (paste into IEEE paper) ---\n"
        "\\begin{table}[h]\n"
        "  \\caption{Functional Correctness Results}\n"
        "  \\label{tab:correctness}\n"
        "  \\begin{tabular}{lccc}\n"
        "  \\hline\n"
        "  \\textbf{Size} & \\textbf{Original hash (16 B)} & \\textbf{Recovered hash (16 B)} & \\textbf{Match} \\\\\n"
        "  \\hline\n"
        + "\n".join(latex_rows) + "\n"
        "  \\hline\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    return "\n".join(md_lines), latex


def _timing_section(p2: dict | None) -> tuple[str, str]:
    if not p2:
        return "## Timing\nNo data.\n", ""

    md_lines = [
        "## Performance Timing Results",
        "",
        f"Repetitions per size: {p2.get('reps', '?')}",
        "",
        "### Shatter (Encrypt + Reed-Solomon encode)",
        "",
        "| File Size | Mean (s) | Median (s) | Std Dev (s) | Throughput (MB/s) |",
        "|-----------|----------|------------|-------------|-------------------|",
    ]
    latex_shatter = []
    latex_unshatter = []

    for label, d in p2.get("sizes", {}).items():
        s = d.get("shatter", {})
        w = s.get("wall", {})
        t = s.get("throughput_MB_s", {})
        md_lines.append(
            f"| {label} | {w.get('mean_s', '?'):.4f} | {w.get('median_s', '?'):.4f} "
            f"| {w.get('stddev_s', '?'):.4f} | {t.get('mean_s', 0):.2f} |"
        )
        latex_shatter.append(
            f"  {label} & {w.get('mean_s', 0):.4f} & {w.get('median_s', 0):.4f} "
            f"& {w.get('stddev_s', 0):.4f} & {t.get('mean_s', 0):.2f} \\\\"
        )

    md_lines += [
        "",
        "### Unshatter (Reed-Solomon decode + Decrypt)",
        "",
        "| File Size | Mean (s) | Median (s) | Std Dev (s) | Throughput (MB/s) |",
        "|-----------|----------|------------|-------------|-------------------|",
    ]

    for label, d in p2.get("sizes", {}).items():
        u = d.get("unshatter", {})
        w = u.get("wall", {})
        t = u.get("throughput_MB_s", {})
        md_lines.append(
            f"| {label} | {w.get('mean_s', '?'):.4f} | {w.get('median_s', '?'):.4f} "
            f"| {w.get('stddev_s', '?'):.4f} | {t.get('mean_s', 0):.2f} |"
        )
        latex_unshatter.append(
            f"  {label} & {w.get('mean_s', 0):.4f} & {w.get('median_s', 0):.4f} "
            f"& {w.get('stddev_s', 0):.4f} & {t.get('mean_s', 0):.2f} \\\\"
        )

    md_lines.append("")

    def _latex_timing_table(rows: list, caption: str, label: str) -> str:
        return (
            f"% --- {caption} ---\n"
            "\\begin{table}[h]\n"
            f"  \\caption{{{caption}}}\n"
            f"  \\label{{{label}}}\n"
            "  \\begin{tabular}{lrrrr}\n"
            "  \\hline\n"
            "  \\textbf{Size} & \\textbf{Mean (s)} & \\textbf{Median (s)} "
            "& \\textbf{Std Dev (s)} & \\textbf{Throughput (MB/s)} \\\\\n"
            "  \\hline\n"
            + "\n".join(rows) + "\n"
            "  \\hline\n"
            "  \\end{tabular}\n"
            "\\end{table}\n"
        )

    latex = (
        _latex_timing_table(latex_shatter, "Shatter Performance", "tab:shatter_timing") + "\n" +
        _latex_timing_table(latex_unshatter, "Unshatter Performance", "tab:unshatter_timing")
    )
    return "\n".join(md_lines), latex


def _storage_section(p3: dict | None) -> tuple[str, str]:
    if not p3:
        return "## Storage Overhead\nNo data.\n", ""

    md_lines = [
        "## Storage Overhead",
        "",
        "| File Size | Original (B) | Total Shards (B) | Overhead Ratio | Overhead % | "
        "Shards | Mean Shard (B) |",
        "|-----------|-------------|-----------------|---------------|-----------|-------|----------------|",
    ]
    latex_rows = []

    for label, d in p3.get("sizes", {}).items():
        if "error" in d:
            md_lines.append(f"| {label} | ERROR | {d['error']} | - | - | - | - |")
            continue
        orig  = d["original_bytes"]
        total = d["total_shard_bytes"]
        ratio = d["overhead_ratio"]
        pct   = d["overhead_percent"]
        count = d["shard_count"]
        mean  = d["mean_shard_bytes"]
        md_lines.append(f"| {label} | {orig:,} | {total:,} | {ratio:.3f}x | {pct:.1f}% | {count} | {mean:,.0f} |")
        latex_rows.append(
            f"  {label} & {orig:,} & {total:,} & {ratio:.3f}$\\times$ & {pct:.1f}\\% & {count} & {mean:,.0f} \\\\"
        )

    md_lines += [""]

    latex = (
        "% --- Storage overhead table ---\n"
        "\\begin{table}[h]\n"
        "  \\caption{Storage Overhead: Original vs. Sharded Bytes}\n"
        "  \\label{tab:storage}\n"
        "  \\begin{tabular}{lrrrrrc}\n"
        "  \\hline\n"
        "  \\textbf{Size} & \\textbf{Original (B)} & \\textbf{Shards (B)} "
        "& \\textbf{Ratio} & \\textbf{Overhead} & \\textbf{N} & \\textbf{Mean shard (B)} \\\\\n"
        "  \\hline\n"
        + "\n".join(latex_rows) + "\n"
        "  \\hline\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    return "\n".join(md_lines), latex


def _ghostmap_section(p4: dict | None) -> tuple[str, str]:
    if not p4:
        return "## GhostMap Timing\nNo data.\n", ""

    md_lines = [
        "## GhostMap Embed/Extract Timing",
        "",
        f"RSA key size: {p4.get('rsa_bits', '?')} bits  |  Reps: {p4.get('reps', '?')}",
        "",
        "| Payload | Payload (B) | Carrier px | Image (B) | Embed mean (s) | Extract mean (s) |",
        "|---------|------------|-----------|-----------|---------------|-----------------|",
    ]
    latex_rows = []

    for label, d in p4.get("sizes", {}).items():
        if "error" in d:
            continue
        payload = d.get("payload_bytes", "?")
        pixels  = d.get("carrier_pixels", "?")
        img     = d.get("ghost_image_bytes", "?")
        em      = d.get("embed", {}).get("mean_s", "?")
        ex      = d.get("extract", {}).get("mean_s", "?")
        em_s    = f"{em:.4f}" if isinstance(em, float) else str(em)
        ex_s    = f"{ex:.4f}" if isinstance(ex, float) else str(ex)
        md_lines.append(f"| {label} | {payload} | {pixels:,} | {img:,} | {em_s} | {ex_s} |")
        latex_rows.append(
            f"  {label} & {payload} & {pixels:,} & {img:,} & {em_s} & {ex_s} \\\\"
        )

    md_lines.append("")
    latex = (
        "% --- GhostMap timing table ---\n"
        "\\begin{table}[h]\n"
        "  \\caption{GhostMap (LSB Steganography) Embed/Extract Timings}\n"
        "  \\label{tab:ghostmap}\n"
        "  \\begin{tabular}{lrrrrr}\n"
        "  \\hline\n"
        "  \\textbf{Payload} & \\textbf{Payload (B)} & \\textbf{Carrier (px)} & \\textbf{Image (B)} "
        "& \\textbf{Embed (s)} & \\textbf{Extract (s)} \\\\\n"
        "  \\hline\n"
        + "\n".join(latex_rows) + "\n"
        "  \\hline\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    return "\n".join(md_lines), latex


def main() -> None:
    env = _load("environment.json")
    p1  = _load("results_correctness.json")
    p2  = _load("results_timing.json")
    p3  = _load("results_storage.json")
    p4  = _load("results_ghostmap.json")

    env_md = _env_section(env)
    corr_md,  corr_latex  = _correctness_section(p1)
    timing_md, timing_latex = _timing_section(p2)
    storage_md, storage_latex = _storage_section(p3)
    gm_md, gm_latex       = _ghostmap_section(p4)

    # ── Markdown report ─────────────────────────────────────────────────────
    md = "\n".join([
        "# ANSxVault — IEEE Experimental Results",
        "",
        env_md,
        corr_md,
        timing_md,
        storage_md,
        gm_md,
    ])

    md_path = os.path.join(EXP_DIR, "report_summary.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"Markdown report -> {md_path}")

    # ── LaTeX fragments ──────────────────────────────────────────────────────
    latex = "\n\n".join(filter(None, [corr_latex, timing_latex, storage_latex, gm_latex]))
    latex_path = os.path.join(EXP_DIR, "tables.tex")
    with open(latex_path, "w", encoding="utf-8") as f:
        f.write("% Auto-generated by experiments/generate_report.py\n\n")
        f.write(latex)
    print(f"LaTeX tables    -> {latex_path}")

    # -- Console summary (safe ASCII for cp1252 terminals) ------------------
    print()
    print("=" * 60)
    # Print only the first section headers and stats to avoid encoding issues
    if p1:
        summ = p1.get("summary", {})
        print(f"Correctness : {summ.get('passed')}/{summ.get('total')} passed")
    print(f"Report written to: {md_path}")
    print(f"LaTeX  written to: {latex_path}")


if __name__ == "__main__":
    main()
