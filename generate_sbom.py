#!/usr/bin/env python3
"""
generate_sbom.py — Standards-compliant OWASP CycloneDX 1.5 SBOM generator for ENTANGLE.

Reads the SHA-256 hash-pinned `requirements.lock` and native C++17 engine sources to emit a
deterministic, machine-readable CycloneDX 1.5 JSON Software Bill of Materials (SBOM) with zero
third-party dependencies.

Usage:
    python3 generate_sbom.py
    python3 generate_sbom.py --out docs/sbom.cdx.json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import uuid

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOCK = os.path.join(ROOT, "requirements.lock")
DEFAULT_OUT = os.path.join(ROOT, "docs", "sbom.cdx.json")

_PKG_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)(?:\s*;\s*([^\\]+?))?\s*(?:\\)?$")
_HASH_RE = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_requirements_lock(lock_path: str = DEFAULT_LOCK) -> list[dict]:
    """Parse pip `--require-hashes` lockfile into structured package entries."""
    packages: list[dict] = []
    current: dict | None = None
    with open(lock_path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = _PKG_RE.match(line)
            if m and not line.startswith("--hash="):
                if current is not None:
                    packages.append(current)
                name, version, marker = m.group(1), m.group(2), (m.group(3) or "").strip()
                current = {
                    "name": name,
                    "version": version,
                    "marker": marker,
                    "hashes": _HASH_RE.findall(line),
                }
            elif current is not None:
                found = _HASH_RE.findall(line)
                if found:
                    current["hashes"].extend(h.lower() for h in found)
    if current is not None:
        packages.append(current)
    return packages


def build_cyclonedx_sbom(lock_path: str = DEFAULT_LOCK, root_dir: str = ROOT) -> dict:
    """Build an OWASP CycloneDX 1.5 JSON BOM object."""
    packages = parse_requirements_lock(lock_path)
    lock_sha = _sha256_file(lock_path)
    cpp_path = os.path.join(root_dir, "shatter_engine.cpp")
    cpp_sha = _sha256_file(cpp_path) if os.path.isfile(cpp_path) else ""

    app_ref = "pkg:generic/ansx-vault@4.0.0"
    native_ref = "pkg:generic/ansx-libshatter@2.0.0"
    openssl_ref = "pkg:generic/openssl@3.5+"
    zlib_ref = "pkg:generic/zlib@1.x"

    components: list[dict] = [
        {
            "type": "library",
            "bom-ref": native_ref,
            "name": "libshatter",
            "version": "2.0.0",
            "description": (
                "Hardened C++17 native cryptographic & Reed-Solomon RS(12,8) engine "
                "(AES-256-GCM, ML-KEM-768, ML-DSA-65, mlock/VirtualLock + OPENSSL_cleanse)."
            ),
            "hashes": ([{"alg": "SHA-256", "content": cpp_sha}] if cpp_sha else []),
            "properties": [
                {"name": "ansx:source_file", "value": "shatter_engine.cpp"},
                {"name": "ansx:hardening_flags", "value": "-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now"},
                {"name": "ansx:load_time_integrity", "value": "sha256-sidecar-manifest"},
            ],
        },
        {
            "type": "library",
            "bom-ref": openssl_ref,
            "name": "openssl",
            "version": ">=3.5.0",
            "scope": "required",
            "description": "System OpenSSL 3.5+ EVP cryptographic provider (AES-256-GCM, ML-KEM-768 FIPS 203, ML-DSA-65 FIPS 204).",
        },
        {
            "type": "library",
            "bom-ref": zlib_ref,
            "name": "zlib",
            "version": "1.x",
            "scope": "required",
            "description": "System zlib compression library (streaming inflate with bounded anti-bomb ratio).",
        },
    ]

    pypi_refs: list[str] = []
    for pkg in packages:
        norm = re.sub(r"[-_.]+", "-", pkg["name"]).lower()
        purl = f"pkg:pypi/{norm}@{pkg['version']}"
        pypi_refs.append(purl)
        uniq_hashes = sorted(set(pkg["hashes"]))
        props = [
            {"name": "ansx:pip_require_hashes", "value": "true"},
            {"name": "ansx:lockfile_sha256_count", "value": str(len(uniq_hashes))},
        ]
        if pkg["marker"]:
            props.append({"name": "ansx:env_marker", "value": pkg["marker"]})
        comp: dict = {
            "type": "library",
            "bom-ref": purl,
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": purl,
            "scope": "optional" if pkg["marker"] else "required",
            "properties": props,
        }
        if uniq_hashes:
            comp["hashes"] = [{"alg": "SHA-256", "content": uniq_hashes[0]}]
        components.append(comp)

    now_iso = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    serial_seed = hashlib.sha256(f"{lock_sha}|{cpp_sha}".encode("utf-8")).hexdigest()[:32]
    serial_uuid = str(uuid.UUID(hex=serial_seed))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "generate_sbom.py",
                        "version": "1.0.0",
                        "description": "ENTANGLE deterministic CycloneDX 1.5 SBOM generator",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": "ENTANGLE",
                "version": "4.0.0",
                "description": (
                    "Post-quantum hybrid end-to-end encrypted storage and transfer system "
                    "(AES-256-GCM + RS(12,8) + Mode 4 PQXDH ML-KEM-768 + ML-DSA-65 + Zero-Knowledge Relay)."
                ),
                "properties": [
                    {"name": "ansx:requirements_lock_sha256", "value": lock_sha},
                    {"name": "ansx:pypi_package_count", "value": str(len(packages))},
                    {"name": "ansx:standards", "value": "NIST FIPS 197, FIPS 203, FIPS 204, RFC 9106, OWASP TCASVS, OWASP ASVS 5.0"},
                ],
            },
        },
        "components": components,
        "dependencies": [
            {"ref": app_ref, "dependsOn": [native_ref, *pypi_refs]},
            {"ref": native_ref, "dependsOn": [openssl_ref, zlib_ref]},
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM for ENTANGLE")
    parser.add_argument("--lock", default=DEFAULT_LOCK, help="Path to requirements.lock")
    parser.add_argument("--out", default=DEFAULT_OUT, help="Output CycloneDX 1.5 JSON file path")
    args = parser.parse_args()

    sbom = build_cyclonedx_sbom(lock_path=args.lock)
    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
        f.write("\n")
    n_pypi = sum(1 for c in sbom["components"] if str(c.get("purl", "")).startswith("pkg:pypi/"))
    print(f"Wrote CycloneDX 1.5 SBOM to {args.out} ({len(sbom['components'])} components: {n_pypi} PyPI + 3 native)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
