#!/usr/bin/env python3
"""
experiments/capture_environment.py
Part 0 of the ANSxVault experiment harness.
Captures OS, CPU, RAM, Python version, compiler, OpenSSL/zlib versions and writes
experiments/environment.json.  Run standalone: python experiments/capture_environment.py
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import ssl
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "environment.json")


def _run(*cmd, **kw) -> str:
    try:
        r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=10, **kw)
        return (r.stdout + r.stderr).strip()
    except Exception:
        return ""


def _cpu_model() -> str:
    if sys.platform.startswith("win"):
        out = _run("wmic", "cpu", "get", "Name", "/value")
        m = re.search(r"Name=(.+)", out)
        return m.group(1).strip() if m else platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return _run("sysctl", "-n", "machdep.cpu.brand_string") or platform.processor()


def _ram_gb() -> float:
    try:
        import psutil
        return round(psutil.virtual_memory().total / 1e9, 2)
    except ImportError:
        pass
    if sys.platform.startswith("win"):
        out = _run("wmic", "ComputerSystem", "get", "TotalPhysicalMemory", "/value")
        m = re.search(r"TotalPhysicalMemory=(\d+)", out)
        return round(int(m.group(1)) / 1e9, 2) if m else -1.0
    return -1.0


def _core_counts() -> tuple[int, int]:
    try:
        import psutil
        return psutil.cpu_count(logical=False), psutil.cpu_count(logical=True)
    except ImportError:
        c = os.cpu_count() or 1
        return c, c


def _compiler_info() -> dict:
    """Parse the build command logged by build_engine.py --compiler-info."""
    r = _run(sys.executable, os.path.join(ROOT, "build_engine.py"), "--compiler-info",
             cwd=ROOT)
    # The first line of build_engine.py stdout is the full compiler command
    cmd_line = (r.splitlines() or [""])[0].strip()
    compiler, version = "unknown", "unknown"
    if cmd_line:
        exe = cmd_line.split()[0]
        ver_out = _run(exe, "--version")
        if ver_out:
            compiler = exe
            version = ver_out.splitlines()[0].strip()
        else:
            compiler = "cl (MSVC)"
            version = _run("cl").splitlines()[0] if shutil.which("cl") else "not found"
    return {"executable": compiler, "version": version, "full_command": cmd_line}


def _zlib_version() -> str:
    try:
        import zlib
        return zlib.ZLIB_VERSION
    except Exception:
        return "unknown"


def _openssl_version() -> str:
    return ssl.OPENSSL_VERSION


def main() -> None:
    phys, logical = _core_counts()
    env = {
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "full": platform.platform(),
        },
        "cpu": {
            "model": _cpu_model(),
            "physical_cores": phys,
            "logical_cores": logical,
            "architecture": struct.calcsize("P") * 8,
        },
        "ram_gb": _ram_gb(),
        "python": {
            "version": sys.version,
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "compiler": _compiler_info(),
        "openssl_version": _openssl_version(),
        "zlib_version": _zlib_version(),
    }

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(env, f, indent=2)
    print(f"[env] Written -> {OUT}")
    print(json.dumps(env, indent=2))


if __name__ == "__main__":
    main()
