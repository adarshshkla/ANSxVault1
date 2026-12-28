#!/usr/bin/env python3
"""
build_engine.py — builds the native shard engine for the CURRENT OS.

  Linux    libshatter.so       g++ / clang++    + OpenSSL 3 and zlib dev packages
  macOS    libshatter.dylib    clang++          + OpenSSL 3 and zlib (e.g. Homebrew)
  Windows  shatter.dll         MinGW-w64/MSYS2 g++, clang++, or MSVC cl

OpenSSL/zlib are located, in order, via:  $OPENSSL_DIR (contains include/ and lib/),
pkg-config, then the compiler's default search paths.
Override the compiler with $CXX.   Usage:  python build_engine.py

On Windows the DLLs that shatter.dll needs (OpenSSL, zlib) are copied next to it, because Python does not search
PATH for them (see pe_imports.py). The MinGW C++ runtime is linked in statically, so it needs no extra files.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, "shatter_engine.cpp")


def lib_name() -> str:
    if sys.platform.startswith("win"):
        return "shatter.dll"
    return "libshatter.dylib" if sys.platform == "darwin" else "libshatter.so"


def _pkg_config(*args: str) -> list[str]:
    tool = next((t for t in ("pkg-config", "pkgconf", "x86_64-w64-mingw32-pkg-config") if shutil.which(t)), None)
    if not tool:
        return []
    try:
        r = subprocess.run([tool, *args, "openssl", "zlib"], capture_output=True, text=True)
    except OSError:
        return []
    return r.stdout.split() if r.returncode == 0 else []


def _find_compiler() -> str:
    cands = [os.environ["CXX"]] if os.environ.get("CXX") else ["c++", "g++", "clang++", "cl"]
    for c in cands:
        if shutil.which(c):
            return c
    sys.exit("No C++ compiler found. Install g++/clang++ (or MSVC/MSYS2 on Windows), or set $CXX.")


def write_checksum(path: str) -> str:
    """Write `<path>.sha256` next to the compiled library for load-time integrity verification (OWASP TCASVS V4)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    digest = h.hexdigest()
    manifest = f"{path}.sha256"
    tmp = f"{manifest}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(f"{digest}  {os.path.basename(path)}\n")
    os.replace(tmp, manifest)
    return manifest


def build(sanitize: bool = False, out_path: str | None = None) -> str:
    out = out_path or os.path.join(ROOT, lib_name())
    cxx = _find_compiler()
    ossl = os.environ.get("OPENSSL_DIR", "")

    if os.path.basename(cxx).lower().startswith("cl"):          # MSVC
        cmd = [cxx, "/nologo", "/std:c++17", "/O2", "/GS", "/EHsc", "/LD", SRC, f"/Fe:{out}"]
        if ossl:
            cmd += [f"/I{ossl}\\include", "/link", f"/LIBPATH:{ossl}\\lib"]
        else:
            cmd += ["/link"]
        cmd += ["libcrypto.lib", "zlib.lib"]
    else:                                                       # g++ / clang++ (all OSes)
        opt = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"] if sanitize else [
            "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2",
        ]
        cmd = [cxx, "-std=c++17", *opt, "-Wall", "-Wextra", "-shared", SRC, "-o", out]
        if not sys.platform.startswith("win"):
            cmd.insert(3, "-fPIC")
        else:
            cmd += ["-static-libgcc", "-static-libstdc++"]      # no libstdc++-6.dll / libgcc_s_seh-1.dll to ship
        if sys.platform.startswith("linux") and not sanitize:
            cmd += ["-Wl,-z,relro,-z,now"]
        if ossl:
            cmd += [f"-I{os.path.join(ossl, 'include')}", f"-L{os.path.join(ossl, 'lib')}"]
        cmd += _pkg_config("--cflags") + _pkg_config("--libs-only-L")
        cmd += ["-lcrypto", "-lz"]
        if sys.platform == "darwin" and not ossl and not _pkg_config("--cflags"):
            # Homebrew keg-only OpenSSL, only if the user did not point us elsewhere.
            r = subprocess.run(["brew", "--prefix", "openssl@3"], capture_output=True, text=True) \
                if shutil.which("brew") else None
            if r and r.returncode == 0:
                p = r.stdout.strip()
                cmd += [f"-I{p}/include", f"-L{p}/lib"]

    print(" ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)
    if sys.platform.startswith("win") and not sanitize:
        copy_windows_dependencies(out, cxx, ossl)
    if not sanitize:
        write_checksum(out)
    return out


def build_fuzzer() -> str:
    """Compile fuzz_unshatter.cpp + shatter_engine.cpp with ASan + UBSan for memory-safety fuzzing."""
    cxx = _find_compiler()
    ossl = os.environ.get("OPENSSL_DIR", "")
    out = os.path.join(ROOT, "fuzz_unshatter")
    fuzz_src = os.path.join(ROOT, "fuzz_unshatter.cpp")
    cmd = [
        cxx, "-std=c++17", "-O1", "-g", "-fno-omit-frame-pointer",
        "-fsanitize=address,undefined", "-Wall", "-Wextra",
        fuzz_src, SRC, "-o", out,
    ]
    if ossl:
        cmd += [f"-I{os.path.join(ossl, 'include')}", f"-L{os.path.join(ossl, 'lib')}"]
    cmd += _pkg_config("--cflags") + _pkg_config("--libs-only-L")
    cmd += ["-lcrypto", "-lz"]
    if sys.platform == "darwin" and not ossl and not _pkg_config("--cflags"):
        r = subprocess.run(["brew", "--prefix", "openssl@3"], capture_output=True, text=True) \
            if shutil.which("brew") else None
        if r and r.returncode == 0:
            p = r.stdout.strip()
            cmd += [f"-I{p}/include", f"-L{p}/lib"]
    print(" ".join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)
    return out


def dependency_folders(cxx: str, ossl: str = "") -> list[str]:
    """Where a Windows build's DLLs can be: the compiler's own bin (MSYS2), $OPENSSL_DIR/bin, then PATH."""
    folders = []
    exe = shutil.which(cxx)
    if exe:
        folders.append(os.path.dirname(exe))
    if ossl:
        folders.append(os.path.join(ossl, "bin"))
    folders += [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    return list(dict.fromkeys(folders))


def copy_windows_dependencies(dll: str, cxx: str, ossl: str = "", system_dir: str | None = None) -> list[str]:
    """Copy every non-Windows DLL that `dll` needs into its folder. Returns the names copied; exits if one is missing."""
    import pe_imports
    found, missing = pe_imports.non_system_dependencies(dll, dependency_folders(cxx, ossl), system_dir)
    if missing:
        sys.exit(f"Built {os.path.basename(dll)}, but it needs {', '.join(missing)}, which could not be found in the "
                 "compiler's folder or on PATH. With MSYS2, add its bin folder (e.g. C:\\msys64\\ucrt64\\bin) to PATH "
                 "and run this again.")
    dest = os.path.dirname(os.path.abspath(dll))
    for name, src in found.items():
        if os.path.normcase(os.path.dirname(os.path.abspath(src))) != os.path.normcase(dest):
            shutil.copy2(src, os.path.join(dest, name))
            print(f"copied {name}  (from {os.path.dirname(src)})")
    return sorted(found)


if __name__ == "__main__":
    if "--fuzz" in sys.argv:
        exe = build_fuzzer()
        iters = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--iters=")), "2000")
        print(f"built {os.path.basename(exe)} (ASan+UBSan), running {iters} iterations...")
        subprocess.run([exe, iters], check=True, cwd=ROOT)
    elif "--sanitize" in sys.argv:
        base, ext = os.path.splitext(lib_name())
        path = build(sanitize=True, out_path=os.path.join(ROOT, f"{base}_asan{ext}"))
        print(f"built {os.path.basename(path)} (ASan+UBSan)")
    else:
        path = build()
        import engine
        try:
            version = engine.load_library(path).ansx_engine_version()
        except engine.EngineError as exc:
            sys.exit(f"Built {os.path.basename(path)}, but it does not load: {exc}")
        print(f"built {os.path.basename(path)} (engine v{version})")
