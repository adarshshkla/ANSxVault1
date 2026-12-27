"""
engine.py — A.N.Sx Vault | ctypes wrapper around libshatter (format v2).

Fails loudly: if the native library is missing or is a stale build, callers get
EngineError instead of a silently "successful" no-op.
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import logging
import os
import re
import sys

logger = logging.getLogger(__name__)

EXPECTED_VERSION = 2
_LIB_NAME = ("shatter.dll" if sys.platform.startswith("win")
             else "libshatter.dylib" if sys.platform == "darwin" else "libshatter.so")
_ROOT = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, "frozen", False):                      # PyInstaller bundle
    _ROOT = getattr(sys, "_MEIPASS", _ROOT)
_LIB_PATH = os.path.join(_ROOT, _LIB_NAME)
DEFAULT_SHARD_DIR = os.path.join(os.path.expanduser("~"), ".ansx_vault", "shards")

ERRORS = {
    -1:  "Input file could not be read.",
    -2:  "Compression failed.",
    -3:  "Encryption failed.",
    -4:  "Could not write shard files.",
    -5:  "Input is too large (limit 2 GiB).",
    -10: "Fewer than 8 intact shards are available.",
    -11: "Authentication failed: wrong key, or the shards were tampered with / corrupted.",
    -12: "Reconstructed payload is corrupt.",
    -13: "Could not write the output file.",
    -14: "Shard set is mathematically singular.",
    -99: "Unexpected engine error.",
}


class EngineError(RuntimeError):
    def __init__(self, code: int, message: str | None = None):
        self.code = code
        super().__init__(message or ERRORS.get(code, f"Engine error {code}"))


_dll_dirs: list = []                                    # keep the add_dll_directory handles alive


def _windows_dll_help(path: str) -> str:
    """
    Python does not search PATH for the DLLs shatter.dll needs. Allow the PATH folders that hold them (an older build
    whose OpenSSL/zlib were not copied next to it), and say exactly which files are missing if some are nowhere.
    """
    import pe_imports
    import stat
    here = os.path.dirname(path)
    path_dirs = []
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or not os.path.isdir(d):
            continue
        try:
            if os.name == "posix" and (os.stat(d).st_mode & stat.S_IWOTH):
                continue                                    # never add world-writable directories to DLL search
        except OSError:
            continue
        path_dirs.append(d)
    try:
        found, missing = pe_imports.non_system_dependencies(path, [here] + path_dirs)
    except (OSError, ValueError):
        return ""
    for folder in {os.path.dirname(p) for p in found.values()} - {here}:
        try:
            _dll_dirs.append(os.add_dll_directory(folder))
        except (OSError, AttributeError):
            pass
    if missing:
        return (f"{os.path.basename(path)} needs {', '.join(missing)}, which is not next to it or on PATH. "
                "Run: python build_engine.py (it copies these files next to shatter.dll)")
    return ""


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _verify_library_integrity(path: str) -> None:
    """
    Verify the native shared library's SHA-256 digest against `<path>.sha256` before `ctypes.CDLL()`
    loads it (OWASP TCASVS V4 — native binary load-time integrity check).

    Enforced whenever `<path>.sha256` is present, and REQUIRED (fails closed if missing) when
    running in a frozen PyInstaller bundle or with `ANSX_REQUIRE_ENGINE_HASH=1`.
    """
    manifest = f"{path}.sha256"
    required = bool(getattr(sys, "frozen", False)) or os.environ.get("ANSX_REQUIRE_ENGINE_HASH") == "1"
    if not os.path.lexists(manifest):
        if required:
            raise EngineError(
                -99,
                f"Native engine integrity manifest missing ({os.path.basename(manifest)}). "
                "Rebuild with: python build_engine.py",
            )
        return
    if os.path.islink(manifest) or os.path.islink(path):
        raise EngineError(-99, "Refusing to load native engine or checksum manifest through a symbolic link.")
    try:
        with open(manifest, "r", encoding="utf-8") as mf:
            line = mf.read(512).strip().splitlines()[0].strip()
    except (OSError, IndexError, UnicodeDecodeError) as exc:
        raise EngineError(-99, f"Unreadable native engine integrity manifest ({exc}).") from exc
    parts = line.split()
    expected = parts[0].lower() if parts else ""
    if not _SHA256_RE.match(expected):
        raise EngineError(-99, "Malformed SHA-256 digest in native engine integrity manifest.")
    if len(parts) >= 2 and parts[1].lstrip("*") != os.path.basename(path):
        raise EngineError(-99, "Filename mismatch in native engine integrity manifest.")
    h = hashlib.sha256()
    try:
        with open(path, "rb") as lf:
            for chunk in iter(lambda: lf.read(65536), b""):
                h.update(chunk)
    except OSError as exc:
        raise EngineError(-99, f"Native shatter engine unavailable ({exc}). Run: python build_engine.py") from exc
    if not hmac.compare_digest(h.hexdigest(), expected):
        raise EngineError(
            -99,
            f"Native engine integrity check failed (SHA-256 mismatch for {os.path.basename(path)}). "
            "Rebuild with: python build_engine.py",
        )


def load_library(path: str = _LIB_PATH):
    """ctypes handle for the engine at `path`, or EngineError with a message that says how to fix it."""
    if os.path.lexists(path):
        _verify_library_integrity(path)
    elif bool(getattr(sys, "frozen", False)) or os.environ.get("ANSX_REQUIRE_ENGINE_HASH") == "1":
        _verify_library_integrity(path)
    help_text = _windows_dll_help(path) if sys.platform.startswith("win") and os.path.exists(path) else ""
    try:
        return ctypes.CDLL(path)
    except OSError as exc:
        raise EngineError(-99, f"Native shatter engine unavailable ({exc}). "
                               f"{help_text or 'Run: python build_engine.py'}") from exc


def _load():
    lib = load_library()
    try:
        version = lib.ansx_engine_version()
    except AttributeError as exc:
        raise EngineError(-99, f"Native shatter engine unavailable ({exc}). Run: python build_engine.py") from exc
    if version != EXPECTED_VERSION:
        raise EngineError(-99, f"libshatter is v{version}, expected v{EXPECTED_VERSION}. Run: python build_engine.py")
    lib.run_shatter_engine_to.argtypes = [ctypes.c_char_p] * 4
    lib.run_shatter_engine_to.restype = ctypes.c_int
    lib.unshatter_engine.argtypes = [ctypes.c_char_p] * 4
    lib.unshatter_engine.restype = ctypes.c_int
    if hasattr(lib, "ansx_pq_available"):
        lib.ansx_pq_available.argtypes = []
        lib.ansx_pq_available.restype = ctypes.c_int
        lib.ansx_mlkem768_keygen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.ansx_mlkem768_keygen.restype = ctypes.c_int
        lib.ansx_mlkem768_encaps.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.ansx_mlkem768_encaps.restype = ctypes.c_int
        lib.ansx_mlkem768_decaps.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.ansx_mlkem768_decaps.restype = ctypes.c_int
    if hasattr(lib, "ansx_pq_sig_available"):
        lib.ansx_pq_sig_available.argtypes = []
        lib.ansx_pq_sig_available.restype = ctypes.c_int
        lib.ansx_mldsa65_keygen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.ansx_mldsa65_keygen.restype = ctypes.c_int
        lib.ansx_mldsa65_sign.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.ansx_mldsa65_sign.restype = ctypes.c_int
        lib.ansx_mldsa65_verify.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.ansx_mldsa65_verify.restype = ctypes.c_int
    if hasattr(lib, "ansx_kv_store"):
        lib.ansx_secure_wipe.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.ansx_secure_wipe.restype = None
        lib.ansx_kv_store.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.ansx_kv_store.restype = ctypes.c_int
        lib.ansx_kv_size.argtypes = [ctypes.c_char_p]
        lib.ansx_kv_size.restype = ctypes.c_int
        lib.ansx_kv_read.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.ansx_kv_read.restype = ctypes.c_int
        lib.ansx_kv_wipe.argtypes = [ctypes.c_char_p]
        lib.ansx_kv_wipe.restype = None
        lib.ansx_kv_wipe_all.argtypes = []
        lib.ansx_kv_wipe_all.restype = None
    return lib


_lib = None


def _get():
    global _lib
    if _lib is None:
        _lib = _load()
    return _lib


def available() -> bool:
    try:
        _get()
        return True
    except EngineError:
        return False


def _b(s: str) -> bytes:
    return s.encode("utf-8")


def shatter(input_path: str, key: str, second_factor: str = "", out_dir: str | None = None) -> None:
    """Shatter `input_path` into 12 shards. Default output dir: ~/.ansx_vault/shards (created if missing)."""
    code = _get().run_shatter_engine_to(
        _b(input_path), _b(out_dir or DEFAULT_SHARD_DIR), _b(key), _b(second_factor))
    if code != 0:
        raise EngineError(code)


def unshatter(shard_dir: str, output_path: str, key: str, second_factor: str = "") -> None:
    code = _get().unshatter_engine(_b(shard_dir), _b(output_path), _b(key), _b(second_factor))
    if code != 0:
        raise EngineError(code)


# ── NIST FIPS 203 ML-KEM-768 Post-Quantum KEM (OpenSSL >= 3.5) ───────────────
MLKEM768_PUB_BYTES = 1184
MLKEM768_PRIV_BYTES = 2400
MLKEM768_CT_BYTES = 1088
MLKEM768_SS_BYTES = 32


def pq_available() -> bool:
    try:
        lib = _get()
        return hasattr(lib, "ansx_pq_available") and lib.ansx_pq_available() == 1
    except EngineError:
        return False


def pq_keygen() -> tuple[bytes, bytes]:
    """Generate a NIST FIPS 203 ML-KEM-768 keypair -> (pub_bytes[1184], priv_bytes[2400])."""
    lib = _get()
    if not (hasattr(lib, "ansx_mlkem768_keygen") and lib.ansx_pq_available() == 1):
        raise EngineError(-99, "ML-KEM-768 post-quantum support requires OpenSSL >= 3.5.")
    pub = ctypes.create_string_buffer(MLKEM768_PUB_BYTES)
    priv = ctypes.create_string_buffer(MLKEM768_PRIV_BYTES)
    code = lib.ansx_mlkem768_keygen(pub, priv)
    if code != 0:
        raise EngineError(code, "ML-KEM-768 key generation failed.")
    return pub.raw, priv.raw


def pq_encaps(pub_bytes: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a 32-byte shared secret to `pub_bytes` -> (ciphertext[1088], shared_secret[32])."""
    if not isinstance(pub_bytes, (bytes, bytearray)) or len(pub_bytes) != MLKEM768_PUB_BYTES:
        raise EngineError(-3, "Invalid ML-KEM-768 public key length.")
    lib = _get()
    ct = ctypes.create_string_buffer(MLKEM768_CT_BYTES)
    ss = ctypes.create_string_buffer(MLKEM768_SS_BYTES)
    code = lib.ansx_mlkem768_encaps(bytes(pub_bytes), ct, ss)
    if code != 0:
        raise EngineError(code, "ML-KEM-768 encapsulation failed.")
    return ct.raw, ss.raw


def pq_decaps(priv_bytes: bytes, ct_bytes: bytes) -> bytes:
    """Decapsulate `ct_bytes` with `priv_bytes` -> shared_secret[32]."""
    if not isinstance(priv_bytes, (bytes, bytearray)) or len(priv_bytes) != MLKEM768_PRIV_BYTES:
        raise EngineError(-3, "Invalid ML-KEM-768 private key length.")
    if not isinstance(ct_bytes, (bytes, bytearray)) or len(ct_bytes) != MLKEM768_CT_BYTES:
        raise EngineError(-3, "Invalid ML-KEM-768 ciphertext length.")
    lib = _get()
    ss = ctypes.create_string_buffer(MLKEM768_SS_BYTES)
    code = lib.ansx_mlkem768_decaps(bytes(priv_bytes), bytes(ct_bytes), ss)
    if code != 0:
        raise EngineError(code, "ML-KEM-768 decapsulation failed.")
    return ss.raw


# ── NIST FIPS 204 ML-DSA-65 Post-Quantum Signatures (OpenSSL >= 3.5) ─────────
MLDSA65_PUB_BYTES = 1952
MLDSA65_PRIV_BYTES = 4032
MLDSA65_SIG_BYTES = 3309


def pq_sig_available() -> bool:
    try:
        lib = _get()
        return hasattr(lib, "ansx_pq_sig_available") and lib.ansx_pq_sig_available() == 1
    except EngineError:
        return False


def pq_sig_keygen() -> tuple[bytes, bytes]:
    """Generate a NIST FIPS 204 ML-DSA-65 signing keypair -> (pub_bytes[1952], priv_bytes[4032])."""
    lib = _get()
    if not (hasattr(lib, "ansx_mldsa65_keygen") and lib.ansx_pq_sig_available() == 1):
        raise EngineError(-99, "ML-DSA-65 post-quantum signatures require OpenSSL >= 3.5.")
    pub = ctypes.create_string_buffer(MLDSA65_PUB_BYTES)
    priv = ctypes.create_string_buffer(MLDSA65_PRIV_BYTES)
    code = lib.ansx_mldsa65_keygen(pub, priv)
    if code != 0:
        raise EngineError(code, "ML-DSA-65 key generation failed.")
    return pub.raw, priv.raw


def pq_sig_sign(priv_bytes: bytes, message: bytes) -> bytes:
    """Sign `message` using a raw ML-DSA-65 private key -> signature bytes (3309 bytes)."""
    if not isinstance(priv_bytes, (bytes, bytearray)) or len(priv_bytes) != MLDSA65_PRIV_BYTES:
        raise EngineError(-3, "Invalid ML-DSA-65 private key length.")
    lib = _get()
    sig = ctypes.create_string_buffer(MLDSA65_SIG_BYTES)
    slen = ctypes.c_size_t(MLDSA65_SIG_BYTES)
    code = lib.ansx_mldsa65_sign(bytes(priv_bytes), bytes(message), len(message), sig, ctypes.byref(slen))
    if code != 0:
        raise EngineError(code, "ML-DSA-65 signing failed.")
    return sig.raw[:slen.value]


def pq_sig_verify(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    """Verify an ML-DSA-65 signature against a raw public key."""
    if not isinstance(pub_bytes, (bytes, bytearray)) or len(pub_bytes) != MLDSA65_PUB_BYTES:
        return False
    if not isinstance(sig_bytes, (bytes, bytearray)) or not (1 <= len(sig_bytes) <= MLDSA65_SIG_BYTES):
        return False
    lib = _get()
    if not hasattr(lib, "ansx_mldsa65_verify"):
        return False
    return lib.ansx_mldsa65_verify(bytes(pub_bytes), bytes(message), len(message), bytes(sig_bytes), len(sig_bytes)) == 1


# ── Native mlock()-Backed Key Custody & Secure Zeroization ───────────────────
def secure_wipe(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in place via OpenSSL OPENSSL_cleanse."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    try:
        lib = _get()
        if hasattr(lib, "ansx_secure_wipe"):
            arr = (ctypes.c_char * len(buf)).from_buffer(buf)
            lib.ansx_secure_wipe(ctypes.addressof(arr), len(buf))
            return
    except Exception:
        pass
    for i in range(len(buf)):
        buf[i] = 0


def kv_available() -> bool:
    try:
        return hasattr(_get(), "ansx_kv_store")
    except EngineError:
        return False


def kv_store(slot: str, data: bytes) -> bool:
    """Store sensitive bytes in mlock()-backed native C++ memory. Returns True if mlock succeeded."""
    lib = _get()
    rc = lib.ansx_kv_store(_b(slot), bytes(data), len(data))
    if rc < 0:
        raise EngineError(rc, "Native secure key custody store failed.")
    return rc == 1


def kv_read(slot: str) -> bytes | None:
    """Read sensitive bytes from native C++ memory, or None if not stored."""
    lib = _get()
    sz = lib.ansx_kv_size(_b(slot))
    if sz < 0:
        return None
    buf = ctypes.create_string_buffer(max(1, sz))
    rc = lib.ansx_kv_read(_b(slot), buf, max(1, sz))
    return buf.raw[:rc] if rc >= 0 else None


def kv_wipe(slot: str) -> None:
    """OPENSSL_cleanse + munlock + free a single native key custody slot."""
    try:
        lib = _get()
        if hasattr(lib, "ansx_kv_wipe"):
            lib.ansx_kv_wipe(_b(slot))
    except EngineError:
        pass


def kv_wipe_all() -> None:
    """OPENSSL_cleanse + munlock + free all native key custody slots."""
    try:
        lib = _get()
        if hasattr(lib, "ansx_kv_wipe_all"):
            lib.ansx_kv_wipe_all()
    except EngineError:
        pass
