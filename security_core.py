import os
import re
import json
import uuid
import base64
import hashlib
import hmac
import stat
import logging
import secrets
import threading
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typing import Optional

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id as _Argon2id
except ImportError:
    _Argon2id = None

import platform_secret

logger = logging.getLogger(__name__)

# Root directory for the entire vault system
BASE_DIR = os.environ.get("ANSX_VAULT_HOME", os.path.expanduser("~/.ansx_vault"))
IDENTITY_DIR = os.path.join(BASE_DIR, "identities")
CONTACTS_DIR = os.path.join(BASE_DIR, "contacts")

# ─── Constants ──────────────────────────────────────────────────────────────
_RSA_KEY_SIZE   = 4096
_RSA_PUBLIC_EXP = 65537
_PBKDF2_ITER    = 600_000   # NIST recommended minimum for SHA-256 (fallback / legacy migration)
_ARGON2_MEM_KIB = 65_536    # 64 MiB memory-hard cost (OWASP Argon2id recommendation)
_ARGON2_ITER    = 3
_ARGON2_LANES   = 4
_IDENTITY_VERSION = 2
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_RESERVED_NAMES = frozenset({"sealed", "system", "admin", "relay", "anonymous", "root"})
_DELIVERY_TOK_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def validate_delivery_token(token: str) -> str:
    """Validate an optional Sealed Sender delivery token (URL-safe 16..128 chars)."""
    if not token:
        return ""
    if not isinstance(token, str) or not _DELIVERY_TOK_RE.fullmatch(token):
        raise IdentityError("Invalid sealed-sender delivery token format.")
    return token


def _generate_pq_keypair() -> tuple[str, str]:
    """Generate a NIST FIPS 203 ML-KEM-768 keypair (base64 pub, base64 priv) if libshatter supports it."""
    try:
        import engine
        if engine.pq_available():
            pub, priv = engine.pq_keygen()
            return base64.b64encode(pub).decode(), base64.b64encode(priv).decode()
    except Exception as exc:
        logger.warning("[Security] ML-KEM-768 keygen skipped: %s", exc)
    return "", ""


def _generate_pq_sig_keypair() -> tuple[str, str]:
    """Generate a NIST FIPS 204 ML-DSA-65 signing keypair (base64 pub, base64 priv) if libshatter supports it."""
    try:
        import engine
        if engine.pq_sig_available():
            pub, priv = engine.pq_sig_keygen()
            return base64.b64encode(pub).decode(), base64.b64encode(priv).decode()
    except Exception as exc:
        logger.warning("[Security] ML-DSA-65 keygen skipped: %s", exc)
    return "", ""


def validate_pq_public_key(pq_pub_b64: str) -> str:
    """Validate an optional base64-encoded 1184-byte ML-KEM-768 public key."""
    if not pq_pub_b64:
        return ""
    if not isinstance(pq_pub_b64, str) or len(pq_pub_b64) > 2048:
        raise IdentityError("Invalid post-quantum public key.")
    try:
        raw = base64.b64decode(pq_pub_b64, validate=True)
    except Exception as exc:
        raise IdentityError("Invalid post-quantum public key encoding.") from exc
    if len(raw) != 1184:
        raise IdentityError("Post-quantum public key must be a 1184-byte ML-KEM-768 key.")
    return pq_pub_b64


def validate_pq_sig_public_key(pq_sig_pub_b64: str) -> str:
    """Validate an optional base64-encoded 1952-byte ML-DSA-65 public key."""
    if not pq_sig_pub_b64:
        return ""
    if not isinstance(pq_sig_pub_b64, str) or len(pq_sig_pub_b64) > 4096:
        raise IdentityError("Invalid post-quantum signing public key.")
    try:
        raw = base64.b64decode(pq_sig_pub_b64, validate=True)
    except Exception as exc:
        raise IdentityError("Invalid post-quantum signing public key encoding.") from exc
    if len(raw) != 1952:
        raise IdentityError("Post-quantum signing public key must be a 1952-byte ML-DSA-65 key.")
    return pq_sig_pub_b64


def prekey_canonical(username: str, prekey_id: str, x25519_pub_b64: str, pq_pub_b64: str) -> bytes:
    return f"ANSX-PREKEY-v1\n{username}\n{prekey_id}\n{x25519_pub_b64}\n{pq_pub_b64}".encode("utf-8")


def verify_prekey_bundle(username: str, recipient_rsa_pub_pem: str, prekey: dict,
                         recipient_pq_sig_pub_b64: str = "") -> bool:
    """
    Verify a relay-claimed one-time prekey's RSA-PSS signature (and hybrid ML-DSA-65 signature
    when `recipient_pq_sig_pub_b64` is provided or `pq_sig` is present) against the recipient's pinned keys.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import padding as _asym_pad
    try:
        pid = str(prekey["prekey_id"])
        x_b64 = str(prekey["x25519_pub"])
        pq_b64 = str(prekey["pq_pub"])
        sig_b64 = str(prekey["sig"])
        if len(base64.b64decode(x_b64, validate=True)) != 32:
            return False
        validate_pq_public_key(pq_b64)
        msg = prekey_canonical(username, pid, x_b64, pq_b64)
        pub = serialization.load_pem_public_key(recipient_rsa_pub_pem.encode("utf-8"))
        pub.verify(
            base64.b64decode(sig_b64, validate=True),
            msg,
            _asym_pad.PSS(mgf=_asym_pad.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
        if recipient_pq_sig_pub_b64:
            import engine
            if engine.pq_sig_available():
                pq_sig_b64 = str(prekey.get("pq_sig", "") or "")
                if not pq_sig_b64:
                    return False
                pq_pub_raw = base64.b64decode(validate_pq_sig_public_key(recipient_pq_sig_pub_b64), validate=True)
                pq_sig_raw = base64.b64decode(pq_sig_b64, validate=True)
                if not engine.pq_sig_verify(pq_pub_raw, msg, pq_sig_raw):
                    return False
        return True
    except (KeyError, ValueError, TypeError, InvalidSignature, IdentityError):
        return False


def _sync_native_kv_store(operator_name: str, secret_blob: dict) -> None:
    """Mirror decrypted private key material into mlock()-pinned C++ key custody memory (best effort)."""
    try:
        import engine
        if engine.kv_available():
            engine.kv_store(f"id:{operator_name}", json.dumps(secret_blob).encode("utf-8"))
    except Exception:
        pass


def _wipe_native_kv(operator_name: Optional[str] = None) -> None:
    try:
        import engine
        if not engine.kv_available():
            return
        if operator_name is None:
            engine.kv_wipe_all()
        else:
            engine.kv_wipe(f"id:{operator_name}")
            engine.kv_wipe(f"pk:{operator_name}")
    except Exception:
        pass


class IdentityError(ValueError):
    pass


def safe_name(name: str) -> str:
    """Operator / contact names become file names, so they must be plain tokens (no path parts or reserved names)."""
    if not isinstance(name, str) or not _NAME_RE.match(name) or ".." in name:
        raise IdentityError(f"Invalid name {name!r}: use 1-32 letters, digits, '_', '-' or '.'.")
    if name.lower() in _RESERVED_NAMES:
        raise IdentityError(f"Reserved name {name!r} cannot be used.")
    return name


def public_key_fingerprint(public_pem: str) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo, as 8 groups of 8 hex chars (compare out of band)."""
    key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return " ".join(h[i:i + 8] for i in range(0, 64, 8))


def validate_rsa_public_key(public_pem: str) -> str:
    """Validate that `public_pem` is an RSA public key (>= 2048 bits) and return its fingerprint."""
    if not isinstance(public_pem, str) or len(public_pem) > 8192:
        raise IdentityError("Invalid public key.")
    try:
        key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
    except Exception as exc:
        raise IdentityError("Invalid public key PEM.") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise IdentityError("Public key must be an RSA key of at least 2048 bits.")
    return public_key_fingerprint(public_pem)


def _atomic_write_json(path: str, data: dict) -> None:
    tmp = f"{path}.tmp.{secrets.token_hex(6)}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=4)
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


class SecurityCore:
    # In-memory only: decrypted private keys of operators who have passed NFC login this session.
    _unlocked: dict[str, dict] = {}
    _unlock_lock = threading.Lock()

    @staticmethod
    def initialize_system() -> None:
        """Creates the vault directory tree with strict 700 permissions."""
        os.makedirs(IDENTITY_DIR, mode=0o700, exist_ok=True)
        # Harden existing dirs in case they were created with loose perms
        for d in (BASE_DIR, IDENTITY_DIR):
            os.chmod(d, stat.S_IRWXU)

    @staticmethod
    def get_machine_id() -> str:
        """Informational only (MAC address; trivially spoofable). Not used for any security decision."""
        return str(uuid.getnode())

    @staticmethod
    def get_geolocation() -> str:
        """
        Informational / legacy v1 migration only. Plain-HTTP geolocation is disabled by default
        to avoid leaking operator IP/presence to third parties unless ANSX_ALLOW_LEGACY_V1_GEO=1.
        """
        if os.environ.get("ANSX_ALLOW_LEGACY_V1_GEO") != "1":
            return "unknown"
        try:
            import requests
            resp = requests.get("http://ip-api.com/json/", headers={"User-Agent": "Mozilla"}, timeout=3, allow_redirects=False)
            resp.raise_for_status()
            data = resp.json()
            if data.get("status") == "success":
                return f"{round(float(data.get('lat', 0.0)), 1)},{round(float(data.get('lon', 0.0)), 1)}"
        except Exception as e:
            logger.warning("Failed to fetch geolocation: %s", e)
        return "unknown"

    # ─── key derivation ─────────────────────────────────────────────────────

    @staticmethod
    def _default_kdf_spec(salt: bytes) -> dict:
        if _Argon2id is not None:
            return {
                "alg": "Argon2id",
                "memory_cost": _ARGON2_MEM_KIB,
                "iterations": _ARGON2_ITER,
                "lanes": _ARGON2_LANES,
                "salt": salt.hex(),
            }
        return {"alg": "PBKDF2-SHA256", "iterations": _PBKDF2_ITER, "salt": salt.hex()}

    @staticmethod
    def _derive_anchor(nfc_seed: str, salt: bytes, kdf_spec: Optional[dict] = None) -> bytes:
        """
        Derives a 32-byte key-wrapping anchor from (nfc_seed, salt || platform_secret).
        Uses memory-hard Argon2id (64 MiB, 3 iterations, 4 lanes) by default, with strict
        min/max parameter bounds to prevent tampered-JSON OOM DoS or KDF downgrade attacks.
        """
        combined_salt = salt + platform_secret.get_platform_secret()
        alg = (kdf_spec or {}).get("alg") or ("Argon2id" if _Argon2id is not None else "PBKDF2-SHA256")
        if alg == "Argon2id":
            if _Argon2id is None:
                raise IdentityError("Argon2id support requires cryptography >= 44.0.")
            iters = int((kdf_spec or {}).get("iterations", _ARGON2_ITER))
            lanes = int((kdf_spec or {}).get("lanes", _ARGON2_LANES))
            mem = int((kdf_spec or {}).get("memory_cost", _ARGON2_MEM_KIB))
            if not (3 <= iters <= 20 and 1 <= lanes <= 16 and 65_536 <= mem <= 524_288):
                raise IdentityError("Unsafe or out-of-bounds Argon2id KDF parameters.")
            kdf = _Argon2id(
                salt=combined_salt,
                length=32,
                iterations=iters,
                lanes=lanes,
                memory_cost=mem,
            )
            return kdf.derive(nfc_seed.encode())
        if alg != "PBKDF2-SHA256":
            raise IdentityError(f"Unsupported KDF algorithm: {alg!r}")
        iters = int((kdf_spec or {}).get("iterations", _PBKDF2_ITER))
        if not (600_000 <= iters <= 5_000_000):
            raise IdentityError("Unsafe or out-of-bounds PBKDF2 iteration count.")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32,
            salt=combined_salt, iterations=iters,
        )
        return kdf.derive(nfc_seed.encode())

    @staticmethod
    def _subkey(anchor: bytes, label: bytes) -> bytes:
        return hmac.new(anchor, label, hashlib.sha256).digest()

    @classmethod
    def _legacy_anchor(cls, nfc_seed: str, geolocation: str) -> str:
        """v1 identities only (MAC + IP geolocation salt). Used solely to migrate them."""
        salt = f"{cls.get_machine_id()}::{geolocation}".encode()
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=_PBKDF2_ITER)
        return kdf.derive(nfc_seed.encode()).hex()

    @staticmethod
    def _wrap(anchor_wrap_key: bytes, operator: str, vault_id: str, secrets_obj: dict) -> dict:
        nonce = os.urandom(12)
        ct = AESGCM(anchor_wrap_key).encrypt(
            nonce, json.dumps(secrets_obj).encode(), f"{operator}|{vault_id}".encode())
        return {"nonce": nonce.hex(), "ct": ct.hex()}

    @staticmethod
    def _unwrap(anchor_wrap_key: bytes, operator: str, vault_id: str, wrapped: dict) -> dict:
        pt = AESGCM(anchor_wrap_key).decrypt(
            bytes.fromhex(wrapped["nonce"]), bytes.fromhex(wrapped["ct"]), f"{operator}|{vault_id}".encode())
        return json.loads(pt)

    @classmethod
    def list_registered_users(cls) -> list[str]:
        """Returns all hardware-bound operator names on this machine."""
        cls.initialize_system()
        return [
            f.removesuffix(".json")
            for f in os.listdir(IDENTITY_DIR)
            if f.endswith(".json")
        ]

    # ─── registration ───────────────────────────────────────────────────────

    @classmethod
    def establish_identity(cls, operator_name: str, nfc_seed: str, auth: str = "nfc") -> str:
        """
        Binds the operator's NFC tag / passphrase + this machine's protected secret into an
        Argon2id (memory-hard) anchor, generates an RSA-4096 identity, a post-quantum ML-KEM-768
        keypair (when OpenSSL >= 3.5 is available), and an Ethereum wallet, and stores all PRIVATE
        keys only in AES-GCM-wrapped form. Returns the vault ID.
        """
        safe_name(operator_name)
        if auth not in ("nfc", "passphrase"):
            raise IdentityError("Unknown authentication method.")
        if len(nfc_seed) < 12:
            raise IdentityError("The secret is too short (need at least 12 characters).")
        if auth == "passphrase" and len(set(nfc_seed)) < 4:
            raise IdentityError("The passphrase is too repetitive; choose a stronger phrase.")
        cls.initialize_system()
        if any(u.lower() == operator_name.lower() for u in cls.list_registered_users()):
            raise IdentityError(f"Operator '{operator_name}' already exists on this device.")
        filepath = os.path.join(IDENTITY_DIR, f"{operator_name}.json")
        if os.path.exists(filepath):
            raise IdentityError(f"Operator '{operator_name}' already exists on this device.")

        salt = os.urandom(32)
        kdf_spec = cls._default_kdf_spec(salt)
        anchor = cls._derive_anchor(nfc_seed, salt, kdf_spec)

        private_key = rsa.generate_private_key(public_exponent=_RSA_PUBLIC_EXP, key_size=_RSA_KEY_SIZE)
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        pem_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        pq_pub_b64, pq_priv_b64 = _generate_pq_keypair()
        pq_sig_pub_b64, pq_sig_priv_b64 = _generate_pq_sig_keypair()
        vault_id = f"ANSX-{os.urandom(6).hex().upper()}"

        secret_blob = {"private_key": pem_private}
        if pq_priv_b64:
            secret_blob["pq_private_key"] = pq_priv_b64
        if pq_sig_priv_b64:
            secret_blob["pq_sig_private_key"] = pq_sig_priv_b64
        identity_data = {
            "version":           _IDENTITY_VERSION,
            "operator":          operator_name,
            "auth":              auth,
            "vault_id":          vault_id,
            "public_key":        pem_public,
            "pq_public_key":     pq_pub_b64,
            "pq_sig_public_key": pq_sig_pub_b64,
            "machine_id":        cls.get_machine_id(),
            "secret_backend":    platform_secret.backend_name(),
            "kdf":               kdf_spec,
            "verifier":          cls._subkey(anchor, b"ANSX verify").hex(),
            "wrapped":           cls._wrap(cls._subkey(anchor, b"ANSX wrap"), operator_name, vault_id, secret_blob),
        }
        _atomic_write_json(filepath, identity_data)
        with cls._unlock_lock:
            cls._unlocked[operator_name] = secret_blob
            cls._prekey_keys[operator_name] = cls._subkey(anchor, b"ANSX prekeys")
        _sync_native_kv_store(operator_name, secret_blob)

        cls._publish_identity(
            operator_name, pem_public, pem_private,
            pq_public_key=pq_pub_b64, pq_sig_public_key=pq_sig_pub_b64,
        )
        logger.info("Identity established for operator '%s' (vault_id=%s, kdf=%s, pq_kem=%s, pq_sig=%s)",
                    operator_name, vault_id, kdf_spec["alg"], bool(pq_pub_b64), bool(pq_sig_pub_b64))
        return vault_id

    @classmethod
    def _publish_identity(cls, operator_name: str, pem_public: str, pem_private: str = "",
                          pq_public_key: str = "", pq_sig_public_key: str = "") -> None:
        """Best-effort publication to the relay identity directory. Never raises."""
        try:
            import web3_bridge
            web3_bridge.get_web3_engine().register_identity(
                operator_name, pem_public, pem_private, "",
                pq_public_key=pq_public_key, pq_sig_public_key=pq_sig_public_key,
            )
        except Exception as e:
            logger.error("[Security] Relay registration failed: %s", e)

    # ─── login / unlock & forward-secret prekey store ────────────────────────
    _prekey_keys: dict[str, bytes] = {}
    _prekey_io_lock = threading.Lock()
    _failed_logins: dict[str, list[float | int]] = {}  # operator -> [consecutive_fails, blocked_until_ts]

    @classmethod
    def _read_identity_file(cls, operator_name: str) -> Optional[dict]:
        try:
            safe_name(operator_name)
        except IdentityError:
            return None
        filepath = os.path.join(IDENTITY_DIR, f"{operator_name}.json")
        if not os.path.exists(filepath):
            return None
        with open(filepath, "r") as f:
            return json.load(f)

    @classmethod
    def load_identity_for_user(cls, operator_name: str) -> Optional[dict]:
        """
        Identity block for a logged-in operator. Private keys ("private_key",
        "eth_private_key", "pq_private_key", "pq_sig_private_key") are present ONLY after verify_login().
        """
        data = cls._read_identity_file(operator_name)
        if not data:
            return None
        public_view = {
            k: v for k, v in data.items()
            if k not in (
                "wrapped", "verifier", "kdf", "private_key", "eth_private_key",
                "pq_private_key", "pq_sig_private_key", "hardware_anchor",
            )
        }
        with cls._unlock_lock:
            unlocked = cls._unlocked.get(operator_name)
        if unlocked:
            public_view.update(unlocked)
        return public_view

    @classmethod
    def unlocked_pq_private_for(cls, private_pem: str) -> str:
        """Return the in-memory ML-KEM-768 private key (base64) for an unlocked RSA identity, or ''."""
        if not private_pem:
            return ""
        with cls._unlock_lock:
            for blob in cls._unlocked.values():
                if blob.get("private_key") == private_pem:
                    return blob.get("pq_private_key", "")
        return ""

    @classmethod
    def unlocked_pq_sig_private_for(cls, private_pem: str) -> str:
        """Return the in-memory ML-DSA-65 private key (base64) for an unlocked RSA identity, or ''."""
        if not private_pem:
            return ""
        with cls._unlock_lock:
            for blob in cls._unlocked.values():
                if blob.get("private_key") == private_pem:
                    return blob.get("pq_sig_private_key", "")
        return ""

    @classmethod
    def _unlocked_operator_for(cls, private_pem: str) -> Optional[str]:
        if not private_pem:
            return None
        with cls._unlock_lock:
            for op, blob in cls._unlocked.items():
                if blob.get("private_key") == private_pem:
                    return op
        return None

    @classmethod
    def _prekeys_path(cls, operator_name: str) -> str:
        return os.path.join(IDENTITY_DIR, f"{safe_name(operator_name)}.prekeys.enc")

    @classmethod
    def _load_prekeys(cls, operator_name: str) -> dict:
        with cls._unlock_lock:
            pk_key = cls._prekey_keys.get(operator_name)
        if not pk_key:
            return {}
        path = cls._prekeys_path(operator_name)
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r") as f:
                enc = json.load(f)
            pt = AESGCM(pk_key).decrypt(
                bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), f"prekeys|{operator_name}".encode()
            )
            data = json.loads(pt)
            return data if isinstance(data, dict) else {}
        except Exception as exc:
            logger.warning("[Security] Could not decrypt prekey store for '%s': %s", operator_name, exc)
            return {}

    @classmethod
    def _save_prekeys(cls, operator_name: str, store: dict) -> None:
        with cls._unlock_lock:
            pk_key = cls._prekey_keys.get(operator_name)
        if not pk_key:
            raise IdentityError("Identity is locked.")
        nonce = os.urandom(12)
        ct = AESGCM(pk_key).encrypt(nonce, json.dumps(store).encode(), f"prekeys|{operator_name}".encode())
        _atomic_write_json(cls._prekeys_path(operator_name), {"nonce": nonce.hex(), "ct": ct.hex()})

    @classmethod
    def _delivery_token_path(cls, operator_name: str) -> str:
        return os.path.join(IDENTITY_DIR, f"{safe_name(operator_name)}.delivery_token.enc")

    @classmethod
    def get_delivery_token(cls, operator_name: str) -> str:
        """Return this unlocked operator's locally persisted Sealed Sender delivery token, or ''."""
        with cls._unlock_lock:
            pk_key = cls._prekey_keys.get(operator_name)
        if not pk_key:
            return ""
        path = cls._delivery_token_path(operator_name)
        if not os.path.exists(path):
            return ""
        try:
            with open(path, "r") as f:
                enc = json.load(f)
            pt = AESGCM(pk_key).decrypt(
                bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), f"delivery_token|{operator_name}".encode()
            )
            return validate_delivery_token(json.loads(pt).get("token", ""))
        except Exception as exc:
            logger.warning("[Security] Could not decrypt delivery token for '%s': %s", operator_name, exc)
            return ""

    @classmethod
    def set_delivery_token(cls, operator_name: str, token: str) -> None:
        """Persist this unlocked operator's Sealed Sender delivery token AES-256-GCM encrypted at rest."""
        tok = validate_delivery_token(token)
        with cls._unlock_lock:
            pk_key = cls._prekey_keys.get(operator_name)
        if not pk_key:
            raise IdentityError("Identity is locked.")
        path = cls._delivery_token_path(operator_name)
        if not tok:
            if os.path.exists(path):
                os.remove(path)
            return
        nonce = os.urandom(12)
        ct = AESGCM(pk_key).encrypt(nonce, json.dumps({"token": tok}).encode(), f"delivery_token|{operator_name}".encode())
        _atomic_write_json(path, {"nonce": nonce.hex(), "ct": ct.hex()})

    @classmethod
    def generate_prekey_bundle(cls, operator_name: str, count: int = 10) -> list[dict]:
        """
        Generate `count` signed one-time ephemeral (X25519 + ML-KEM-768) prekeys for forward-secret Mode 4 transfers.
        Private halves are saved AES-256-GCM encrypted in `{operator}.prekeys.enc`; returns public signed records.
        """
        import engine
        from cryptography.hazmat.primitives.asymmetric import padding as _asym_pad, x25519
        if not engine.pq_available():
            return []
        ident = cls.load_identity_for_user(operator_name)
        if not (ident and ident.get("private_key")):
            raise IdentityError("Identity must be unlocked to generate prekeys.")
        rsa_priv = serialization.load_pem_private_key(ident["private_key"].encode("utf-8"), password=None)
        pq_sig_priv_raw = (
            base64.b64decode(ident["pq_sig_private_key"], validate=True)
            if (ident.get("pq_sig_private_key") and engine.pq_sig_available()) else b""
        )
        public_bundle = []
        new_entries = {}
        for _ in range(max(1, min(count, 50))):
            pid = secrets.token_hex(8)
            x_priv = x25519.X25519PrivateKey.generate()
            x_priv_raw = x_priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            x_pub_raw = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            pq_pub_raw, pq_priv_raw = engine.pq_keygen()
            x_pub_b64 = base64.b64encode(x_pub_raw).decode()
            pq_pub_b64 = base64.b64encode(pq_pub_raw).decode()
            canon_msg = prekey_canonical(operator_name, pid, x_pub_b64, pq_pub_b64)
            sig = rsa_priv.sign(
                canon_msg,
                _asym_pad.PSS(mgf=_asym_pad.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
            new_entries[pid] = {
                "x25519_priv": base64.b64encode(x_priv_raw).decode(),
                "pq_priv": base64.b64encode(pq_priv_raw).decode(),
            }
            rec = {
                "prekey_id": pid,
                "x25519_pub": x_pub_b64,
                "pq_pub": pq_pub_b64,
                "sig": base64.b64encode(sig).decode(),
            }
            if pq_sig_priv_raw:
                pq_sig = engine.pq_sig_sign(pq_sig_priv_raw, canon_msg)
                rec["pq_sig"] = base64.b64encode(pq_sig).decode()
            public_bundle.append(rec)
        with cls._prekey_io_lock:
            store = cls._load_prekeys(operator_name)
            store.update(new_entries)
            cls._save_prekeys(operator_name, store)
        return public_bundle

    @classmethod
    def resolve_prekey(cls, operator_name: str, prekey_id: str) -> Optional[tuple[bytes, bytes]]:
        with cls._prekey_io_lock:
            entry = cls._load_prekeys(operator_name).get(prekey_id)
        if not entry:
            return None
        return (
            base64.b64decode(entry["x25519_priv"], validate=True),
            base64.b64decode(entry["pq_priv"], validate=True),
        )

    @classmethod
    def consume_prekey(cls, operator_name: str, prekey_id: str) -> bool:
        """Permanently delete a consumed one-time prekey so past Mode 4 packages cannot be decrypted later."""
        with cls._prekey_io_lock:
            store = cls._load_prekeys(operator_name)
            if prekey_id not in store:
                return False
            store.pop(prekey_id, None)
            cls._save_prekeys(operator_name, store)
            return True

    @classmethod
    def unlocked_prekey_resolver_for(cls, private_pem: str):
        op = cls._unlocked_operator_for(private_pem)
        if not op:
            return None
        return lambda pid: cls.resolve_prekey(op, pid)

    @classmethod
    def unlocked_prekey_consumer_for(cls, private_pem: str):
        op = cls._unlocked_operator_for(private_pem)
        if not op:
            return None
        return lambda pid: cls.consume_prekey(op, pid)

    @classmethod
    def generate_revocation_cert(cls, operator_name: str) -> dict:
        """
        Generate an offline emergency revocation certificate signed by the unlocked RSA key.
        Store safely offline; can revoke the relay account later even if the card/key is lost or stolen.
        """
        import time as _time
        from cryptography.hazmat.primitives.asymmetric import padding as _asym_pad
        ident = cls.load_identity_for_user(operator_name)
        if not (ident and ident.get("private_key") and ident.get("public_key")):
            raise IdentityError("Identity must be unlocked to generate a revocation certificate.")
        fp = public_key_fingerprint(ident["public_key"])
        issued_at = int(_time.time())
        msg = f"ANSX-REVOKE-v1\n{operator_name}\n{fp}\n{issued_at}".encode("utf-8")
        key = serialization.load_pem_private_key(ident["private_key"].encode("utf-8"), password=None)
        sig = key.sign(msg, _asym_pad.PSS(mgf=_asym_pad.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return {
            "type": "ANSX-REVOKE-v1",
            "username": operator_name,
            "fingerprint": fp,
            "issued_at": issued_at,
            "sig": base64.b64encode(sig).decode(),
        }

    @classmethod
    def rotate_identity_keys(cls, operator_name: str, nfc_seed: str) -> tuple[str, dict]:
        """
        Generate fresh RSA-4096 + ML-KEM-768 + ML-DSA-65 keys for `operator_name`, re-wrap under a fresh
        Argon2id anchor, clear old prekeys, and return `(old_private_pem, new_identity_dict)`.
        """
        import time as _time
        with cls._unlock_lock:
            rec = cls._failed_logins.get(operator_name)
            if rec and _time.monotonic() < float(rec[1]):
                raise IdentityError("Too many failed attempts; wait before retrying key rotation.")
        data = cls._read_identity_file(operator_name)
        if not data or data.get("version") != _IDENTITY_VERSION:
            raise IdentityError("Identity not found.")
        anchor = cls._matching_anchor(data, nfc_seed)
        if anchor is None:
            with cls._unlock_lock:
                fails, _ = cls._failed_logins.get(operator_name, [0, 0.0])
                fails = int(fails) + 1
                wait = float(min(30, 1 << (fails - 3))) if fails >= 3 else 0.0
                cls._failed_logins[operator_name] = [fails, _time.monotonic() + wait]
            raise IdentityError("Invalid credentials for key rotation.")
        with cls._unlock_lock:
            cls._failed_logins.pop(operator_name, None)
        old_blob = cls._unwrap(cls._subkey(anchor, b"ANSX wrap"), operator_name, data["vault_id"], data["wrapped"])
        old_priv_pem = old_blob["private_key"]

        new_rsa = rsa.generate_private_key(public_exponent=_RSA_PUBLIC_EXP, key_size=_RSA_KEY_SIZE)
        new_priv_pem = new_rsa.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode("utf-8")
        new_pub_pem = new_rsa.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
        pq_pub, pq_priv = _generate_pq_keypair()
        pq_sig_pub, pq_sig_priv = _generate_pq_sig_keypair()

        new_salt = os.urandom(32)
        kdf_spec = cls._default_kdf_spec(new_salt)
        new_anchor = cls._derive_anchor(nfc_seed, new_salt, kdf_spec)
        new_blob = {"private_key": new_priv_pem}
        if pq_priv:
            new_blob["pq_private_key"] = pq_priv
        if pq_sig_priv:
            new_blob["pq_sig_private_key"] = pq_sig_priv

        data["public_key"] = new_pub_pem
        data["pq_public_key"] = pq_pub
        data["pq_sig_public_key"] = pq_sig_pub
        data["kdf"] = kdf_spec
        data["verifier"] = cls._subkey(new_anchor, b"ANSX verify").hex()
        data["wrapped"] = cls._wrap(
            cls._subkey(new_anchor, b"ANSX wrap"), operator_name, data["vault_id"], new_blob
        )
        _atomic_write_json(os.path.join(IDENTITY_DIR, f"{operator_name}.json"), data)
        # Purge stale prekeys bound to the old identity key, and re-encrypt any saved delivery token under new_anchor
        with cls._prekey_io_lock:
            existing_dtok = ""
            dtok_path = cls._delivery_token_path(operator_name)
            if os.path.exists(dtok_path):
                try:
                    with open(dtok_path, "r") as f:
                        enc = json.load(f)
                    pt = AESGCM(cls._subkey(anchor, b"ANSX prekeys")).decrypt(
                        bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), f"delivery_token|{operator_name}".encode()
                    )
                    existing_dtok = validate_delivery_token(json.loads(pt).get("token", ""))
                except Exception:
                    existing_dtok = ""
            pk_path = cls._prekeys_path(operator_name)
            if os.path.exists(pk_path):
                os.remove(pk_path)
            new_pk_key = cls._subkey(new_anchor, b"ANSX prekeys")
            with cls._unlock_lock:
                cls._unlocked[operator_name] = new_blob
                cls._prekey_keys[operator_name] = new_pk_key
            if existing_dtok:
                nn = os.urandom(12)
                nct = AESGCM(new_pk_key).encrypt(
                    nn, json.dumps({"token": existing_dtok}).encode(), f"delivery_token|{operator_name}".encode()
                )
                _atomic_write_json(dtok_path, {"nonce": nn.hex(), "ct": nct.hex()})
        _sync_native_kv_store(operator_name, new_blob)
        return old_priv_pem, cls.load_identity_for_user(operator_name) or {}

    @classmethod
    def auth_mode(cls, operator_name: str) -> str:
        """"nfc" (card) or "passphrase". Legacy identities are card-based."""
        data = cls._read_identity_file(operator_name)
        return (data or {}).get("auth", "nfc")

    @classmethod
    def is_unlocked(cls, operator_name: str) -> bool:
        with cls._unlock_lock:
            return operator_name in cls._unlocked

    @classmethod
    def lock(cls, operator_name: Optional[str] = None) -> None:
        """Forget decrypted private keys and wipe mlock()-backed native key custody slots."""
        with cls._unlock_lock:
            if operator_name is None:
                cls._unlocked.clear()
                cls._prekey_keys.clear()
                cls._failed_logins.clear()
            else:
                cls._unlocked.pop(operator_name, None)
                cls._prekey_keys.pop(operator_name, None)
                cls._failed_logins.pop(operator_name, None)
        _wipe_native_kv(operator_name)

    @classmethod
    def delete_identity(cls, operator_name: str) -> bool:
        """Deletes the identity block, prekey store, and delivery token for the operator, wiping them from the device."""
        try:
            safe_name(operator_name)
        except IdentityError:
            return False
        filepath = os.path.join(IDENTITY_DIR, f"{operator_name}.json")
        pk_path = os.path.join(IDENTITY_DIR, f"{operator_name}.prekeys.enc")
        dtok_path = os.path.join(IDENTITY_DIR, f"{operator_name}.delivery_token.enc")
        cls.lock(operator_name)
        try:
            with cls._prekey_io_lock:
                for p in (pk_path, dtok_path):
                    if os.path.exists(p):
                        os.remove(p)
            if os.path.exists(filepath):
                os.remove(filepath)
                logger.info("Identity '%s' wiped from device.", operator_name)
                return True
        except Exception as e:
            logger.error("Failed to delete identity '%s': %s", operator_name, e)
        return False

    @classmethod
    def login_backoff_remaining(cls, operator_name: str) -> float:
        """Seconds remaining before another login attempt for `operator_name` is permitted."""
        import time as _time
        with cls._unlock_lock:
            rec = cls._failed_logins.get(operator_name)
            if not rec:
                return 0.0
            return max(0.0, float(rec[1]) - _time.monotonic())

    @classmethod
    def verify_login(cls, operator_name: str, nfc_seed: str) -> bool:
        """
        Verifies the NFC seed / passphrase AND unwraps the operator's private keys into memory.
        Applies an in-process UI convenience backoff after 3+ consecutive failures (resets on restart;
        offline brute-force resistance is provided by Argon2id 64 MiB + OS Keychain platform_secret).
        """
        import time as _time
        with cls._unlock_lock:
            rec = cls._failed_logins.get(operator_name)
            if rec and _time.monotonic() < float(rec[1]):
                logger.warning("[Security] Login throttled for '%s' (too many failed attempts).", operator_name)
                return False

        def _fail() -> bool:
            with cls._unlock_lock:
                fails, _ = cls._failed_logins.get(operator_name, [0, 0.0])
                fails = int(fails) + 1
                wait = float(min(30, 1 << (fails - 3))) if fails >= 3 else 0.0
                cls._failed_logins[operator_name] = [fails, _time.monotonic() + wait]
            return False

        data = cls._read_identity_file(operator_name)
        if not data or not nfc_seed:
            return _fail()

        if data.get("version") == _IDENTITY_VERSION:
            anchor = cls._matching_anchor(data, nfc_seed)
            if anchor is None:
                return _fail()
            try:
                secret_blob = cls._unwrap(cls._subkey(anchor, b"ANSX wrap"), operator_name, data["vault_id"], data["wrapped"])
            except Exception:
                logger.error("[Security] Identity file for '%s' failed authentication.", operator_name)
                return _fail()

            need_kdf_upgrade = (_Argon2id is not None and (data.get("kdf") or {}).get("alg") != "Argon2id")
            need_pq_backfill = not (data.get("pq_public_key") and secret_blob.get("pq_private_key"))
            need_pq_sig_backfill = not (data.get("pq_sig_public_key") and secret_blob.get("pq_sig_private_key"))
            active_anchor = anchor
            if need_kdf_upgrade or need_pq_backfill or need_pq_sig_backfill:
                changed = False
                if need_pq_backfill:
                    pq_pub, pq_priv = _generate_pq_keypair()
                    if pq_pub and pq_priv:
                        data["pq_public_key"] = pq_pub
                        secret_blob["pq_private_key"] = pq_priv
                        changed = True
                if need_pq_sig_backfill:
                    pq_sig_pub, pq_sig_priv = _generate_pq_sig_keypair()
                    if pq_sig_pub and pq_sig_priv:
                        data["pq_sig_public_key"] = pq_sig_pub
                        secret_blob["pq_sig_private_key"] = pq_sig_priv
                        changed = True
                if need_kdf_upgrade or changed:
                    with cls._prekey_io_lock:
                        old_pk_key = cls._subkey(anchor, b"ANSX prekeys")
                        pk_path = cls._prekeys_path(operator_name)
                        existing_prekeys = None
                        if os.path.exists(pk_path):
                            try:
                                with open(pk_path, "r") as f:
                                    enc = json.load(f)
                                existing_prekeys = json.loads(AESGCM(old_pk_key).decrypt(
                                    bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), f"prekeys|{operator_name}".encode()
                                ))
                            except Exception:
                                existing_prekeys = None
                        dtok_path = cls._delivery_token_path(operator_name)
                        existing_dtok = ""
                        if os.path.exists(dtok_path):
                            try:
                                with open(dtok_path, "r") as f:
                                    denc = json.load(f)
                                existing_dtok = validate_delivery_token(json.loads(AESGCM(old_pk_key).decrypt(
                                    bytes.fromhex(denc["nonce"]), bytes.fromhex(denc["ct"]),
                                    f"delivery_token|{operator_name}".encode(),
                                )).get("token", ""))
                            except Exception:
                                existing_dtok = ""
                        new_salt = os.urandom(32)
                        kdf_spec = cls._default_kdf_spec(new_salt)
                        active_anchor = cls._derive_anchor(nfc_seed, new_salt, kdf_spec)
                        data["kdf"] = kdf_spec
                        data["verifier"] = cls._subkey(active_anchor, b"ANSX verify").hex()
                        data["wrapped"] = cls._wrap(
                            cls._subkey(active_anchor, b"ANSX wrap"), operator_name, data["vault_id"], secret_blob
                        )
                        _atomic_write_json(os.path.join(IDENTITY_DIR, f"{operator_name}.json"), data)
                        new_pk_key = cls._subkey(active_anchor, b"ANSX prekeys")
                        if existing_prekeys is not None:
                            nn = os.urandom(12)
                            nct = AESGCM(new_pk_key).encrypt(
                                nn, json.dumps(existing_prekeys).encode(), f"prekeys|{operator_name}".encode()
                            )
                            _atomic_write_json(pk_path, {"nonce": nn.hex(), "ct": nct.hex()})
                        if existing_dtok:
                            dn = os.urandom(12)
                            dct = AESGCM(new_pk_key).encrypt(
                                dn, json.dumps({"token": existing_dtok}).encode(), f"delivery_token|{operator_name}".encode()
                            )
                            _atomic_write_json(dtok_path, {"nonce": dn.hex(), "ct": dct.hex()})
                    logger.info("[Security] Upgraded identity '%s' (kdf=%s, pq_kem=%s, pq_sig=%s).",
                                operator_name, kdf_spec["alg"], bool(data.get("pq_public_key")),
                                bool(data.get("pq_sig_public_key")))

            with cls._unlock_lock:
                cls._failed_logins.pop(operator_name, None)
                cls._unlocked[operator_name] = secret_blob
                cls._prekey_keys[operator_name] = cls._subkey(active_anchor, b"ANSX prekeys")
            _sync_native_kv_store(operator_name, secret_blob)
            return True

        ok = cls._migrate_legacy(operator_name, data, nfc_seed)
        if not ok:
            return _fail()
        with cls._unlock_lock:
            cls._failed_logins.pop(operator_name, None)
        return True

    @classmethod
    def _matching_anchor(cls, data: dict, nfc_seed: str) -> Optional[bytes]:
        """The v2 anchor if `nfc_seed` is this identity's secret, else None. Unlocks nothing."""
        try:
            kdf_spec = data["kdf"]
            anchor = cls._derive_anchor(nfc_seed, bytes.fromhex(kdf_spec["salt"]), kdf_spec)
        except Exception as e:
            logger.error("[Security] Anchor derivation failed: %s", e)
            return None
        if not hmac.compare_digest(cls._subkey(anchor, b"ANSX verify").hex(), data.get("verifier", "")):
            return None
        return anchor

    @classmethod
    def identities_unlocked_by(cls, nfc_seed: str) -> list[str]:
        """
        Card identities on this device that `nfc_seed` opens. Registration checks this before writing a new
        secret to a card, because overwriting the card destroys the only key to those identities.
        """
        if not nfc_seed:
            return []
        found, geo = [], None
        for name in sorted(cls.list_registered_users()):
            data = cls._read_identity_file(name)
            if not data or data.get("auth", "nfc") != "nfc":
                continue
            if data.get("version") == _IDENTITY_VERSION:
                if cls._matching_anchor(data, nfc_seed) is not None:
                    found.append(name)
            elif data.get("hardware_anchor"):
                geo = geo or cls.get_geolocation()           # looked up once, and only if a legacy identity exists
                if any(hmac.compare_digest(cls._legacy_anchor(nfc_seed, g), data["hardware_anchor"])
                       for g in dict.fromkeys((geo, "0.0,0.0"))):
                    found.append(name)
        return found

    @classmethod
    def _migrate_legacy(cls, operator_name: str, data: dict, nfc_seed: str) -> bool:
        stored = data.get("hardware_anchor", "")
        if not stored or "private_key" not in data:
            return False
        if not hmac.compare_digest(cls._legacy_anchor(nfc_seed, cls.get_geolocation()), stored):
            # Older builds fell back to "0.0,0.0" when the geolocation lookup failed.
            if not hmac.compare_digest(cls._legacy_anchor(nfc_seed, "0.0,0.0"), stored):
                return False
        logger.warning("[Security] Migrating legacy identity '%s': encrypting private keys at rest.", operator_name)
        salt = os.urandom(32)
        kdf_spec = cls._default_kdf_spec(salt)
        anchor = cls._derive_anchor(nfc_seed, salt, kdf_spec)
        pq_pub, pq_priv = _generate_pq_keypair()
        pq_sig_pub, pq_sig_priv = _generate_pq_sig_keypair()
        secret_blob = {"private_key": data["private_key"], "eth_private_key": data.get("eth_private_key", "")}
        if pq_priv:
            secret_blob["pq_private_key"] = pq_priv
        if pq_sig_priv:
            secret_blob["pq_sig_private_key"] = pq_sig_priv
        vault_id = data["vault_id"]
        upgraded = {
            "version": _IDENTITY_VERSION, "operator": operator_name, "auth": "nfc", "vault_id": vault_id,
            "public_key": data["public_key"], "pq_public_key": pq_pub, "pq_sig_public_key": pq_sig_pub,
            "eth_address": data.get("eth_address", ""),
            "machine_id": data.get("machine_id", ""), "secret_backend": platform_secret.backend_name(),
            "kdf": kdf_spec,
            "verifier": cls._subkey(anchor, b"ANSX verify").hex(),
            "wrapped": cls._wrap(cls._subkey(anchor, b"ANSX wrap"), operator_name, vault_id, secret_blob),
        }
        _atomic_write_json(os.path.join(IDENTITY_DIR, f"{operator_name}.json"), upgraded)
        with cls._unlock_lock:
            cls._unlocked[operator_name] = secret_blob
            cls._prekey_keys[operator_name] = cls._subkey(anchor, b"ANSX prekeys")
        _sync_native_kv_store(operator_name, secret_blob)
        return True

    # ─── CONTACT BOOK (PUBLIC KEY EXCHANGE, trust-on-first-use pinning) ─────

    @classmethod
    def export_public_identity(cls, operator_name: str, target_dir: str, include_delivery_token: bool = True) -> str:
        """
        Exports the operator's public key(s) (and optional Sealed Sender delivery token so trusted
        contacts can upload anonymously) into a .ansx_id file. Never exports private keys.
        """
        data = cls.load_identity_for_user(operator_name)
        if not data:
            raise ValueError(f"Operator {operator_name} not found.")
        export_data = {"operator": data["operator"], "public_key": data["public_key"]}
        if data.get("pq_public_key"):
            export_data["pq_public_key"] = data["pq_public_key"]
        if data.get("pq_sig_public_key"):
            export_data["pq_sig_public_key"] = data["pq_sig_public_key"]
        if include_delivery_token:
            dtok = cls.get_delivery_token(operator_name)
            if dtok:
                export_data["delivery_token"] = dtok
        os.makedirs(target_dir, exist_ok=True)
        export_path = os.path.join(target_dir, f"{operator_name}.ansx_id")
        with open(export_path, "w") as f:
            json.dump(export_data, f, indent=4)
        return export_path

    @classmethod
    def _contact_path(cls, name: str) -> str:
        os.makedirs(CONTACTS_DIR, mode=0o700, exist_ok=True)
        return os.path.join(CONTACTS_DIR, f"{safe_name(name)}.json")

    @classmethod
    def get_contact_info(cls, name: str) -> Optional[dict]:
        try:
            path = cls._contact_path(name)
        except IdentityError:
            return None
        if not os.path.exists(path):
            return None
        with open(path) as f:
            info = json.load(f)
        if info.get("operator") and info["operator"] != name:
            return None
        return info

    @classmethod
    def import_contact(cls, ansx_id_path: str, replace_existing: bool = False) -> str:
        """
        Explicit user import of a .ansx_id file. Counts as VERIFIED (delivered out of band).
        Refuses to silently overwrite an existing contact with a DIFFERENT key unless `replace_existing=True`.
        """
        if not os.path.exists(ansx_id_path):
            raise FileNotFoundError("ID file not found.")
        with open(ansx_id_path, "r") as f:
            data = json.load(f)
        if "operator" not in data or "public_key" not in data:
            raise ValueError("Invalid .ansx_id file format.")
        name = safe_name(data["operator"])
        fp = validate_rsa_public_key(data["public_key"])
        pq_pk = validate_pq_public_key(data.get("pq_public_key", ""))
        pq_sig_pk = validate_pq_sig_public_key(data.get("pq_sig_public_key", ""))
        dtok = validate_delivery_token(data.get("delivery_token", ""))
        path = cls._contact_path(name)
        existing_dtok = ""
        if os.path.exists(path):
            with open(path) as f:
                existing = json.load(f)
            if existing.get("fingerprint") != fp and not replace_existing:
                raise IdentityError(
                    f"Contact '{existing.get('operator', name)}' already exists with a different key "
                    f"({existing.get('fingerprint', '')[:17]}… vs {fp[:17]}…)."
                )
            if existing.get("operator") and existing["operator"] != name and not replace_existing:
                raise IdentityError(
                    f"Contact name '{name}' collides with existing contact '{existing['operator']}'."
                )
            if existing.get("fingerprint") == fp:
                existing_dtok = existing.get("delivery_token", "")
        record = {
            "operator": name, "public_key": data["public_key"], "fingerprint": fp,
            "verified": True, "source": "file-import",
        }
        if pq_pk:
            record["pq_public_key"] = pq_pk
        if pq_sig_pk:
            record["pq_sig_public_key"] = pq_sig_pk
        if dtok or existing_dtok:
            record["delivery_token"] = dtok or existing_dtok
        _atomic_write_json(path, record)
        return name

    @classmethod
    def set_contact_delivery_token(cls, name: str, token: str) -> bool:
        """Save or clear a Sealed Sender delivery token on an existing pinned contact."""
        tok = validate_delivery_token(token)
        info = cls.get_contact_info(name)
        if not info:
            return False
        if tok:
            if info.get("delivery_token") == tok:
                return True
            info["delivery_token"] = tok
        else:
            info.pop("delivery_token", None)
        _atomic_write_json(cls._contact_path(name), info)
        return True

    @classmethod
    def pin_discovered_contact(cls, name: str, public_key_pem: str, source: str,
                               pq_public_key: str = "", pq_sig_public_key: str = "") -> str:
        """
        Trust-on-first-use for keys learned from the network (relay / LAN / chain).
          new name        -> stored as unverified
          same key        -> no-op
          DIFFERENT key   -> rejected (possible impersonation / MITM); returns "mismatch"
        Returns "new" | "unchanged" | "mismatch".
        """
        safe_name(name)
        fp = validate_rsa_public_key(public_key_pem)
        pq_pk = validate_pq_public_key(pq_public_key)
        pq_sig_pk = validate_pq_sig_public_key(pq_sig_public_key)
        path = cls._contact_path(name)
        if os.path.exists(path):
            with open(path) as f:
                existing = json.load(f)
            if existing.get("operator") and existing["operator"] != name:
                logger.error("[Trust] Case-colliding contact name %r vs pinned %r. Rejected.",
                             name, existing.get("operator"))
                return "mismatch"
            if existing.get("fingerprint") == fp:
                if pq_pk and existing.get("pq_public_key") and existing["pq_public_key"] != pq_pk:
                    logger.error("[Trust] PQ KEM KEY MISMATCH for '%s'. Rejected.", name)
                    return "mismatch"
                if pq_sig_pk and existing.get("pq_sig_public_key") and existing["pq_sig_public_key"] != pq_sig_pk:
                    logger.error("[Trust] PQ SIG KEY MISMATCH for '%s'. Rejected.", name)
                    return "mismatch"
                return "unchanged"
            logger.error("[Trust] KEY MISMATCH for '%s': pinned %s, network offered %s (%s). Rejected.",
                         name, existing.get("fingerprint"), fp, source)
            return "mismatch"
        record = {
            "operator": name, "public_key": public_key_pem, "fingerprint": fp,
            "verified": False, "source": source,
        }
        if pq_pk:
            record["pq_public_key"] = pq_pk
        if pq_sig_pk:
            record["pq_sig_public_key"] = pq_sig_pk
        _atomic_write_json(cls._contact_path(name), record)
        return "new"

    @classmethod
    def update_rotated_contact(cls, name: str, public_key_pem: str, expected_prev_fp: str,
                               pq_public_key: str = "", pq_sig_public_key: str = "") -> bool:
        """
        Update a pinned contact's key ONLY after the caller has cryptographically verified
        a valid Key Transparency `rotate` transition from `expected_prev_fp` to the new key.
        """
        safe_name(name)
        new_fp = validate_rsa_public_key(public_key_pem)
        pq_pk = validate_pq_public_key(pq_public_key)
        pq_sig_pk = validate_pq_sig_public_key(pq_sig_public_key)
        info = cls.get_contact_info(name)
        if not info or info.get("fingerprint") != expected_prev_fp:
            return False
        info["previous_fingerprint"] = expected_prev_fp
        info["public_key"] = public_key_pem
        info["fingerprint"] = new_fp
        info["source"] = info.get("source", "relay") + "+kt-rotated"
        if pq_pk:
            info["pq_public_key"] = pq_pk
        else:
            info.pop("pq_public_key", None)
        if pq_sig_pk:
            info["pq_sig_public_key"] = pq_sig_pk
        else:
            info.pop("pq_sig_public_key", None)
        _atomic_write_json(cls._contact_path(name), info)
        return True

    @classmethod
    def set_verified(cls, name: str) -> bool:
        """Mark a pinned contact as verified (the user compared fingerprints out of band)."""
        info = cls.get_contact_info(name)
        if not info:
            return False
        info["verified"] = True
        info["source"] = info.get("source", "") + "+fingerprint-confirmed"
        _atomic_write_json(cls._contact_path(name), info)
        return True

    @classmethod
    def remove_contact(cls, name: str) -> bool:
        try:
            path = cls._contact_path(name)
        except IdentityError:
            return False
        if os.path.exists(path):
            os.remove(path)
            return True
        return False

    @classmethod
    def list_contact_info(cls) -> list[dict]:
        os.makedirs(CONTACTS_DIR, mode=0o700, exist_ok=True)
        out = []
        for f_name in sorted(os.listdir(CONTACTS_DIR)):
            if f_name.endswith(".json"):
                try:
                    with open(os.path.join(CONTACTS_DIR, f_name)) as f:
                        out.append(json.load(f))
                except Exception:
                    continue
        return out

    @classmethod
    def get_contacts(cls) -> dict[str, str]:
        """Returns {operator_name: public_key} for all pinned contacts."""
        os.makedirs(CONTACTS_DIR, mode=0o700, exist_ok=True)
        contacts = {}
        for f_name in os.listdir(CONTACTS_DIR):
            if f_name.endswith(".json"):
                try:
                    with open(os.path.join(CONTACTS_DIR, f_name), "r") as f:
                        data = json.load(f)
                    contacts[data["operator"]] = data["public_key"]
                except Exception:
                    continue
        return contacts


class VaultLedger:
    """The operator's list of protected files (one entry per secure package)."""
    LEDGER_FILE = os.path.join(BASE_DIR, "vault_ledger.json")

    @classmethod
    def load(cls, owner: Optional[str] = None) -> list[dict]:
        """All entries, or only those belonging to `owner` (entries from older versions have no owner and stay visible)."""
        items = cls._load_all()
        if owner is None:
            return items
        return [it for it in items if it.get("owner") in (owner, None)]

    @classmethod
    def _load_all(cls) -> list[dict]:
        if not os.path.exists(cls.LEDGER_FILE):
            return []
        try:
            with open(cls.LEDGER_FILE, "r") as f:
                items = json.load(f)
        except Exception as e:
            logger.warning("Failed to load vault ledger: %s", e)
            return []
        for it in items:                                  # entries written by older versions
            it.setdefault("id", hashlib.sha256(it.get("ghost_map_path", "").encode()).hexdigest()[:12])
        return items

    @classmethod
    def save(cls, ledger: list[dict]) -> None:
        os.makedirs(os.path.dirname(cls.LEDGER_FILE), mode=0o700, exist_ok=True)
        _atomic_write_json(cls.LEDGER_FILE, ledger)

    @classmethod
    def add_entry(cls, original_filename: str, ghost_map_path: str, date_vaulted: str,
                  size: Optional[int] = None, storage: Optional[dict] = None, owner: Optional[str] = None) -> dict:
        entry = {
            "id": secrets.token_hex(6),
            "owner": owner,
            "original_filename": original_filename,
            "ghost_map_path": ghost_map_path,
            "date_vaulted": date_vaulted,
            "size": size,
            "storage": storage or {},
        }
        ledger = cls._load_all()
        ledger.insert(0, entry)
        cls.save(ledger)
        return entry

    @classmethod
    def get(cls, entry_id: str) -> Optional[dict]:
        return next((e for e in cls._load_all() if e["id"] == entry_id), None)

    @classmethod
    def update_entry_path(cls, entry_id: str, new_path: str, owner: Optional[str] = None) -> bool:
        """Atomically point an existing vault ledger entry to a newly re-sealed package path."""
        ledger = cls._load_all()
        for entry in ledger:
            if entry["id"] == entry_id:
                if owner is not None and entry.get("owner") not in (None, owner):
                    return False
                entry["ghost_map_path"] = new_path
                cls.save(ledger)
                return True
        return False

    @classmethod
    def remove_entry(cls, entry_id: str, delete_file: bool = True, owner: Optional[str] = None) -> bool:
        ledger = cls._load_all()
        target = next((e for e in ledger if e["id"] == entry_id), None)
        if target is None:
            return False
        if owner is not None and target.get("owner") not in (None, owner):
            return False
        keep = [e for e in ledger if e["id"] != entry_id]
        if delete_file:
            try:
                os.remove(target["ghost_map_path"])
            except OSError:
                pass
        cls.save(keep)
        return True
