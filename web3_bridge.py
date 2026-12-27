"""
ANSX Identity Mesh Bridge
Connects the Vault application to the ANSX Sovereign Identity Relay node
with Key Transparency verification and local disk-cache fallback.
"""
import os
import json
import logging
import threading
import time
import urllib.parse

logger = logging.getLogger(__name__)

# Public key registry — used ONLY for identity discovery, NOT for NFC auth.
# NFC authentication is 100% local hardware. The relay just stores public keys.
import relay_config

RELAY_URL = relay_config.get_relay_url()   # kept for backwards compatibility; use relay_config at call time

_REGISTRY_PATH = os.path.expanduser("~/.ansx_vault/network_registry.json")
_REGISTRY_LOCK = threading.Lock()

WEB3_ENGINE = None


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _relay_get(path: str) -> dict:
    import requests
    url = f"{relay_config.get_relay_url()}{path}"
    if not url.startswith(("https://", "http://")):
        raise ValueError("Invalid relay URL scheme.")
    r = requests.get(url, headers={"User-Agent": "ANSxVault/2.0"}, timeout=5, allow_redirects=False)
    if 300 <= r.status_code < 400:
        raise ValueError("Relay returned an unexpected HTTP redirect (blocked for security).")
    r.raise_for_status()
    return r.json()


def _relay_post(path: str, payload: dict) -> dict:
    import requests
    url = f"{relay_config.get_relay_url()}{path}"
    if not url.startswith(("https://", "http://")):
        raise ValueError("Invalid relay URL scheme.")
    r = requests.post(url, json=payload, headers={"User-Agent": "ANSxVault/2.0"}, timeout=5, allow_redirects=False)
    if 300 <= r.status_code < 400:
        raise ValueError("Relay returned an unexpected HTTP redirect (blocked for security).")
    r.raise_for_status()
    return r.json()


# ─── Disk-persisted local cache ───────────────────────────────────────────────

def _load_cache() -> dict:
    try:
        if os.path.exists(_REGISTRY_PATH):
            with open(_REGISTRY_PATH) as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _save_cache(reg: dict) -> None:
    tmp = ""
    try:
        os.makedirs(os.path.dirname(_REGISTRY_PATH), mode=0o700, exist_ok=True)
        tmp = f"{_REGISTRY_PATH}.tmp.{os.urandom(6).hex()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(reg, f, indent=2)
        os.replace(tmp, _REGISTRY_PATH)
    except Exception as e:
        logger.warning("Cache save failed: %s", e)
    finally:
        if tmp and os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _merge_into_cache(username: str, public_key: str, ip: str = ""):
    with _REGISTRY_LOCK:
        reg = _load_cache()
        reg[username] = {"public_key": public_key, "ip": ip}
        _save_cache(reg)


# ─── Pin discovered peers (trust-on-first-use) ───────────────────────────────

def _save_to_contacts(username: str, public_key: str, source: str = "network",
                      pq_public_key: str = "", pq_sig_public_key: str = "") -> str:
    """
    Records a peer learned from the relay as an UNVERIFIED pinned contact. A later,
    different key for the same name is rejected (see SecurityCore.pin_discovered_contact).
    Returns "new" | "unchanged" | "mismatch" | "invalid".
    """
    try:
        from security_core import SecurityCore
        return SecurityCore.pin_discovered_contact(
            username, public_key, source,
            pq_public_key=pq_public_key, pq_sig_public_key=pq_sig_public_key,
        )
    except Exception as e:
        logger.warning("[Trust] Ignoring invalid peer record for %r: %s", username, e)
        return "invalid"


# ─── Main Engine ──────────────────────────────────────────────────────────────

class ANSXMeshEngine:
    """
    Connects to the ANSX Sovereign Identity Relay for global PKI discovery & Key Transparency.
    Falls back to the local disk cache when the relay is unreachable.
    """

    def __init__(self):
        self._ok_val, self._ok_at, self._ok_url = False, 0.0, ""
        if self._relay_ok:
            logger.info("[Mesh] Connected to relay at %s", relay_config.get_relay_url())
        else:
            logger.warning("[Mesh] Relay unreachable, operating in offline cache mode.")

    @property
    def _relay_ok(self) -> bool:
        """Reachability, re-checked at most every 10 s and whenever the relay address changes."""
        url, now = relay_config.get_relay_url(), time.time()
        if url != self._ok_url or now - self._ok_at > 10:
            self._ok_val, self._ok_at, self._ok_url = self._ping_relay(), now, url
        return self._ok_val

    def _ping_relay(self) -> bool:
        try:
            _relay_get("/")
            return True
        except Exception:
            return False

    def register_identity(self, username: str, public_key: str, private_pem: str = "", ip_address: str = "",
                          pq_public_key: str = "", pq_sig_public_key: str = ""):
        """
        Publish this operator's public key to the relay. The request is SELF-SIGNED with the private
        key (proof of possession), so nobody can register a key they do not hold, and a taken name
        cannot be overwritten. Always also remembered locally in the cache.
        """
        _merge_into_cache(username, public_key, ip_address or "")
        if not (self._relay_ok and private_pem):
            logger.info("[Mesh] Registered locally only (relay offline or key locked).")
            return
        self.ensure_registered(
            username, public_key, private_pem,
            pq_public_key=pq_public_key, pq_sig_public_key=pq_sig_public_key,
        )

    def ensure_registered(self, username: str, public_key: str, private_pem: str,
                          pq_public_key: str = "", pq_sig_public_key: str = "") -> str:
        """
        Idempotent: registers if the relay has never seen `username`, and refuses to continue if the relay
        already holds a DIFFERENT key for that name. Returns "registered" | "ok" | "conflict" | "offline".
        """
        from relay_client import RelayClient, RelayError
        from security_core import public_key_fingerprint
        client = RelayClient(relay_config.get_relay_url(), username, private_pem, retries=2)
        try:
            existing = client.resolve(username)
            if existing["fingerprint"] != public_key_fingerprint(public_key):
                logger.error("[Mesh] The relay already has a DIFFERENT key for '%s' (%s). Not overwriting.",
                             username, existing["fingerprint"][:17])
                return "conflict"
            client.heartbeat()
            return "ok"
        except RelayError as e:
            if e.status != 404:
                logger.warning("[Mesh] Relay unavailable: %s", e)
                return "offline"
        try:
            client.register(public_key, pq_public_key=pq_public_key, pq_sig_public_key=pq_sig_public_key)
            logger.info("[Mesh] Identity '%s' anchored on the relay.", username)
            return "registered"
        except RelayError as e:
            logger.warning("[Mesh] Registration failed: %s", e)
            return "conflict" if e.status == 409 else "offline"

    def fetch_public_key(self, username: str) -> str:
        from security_core import safe_name
        safe_name(username)
        quoted = urllib.parse.quote(username, safe="")
        # Try relay first
        if self._relay_ok:
            try:
                data = _relay_get(f"/v1/identity/resolve/{quoted}")
                if data.get("status") == "revoked":
                    raise ValueError(f"Identity '{username}' has been REVOKED on the relay — refusing to use.")
                _merge_into_cache(username, data["public_key"], data.get("ip_address", ""))
                return data["public_key"]
            except ValueError:
                raise
            except Exception as e:
                logger.warning("[Mesh] Relay resolve failed, using cache: %s", e)

        # Fall back to local relay cache
        cache = _load_cache()
        entry = cache.get(username)
        if not entry:
            raise ValueError(f"Operator '{username}' not found on the ANSX Identity Mesh.")
        return entry["public_key"]

    def _verify_kt_rotation(self, username: str, pinned_pub_pem: str, old_fp: str, new_fp: str,
                            new_pq_pk: str = "", new_pq_sig_pk: str = "") -> bool:
        """
        Verify against the relay's signed Key Transparency log AND the contact's own pinned OLD public key
        that `username` signed a cryptographic rotation proof (`old_key_sig`) transitioning `old_fp -> new_fp`
        with no revocation. Even a 100%-compromised relay cannot forge `old_key_sig` without the old private key.
        """
        if not (self._relay_ok and pinned_pub_pem):
            return False
        try:
            import base64
            import hashlib
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding as _asym_pad
            import paths
            from relay_client import RelayClient
            client = RelayClient(relay_config.get_relay_url(), retries=0)
            pin_path = os.path.join(paths.vault_home(), "kt_pins.json")
            ok_kt, _, _ = client.verify_transparency_log(pin_store_path=pin_path)
            if not ok_kt:
                return False
            seq = 0
            cur_fp = ""
            matched_rotate = None
            while True:
                page = client._json("GET", f"/v1/transparency/log?since={seq}&limit=500", auth=False)
                entries = page.get("entries") or []
                if not entries:
                    break
                for e in entries:
                    seq = int(e["seq"])
                    if e.get("username") != username:
                        continue
                    ev = e.get("event", "register")
                    if ev == "revoke":
                        return False
                    if ev == "register":
                        cur_fp = e.get("fingerprint", "")
                        matched_rotate = None
                    elif ev == "rotate":
                        if e.get("prev_fp") == old_fp and e.get("fingerprint") == new_fp and cur_fp == old_fp:
                            matched_rotate = e
                        else:
                            matched_rotate = None
                        cur_fp = e.get("fingerprint", "")
                if len(entries) < 500:
                    break
            if not matched_rotate or cur_fp != new_fp:
                return False
            expected_pq_fp = (
                hashlib.sha256(f"{new_pq_pk}|{new_pq_sig_pk}".encode("utf-8")).hexdigest()
                if (new_pq_pk or new_pq_sig_pk) else ""
            )
            entry_pq_fp = matched_rotate.get("pq_fp", "") or ""
            if entry_pq_fp != expected_pq_fp:
                return False
            proof_sig_b64 = matched_rotate.get("proof_sig", "") or ""
            if not proof_sig_b64:
                return False
            proof_msg = f"ANSX-ROTATE-PROOF-v1\n{username}\n{old_fp}\n{new_fp}\n{expected_pq_fp}".encode("utf-8")
            old_pub = serialization.load_pem_public_key(pinned_pub_pem.encode("utf-8"))
            old_pub.verify(
                base64.b64decode(proof_sig_b64, validate=True),
                proof_msg,
                _asym_pad.PSS(mgf=_asym_pad.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
            return True
        except (InvalidSignature, ValueError, TypeError) as exc:
            logger.warning("[Trust] KT rotation cryptographic proof rejected for %r: %s", username, exc)
            return False
        except Exception as exc:
            logger.warning("[Trust] KT rotation verification failed for %r: %s", username, exc)
            return False

    def _verify_kt_pq_commitment(self, username: str, offered_fp: str,
                                 offered_pq: str = "", offered_pq_sig: str = "") -> bool:
        """
        Verify first-contact keys offered by /v1/identity/resolve against the relay's signed
        Key Transparency log so a malicious relay cannot strip post-quantum keys on first contact.
        Fails closed on network/malformed errors and never allows 404 downgrade once a relay is pinned.
        """
        try:
            import hashlib
            import paths
            from relay_client import RelayClient, RelayError
            client = RelayClient(relay_config.get_relay_url(), retries=0)
            pin_path = os.path.join(paths.vault_home(), "kt_pins.json")
            has_existing_pin = False
            if os.path.exists(pin_path):
                try:
                    with open(pin_path, "r") as pf:
                        has_existing_pin = client.base in (json.load(pf) or {})
                except Exception:
                    has_existing_pin = True
            try:
                ok_kt, _, _ = client.verify_transparency_log(pin_store_path=pin_path)
            except RelayError as exc:
                if exc.status == 404 and not has_existing_pin:
                    return True   # legacy relay without KT endpoint (only if never pinned)
                return False
            if not ok_kt:
                return False
            seq = 0
            latest = None
            while True:
                page = client._json("GET", f"/v1/transparency/log?since={seq}&limit=500", auth=False)
                entries = page.get("entries") or []
                if not entries:
                    break
                for e in entries:
                    seq = int(e["seq"])
                    if e.get("username") == username:
                        latest = e
                if len(entries) < 500:
                    break
            if not latest:
                return False
            if latest.get("event") == "revoke":
                return False
            if latest.get("fingerprint") != offered_fp:
                return False
            kt_pq_fp = latest.get("pq_fp", "") or ""
            offered_pq_fp = (
                hashlib.sha256(f"{offered_pq}|{offered_pq_sig}".encode("utf-8")).hexdigest()
                if (offered_pq or offered_pq_sig) else ""
            )
            if kt_pq_fp and kt_pq_fp != offered_pq_fp:
                logger.error(
                    "[Trust] PQ key stripping/mismatch detected for '%s': KT committed %s, relay offered %s.",
                    username, kt_pq_fp[:12], (offered_pq_fp or "none")[:12],
                )
                return False
            return True
        except Exception as exc:
            logger.warning("[Trust] First-contact KT verification failed for %r: %s", username, exc)
            return False

    def resolve_trusted_public_key(self, username: str) -> str:
        """
        The key to encrypt to. If the contact is pinned, the pinned key wins and any different
        key offered by the relay/cache is treated as an attack unless proven by an old-key-signed
        Key Transparency rotation entry. Unknown names are verified against the signed Key
        Transparency log (preventing PQ key stripping) and pinned on first use as UNVERIFIED.
        """
        from security_core import SecurityCore, public_key_fingerprint
        pinned = SecurityCore.get_contact_info(username)
        offered, offered_pq, offered_pq_sig = None, "", ""
        from_relay = False
        if self._relay_ok:
            try:
                from security_core import safe_name
                safe_name(username)
                data = _relay_get(f"/v1/identity/resolve/{urllib.parse.quote(username, safe='')}")
                if data.get("status") == "revoked":
                    raise ValueError(f"Identity '{username}' has been REVOKED on the relay — refusing to send.")
                offered = data["public_key"]
                offered_pq = data.get("pq_public_key", "") or ""
                offered_pq_sig = data.get("pq_sig_public_key", "") or ""
                from_relay = True
                _merge_into_cache(username, offered, data.get("ip_address", ""))
            except ValueError:
                raise
            except Exception:
                offered = None
        if offered is None:
            # Offline cache fallback only (never re-query relay bypassing revocation/KT/PQ verification)
            entry = _load_cache().get(username)
            offered = entry["public_key"] if isinstance(entry, dict) and entry.get("public_key") else None
        if pinned:
            if offered and public_key_fingerprint(offered) != pinned["fingerprint"]:
                new_fp = public_key_fingerprint(offered)
                if self._verify_kt_rotation(
                    username, pinned["public_key"], pinned["fingerprint"], new_fp,
                    offered_pq, offered_pq_sig,
                ):
                    if SecurityCore.update_rotated_contact(
                        username, offered, pinned["fingerprint"],
                        pq_public_key=offered_pq, pq_sig_public_key=offered_pq_sig,
                    ):
                        logger.info("[Trust] Verified Key Transparency rotation for '%s' (%s -> %s).",
                                    username, pinned["fingerprint"][:12], new_fp[:12])
                        return offered
                raise ValueError(
                    f"KEY MISMATCH for '{username}': the network offered a different key than the one you "
                    f"pinned ({pinned['fingerprint'][:17]}…). Possible impersonation — refusing to send.")
            return pinned["public_key"]
        if not offered:
            raise ValueError(f"No public key known for '{username}'.")
        if from_relay and not self._verify_kt_pq_commitment(
            username, public_key_fingerprint(offered), offered_pq, offered_pq_sig
        ):
            raise ValueError(
                f"KEY TRANSPARENCY MISMATCH for '{username}': the relay's offered keys do not match "
                "the signed transparency log (possible post-quantum key stripping)."
            )
        if _save_to_contacts(
            username, offered, "relay", pq_public_key=offered_pq, pq_sig_public_key=offered_pq_sig
        ) == "invalid":
            raise ValueError(f"'{username}' published an invalid key.")
        return offered

    def sync_global_contacts(self, skip_username: str = "", client=None) -> list:
        """
        Pulls registered users from the relay (authenticated via `client` or an unlocked local identity),
        verifies first-contact PQ keys against the signed Key Transparency log, and saves them into
        ~/.ansx_vault/contacts/. Returns the list of usernames synced.
        """
        synced = []
        if self._relay_ok:
            try:
                from relay_client import RelayClient
                from security_core import SecurityCore, public_key_fingerprint, safe_name
                if client is None:
                    with SecurityCore._unlock_lock:
                        first_op = next(iter(SecurityCore._unlocked), None)
                        first_priv = SecurityCore._unlocked[first_op].get("private_key", "") if first_op else ""
                    if first_op and first_priv:
                        client = RelayClient(relay_config.get_relay_url(), first_op, first_priv, retries=1)
                if client is None:
                    return list(_load_cache().keys())
                usernames = client.users()
                for uname in usernames:
                    if uname == skip_username:
                        continue   # don't add yourself as a contact
                    try:
                        safe_name(uname)
                        profile = _relay_get(f"/v1/identity/resolve/{urllib.parse.quote(uname, safe='')}")
                        if profile.get("status") == "revoked":
                            continue
                        pk = profile.get("public_key", "")
                        pq_pk = profile.get("pq_public_key", "") or ""
                        pq_sig_pk = profile.get("pq_sig_public_key", "") or ""
                        ip = profile.get("ip_address", "")
                        if pk:
                            if not SecurityCore.get_contact_info(uname):
                                if not self._verify_kt_pq_commitment(uname, public_key_fingerprint(pk), pq_pk, pq_sig_pk):
                                    logger.warning("[Mesh] Skipping '%s': KT PQ key commitment check failed.", uname)
                                    continue
                            if _save_to_contacts(
                                uname, pk, "relay", pq_public_key=pq_pk, pq_sig_public_key=pq_sig_pk
                            ) in ("new", "unchanged"):
                                _merge_into_cache(uname, pk, ip)
                                synced.append(uname)
                    except Exception:
                        pass
                if synced:
                    logger.info("[Mesh] Synced %d global contacts: %s", len(synced), synced)
                return synced
            except Exception as e:
                logger.warning("[Mesh] sync_global_contacts failed: %s", e)

        return list(_load_cache().keys())

    def get_all_users(self) -> list:
        return self.sync_global_contacts()

    def is_registered(self, username: str) -> bool:
        try:
            from security_core import safe_name
            safe_name(username)
        except Exception:
            return False
        if self._relay_ok:
            try:
                _relay_get(f"/v1/identity/resolve/{urllib.parse.quote(username, safe='')}")
                return True
            except Exception:
                pass
        return username in _load_cache()


def get_web3_engine() -> ANSXMeshEngine:
    global WEB3_ENGINE
    if WEB3_ENGINE is None:
        WEB3_ENGINE = ANSXMeshEngine()
    return WEB3_ENGINE


# Keep old name for compatibility used in security_core.py
ANSXWeb3Engine = ANSXMeshEngine
