"""
ui/controller.py — the application's brain. Widgets display state and call methods here; nothing in a
page talks to the network, the disk layout, or the crypto directly.

  * Every long operation is a `Job` (a cancellable QThread). `job.run()` can be called directly in tests.
  * State changes are announced with Qt signals so any page can subscribe.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import string
from typing import Any, Callable, Optional

from PyQt6.QtCore import QObject, QThread, pyqtSignal

import activity
import paths
import relay_config
import security_core
import vault_service
from security_core import IdentityError, SecurityCore, VaultLedger, public_key_fingerprint
from relay_client import Cancelled as RelayCancelled, RelayClient, RelayError
import transfer

logger = logging.getLogger(__name__)

ProgressFn = Callable[[str, int], None]


# Every started job stays referenced here until its thread has really finished. Qt aborts the whole process if a
# QThread object is destroyed while its thread is still running (e.g. a controller dropped mid-lookup).
RUNNING: set = set()


def wait_for_all_jobs(ms: int = 20000) -> None:
    """Cancel and wait for every job still running anywhere (used at shutdown and between tests)."""
    for j in list(RUNNING):
        j.cancel()
        j.wait(ms)


class Job(QThread):
    """Runs fn(progress, cancelled) off the UI thread. Emits exactly one of succeeded / failed / cancelled."""

    progress = pyqtSignal(str, int)
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(str)
    cancelled = pyqtSignal()

    def __init__(self, fn: Callable[[ProgressFn, Callable[[], bool]], Any], name: str = "job"):
        super().__init__()
        self._fn, self.name, self._cancel = fn, name, False

    def cancel(self) -> None:
        self._cancel = True

    @property
    def is_cancelled(self) -> bool:
        return self._cancel

    def run(self) -> None:
        try:
            result = self._fn(lambda label, pct: self.progress.emit(label, int(pct)), lambda: self._cancel)
        except (vault_service.Cancelled, RelayCancelled):
            self.cancelled.emit()
        except (vault_service.VaultError, IdentityError) as exc:
            self.failed.emit(str(exc))
        except RelayError as exc:
            self.failed.emit(_relay_message(exc))
        except Exception as exc:                                        # never crash the UI thread
            logger.exception("Job %s crashed", self.name)
            self.failed.emit(f"Something went wrong: {exc}")
        else:
            self.succeeded.emit(result)


def _relay_message(exc: RelayError) -> str:
    if exc.status == 0:
        return "Cannot reach the relay. Check your internet connection and the relay address in Settings."
    if exc.status == 401 and "Timestamp" in exc.detail:
        return "Your computer's clock is wrong by more than 2 minutes. Fix the date and time, then try again."
    if exc.status == 404 and "not registered" in exc.detail:
        return "That person is not registered on this relay yet."
    if exc.status == 413:
        return exc.detail
    return exc.detail


def new_card_secret() -> str:
    """16 letters/digits (~95 bits) — exactly one Mifare block."""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(16))


class AppController(QObject):
    session_started = pyqtSignal(str)
    session_ended = pyqtSignal()
    inbox_changed = pyqtSignal(list)
    outbox_changed = pyqtSignal(list)
    relay_state_changed = pyqtSignal(str, str)         # state: connecting|online|offline|conflict|idle, message
    new_transfers = pyqtSignal(list)
    vault_changed = pyqtSignal()
    contacts_changed = pyqtSignal()
    activity_changed = pyqtSignal()
    toast = pyqtSignal(str, str)                       # message, kind: info|success|warning|error
    work_progress = pyqtSignal(str, str, str, int)     # job key, page doing it, label, percent (real work only)
    work_done = pyqtSignal(str)                        # job key

    def __init__(self) -> None:
        super().__init__()
        self.operator: Optional[str] = None
        self.relay: Optional[RelayClient] = None
        self._sync: Optional[transfer.SyncPoller] = None
        self.inbox: list[dict] = []
        self.outbox: list[dict] = []
        self.relay_state, self.relay_message = "idle", ""
        self._jobs: set[Job] = set()
        self._send_resume: dict[tuple, dict] = {}

    # ── job plumbing ─────────────────────────────────────────────────────────
    def run_job(self, job: Job, on_success: Optional[Callable] = None, on_fail: Optional[Callable] = None,
                on_progress: Optional[Callable] = None, on_cancel: Optional[Callable] = None) -> Job:
        """Wire callbacks (they run on the UI thread), keep the job alive, start it."""
        self._jobs.add(job)
        RUNNING.add(job)
        job.finished.connect(lambda j=job: RUNNING.discard(j))   # QThread.finished: the thread has ended
        if on_progress:
            job.progress.connect(on_progress)
        if on_success:
            job.succeeded.connect(on_success)
        if on_fail:
            job.failed.connect(on_fail)
        if on_cancel:
            job.cancelled.connect(on_cancel)
        for sig in (job.succeeded, job.failed, job.cancelled):
            sig.connect(lambda *_a, j=job: self._jobs.discard(j))
        if job.name in self.WORK_JOBS:                      # visible everywhere, not only on the page that started it
            key, page = str(id(job)), getattr(job, "page", "") or self.WORK_PAGES.get(job.name, "home")
            job.progress.connect(lambda label, pct, k=key, p=page: self.work_progress.emit(k, p, label, pct))
            for sig in (job.succeeded, job.failed, job.cancelled):
                sig.connect(lambda *_a, k=key: self.work_done.emit(k))
            self.work_progress.emit(key, page, self.WORK_START.get(job.name, "Working…"), 0)
        job.start()
        return job

    WORK_JOBS = ("protect", "send", "accept", "restore", "open-package", "remove", "rotate", "revoke")
    WORK_PAGES = {"protect": "vault", "restore": "vault", "send": "send", "accept": "inbox", "open-package": "inbox",
                  "remove": "vault", "rotate": "settings", "revoke": "settings"}
    WORK_START = {"protect": "Protecting…", "restore": "Restoring…", "send": "Sending…", "accept": "Receiving…",
                  "open-package": "Opening a package…", "remove": "Deleting from cloud storage…",
                  "rotate": "Rotating encryption keys…", "revoke": "Revoking account on relay…"}

    def busy(self) -> bool:
        """Is work someone would lose still running (protecting, sending, receiving, restoring)? Background lookups
        such as refreshing the directory do not count."""
        return any(j.isRunning() and j.name in self.WORK_JOBS for j in list(self._jobs))

    def wait_for_jobs(self, ms: int = 5000) -> None:
        for j in list(self._jobs):
            j.cancel()
            j.wait(ms)

    # ── identities ───────────────────────────────────────────────────────────
    def operators(self) -> list[str]:
        return sorted(SecurityCore.list_registered_users())

    def auth_mode(self, name: str) -> str:
        return SecurityCore.auth_mode(name)

    def reader_connected(self) -> bool:
        """Cheap and non-blocking: is a plausible reader plugged in? (The real handshake happens on use.)"""
        try:
            import nfc_serial
            return nfc_serial.reader_status() in ("connected", "found")
        except Exception:
            return False

    def make_register_job(self, name: str, auth: str, passphrase: str = "") -> Job:
        """Create an identity. For a card: write a fresh secret to the card first, then derive keys from it."""
        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> str:
            secret = passphrase
            if auth == "nfc":
                progress("Hold a blank card on the reader…", 10)
                import nfc_serial
                bridge = nfc_serial.get_shared_bridge()
                if not bridge.is_connected():
                    raise IdentityError("No card reader found. Plug it in (or choose the passphrase option).")
                try:
                    current = bridge.read_payload_from_tag(timeout=45, cancelled=cancelled)
                except nfc_serial.ReaderError as exc:
                    raise IdentityError(str(exc)) from exc
                if cancelled():
                    raise vault_service.Cancelled("Cancelled.")
                if current is None:
                    raise IdentityError("Could not read the card. Hold a Mifare Classic card flat on the reader and try again.")
                progress("Checking the card is not already in use…", 20)
                taken = SecurityCore.identities_unlocked_by(current)
                if taken:
                    who = ", ".join(f"'{t}'" for t in taken)
                    raise IdentityError(
                        f"This card already unlocks {who}. Writing a new identity to it would erase that key and lock "
                        f"{who} out for good. Use a different blank card.")
                progress("Writing your card… keep it on the reader", 30)
                secret = new_card_secret()
                try:
                    written = bridge.write_payload_to_tag(secret, timeout=45, same_card=True)
                except nfc_serial.ReaderError as exc:
                    raise IdentityError(str(exc)) from exc
                if not written:
                    raise IdentityError("Could not write to the card. Keep it on the reader and try again.")
            progress("Creating your encryption keys… (a few seconds)", 45)
            SecurityCore.establish_identity(name, secret, auth=auth)
            return name
        return Job(work, "register")

    def make_login_job(self, name: str, passphrase: str = "") -> Job:
        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> str:
            secret = passphrase
            if SecurityCore.auth_mode(name) == "nfc":
                progress("Hold your card on the reader…", 10)
                import nfc_serial
                bridge = nfc_serial.get_shared_bridge()
                if not bridge.is_connected():
                    raise IdentityError("No card reader found. Plug it in and try again.")
                try:
                    secret = bridge.read_payload_from_tag(timeout=30, cancelled=cancelled) or ""
                except nfc_serial.ReaderError as exc:
                    raise IdentityError(str(exc)) from exc
                if cancelled():
                    raise vault_service.Cancelled("Cancelled.")
                if not secret:
                    raise IdentityError("No card detected. Hold it flat on the reader.")
            progress("Unlocking…", 60)
            if not SecurityCore.verify_login(name, secret):
                raise IdentityError("That card or passphrase does not unlock this identity.")
            if SecurityCore.auth_mode(name) == "nfc" and getattr(bridge, "last_key", None) == "D":
                progress("Protecting your card… keep it on the reader", 85)
                try:
                    if bridge.lock_card(secret):
                        logger.info("Card for %s is now locked with its own key.", name)
                except nfc_serial.ReaderError as exc:
                    logger.warning("Could not lock the card yet (will try at the next login): %s", exc)
            return name
        return Job(work, "login")

    def begin_session(self, name: str) -> None:
        """Call on the UI thread after a successful login/registration."""
        self.operator = name
        identity = SecurityCore.load_identity_for_user(name) or {}
        self._start_relay(name, identity)
        activity.add("security", "Unlocked", operator=name)
        self.session_started.emit(name)
        self.activity_changed.emit()

    def logout(self) -> None:
        self._stop_relay()
        self.wait_for_jobs()
        name = self.operator
        SecurityCore.lock()
        self.operator = None
        self.inbox, self.outbox = [], []
        self._send_resume.clear()
        self._set_relay_state("idle", "")
        if name:
            activity.add("security", "Locked", operator=name)
        self.session_ended.emit()

    def delete_identity(self, name: str) -> bool:
        if self.operator == name:
            self.logout()
        return SecurityCore.delete_identity(name)

    def identity(self) -> dict:
        return (SecurityCore.load_identity_for_user(self.operator) or {}) if self.operator else {}

    def my_fingerprint(self) -> str:
        pem = self.identity().get("public_key", "")
        try:
            return public_key_fingerprint(pem) if pem else ""
        except Exception:
            return ""

    def my_delivery_token(self) -> str:
        return SecurityCore.get_delivery_token(self.operator) if self.operator else ""

    # ── key rotation, emergency revocation & sealed sender token management ──
    def make_rotate_keys_job(self, passphrase: str = "") -> Job:
        """
        Rotate RSA-4096 + ML-KEM-768 + ML-DSA-65 keys transactionally:
          1. Verify current credential (passphrase or NFC tap) & generate fresh keypairs.
          2. If this identity is registered on the relay, submit the triple-PoP rotation
             (rolling back the local identity file if the relay rejects/drops the request).
          3. Re-seal every local vault entry owned by this operator to the new keys.
        """
        name = self.operator
        if not name:
            raise IdentityError("Unlock your identity before rotating keys.")
        old_ident = dict(self.identity())
        old_pub_fp = public_key_fingerprint(old_ident["public_key"])
        relay_was_online = (self.relay_state == "online")

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            secret = passphrase
            if SecurityCore.auth_mode(name) == "nfc":
                progress("Hold your card on the reader to confirm key rotation…", 10)
                import nfc_serial
                bridge = nfc_serial.get_shared_bridge()
                if not bridge.is_connected():
                    raise IdentityError("No card reader found. Plug it in and try again.")
                try:
                    secret = bridge.read_payload_from_tag(timeout=30, cancelled=cancelled) or ""
                except nfc_serial.ReaderError as exc:
                    raise IdentityError(str(exc)) from exc
                if cancelled():
                    raise vault_service.Cancelled("Cancelled.")
                if not secret:
                    raise IdentityError("No card detected. Hold it flat on the reader.")

            id_path = os.path.join(security_core.IDENTITY_DIR, f"{name}.json")
            dtok_path = SecurityCore._delivery_token_path(name)
            pk_path = SecurityCore._prekeys_path(name)
            with open(id_path, "rb") as f:
                old_id_bytes = f.read()
            old_dtok_bytes = open(dtok_path, "rb").read() if os.path.exists(dtok_path) else None
            old_pk_bytes = open(pk_path, "rb").read() if os.path.exists(pk_path) else None

            progress("Generating new RSA-4096, ML-KEM-768 and ML-DSA-65 keys…", 25)
            old_priv, new_ident = SecurityCore.rotate_identity_keys(name, secret)

            def _rollback() -> None:
                for p, raw in ((id_path, old_id_bytes), (dtok_path, old_dtok_bytes), (pk_path, old_pk_bytes)):
                    if raw is None:
                        continue
                    tmp = f"{p}.rb.{secrets.token_hex(6)}"
                    try:
                        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd, "wb") as rf:
                            rf.write(raw)
                        os.replace(tmp, p)
                    finally:
                        if os.path.lexists(tmp):
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
                SecurityCore.lock(name)
                SecurityCore.verify_login(name, secret)

            progress("Publishing key rotation to relay Key Transparency log…", 55)
            relay_url = relay_config.get_relay_url()
            probe = RelayClient(relay_url, name, old_priv, retries=1)
            relay_synced = False
            registered_with_old = False
            try:
                existing = probe.resolve(name)
                if existing.get("status") == "revoked":
                    _rollback()
                    raise vault_service.VaultError(
                        "This identity is REVOKED on the relay and cannot be rotated. Local keys were left unchanged."
                    )
                if existing.get("fingerprint") == old_pub_fp:
                    registered_with_old = True
            except RelayError as exc:
                if exc.status != 404:
                    registered_with_old = relay_was_online

            if registered_with_old:
                try:
                    probe.rotate_keys(
                        new_ident["public_key"],
                        new_ident["private_key"],
                        new_pq_public_key=new_ident.get("pq_public_key", ""),
                        new_pq_sig_public_key=new_ident.get("pq_sig_public_key", ""),
                        new_pq_sig_private_key=new_ident.get("pq_sig_private_key", ""),
                    )
                    relay_synced = True
                except Exception as exc:
                    _rollback()
                    detail = _relay_message(exc) if isinstance(exc, RelayError) else str(exc)
                    raise vault_service.VaultError(
                        f"Could not update your keys on the relay ({detail}). Your previous keys were kept unchanged."
                    ) from exc
            else:
                try:
                    new_client = RelayClient(relay_url, name, new_ident["private_key"], retries=1)
                    new_client.register(
                        new_ident["public_key"],
                        pq_public_key=new_ident.get("pq_public_key", ""),
                        pq_sig_public_key=new_ident.get("pq_sig_public_key", ""),
                        pq_sig_private_key=new_ident.get("pq_sig_private_key", ""),
                    )
                    relay_synced = True
                except Exception as exc:
                    logger.warning("Post-rotation relay registration deferred (offline): %s", exc)

            progress("Re-sealing your local vault files with the new keys…", 78)
            entries = [
                e for e in VaultLedger.load(owner=name)
                if e.get("ghost_map_path") and os.path.exists(e["ghost_map_path"])
            ]
            rewrapped, failed = 0, []
            for idx, entry in enumerate(entries):
                try:
                    vault_service.rewrap_local_entry(entry, old_ident, new_ident)
                    rewrapped += 1
                except Exception as exc:
                    logger.warning("Could not re-seal vault entry %s during key rotation: %s", entry.get("id"), exc)
                    failed.append(entry.get("original_filename", entry.get("id", "?")))
                if entries:
                    progress("Re-sealing your local vault files with the new keys…", 78 + int((idx + 1) * 20 / len(entries)))

            progress("Done", 100)
            return {
                "fingerprint": public_key_fingerprint(new_ident["public_key"]),
                "rewrapped": rewrapped,
                "rewrap_failed": failed,
                "relay_synced": relay_synced,
            }
        return Job(work, "rotate")

    def after_rotate_keys(self, result: dict) -> None:
        self.restart_relay()
        detail = f"New fingerprint {result.get('fingerprint', '')[:17]}…"
        if result.get("rewrapped"):
            detail += f" · re-sealed {result['rewrapped']} vault file(s)"
        activity.add("security", "Rotated identity keys", detail, operator=self.operator or "")
        self.vault_changed.emit()
        self.contacts_changed.emit()
        self.activity_changed.emit()

    def export_revocation_cert(self, dest_path: str) -> str:
        """Generate and save an offline emergency revocation certificate (0600 permissions)."""
        if not self.operator:
            raise IdentityError("Unlock your identity first.")
        cert = SecurityCore.generate_revocation_cert(self.operator)
        security_core._atomic_write_json(dest_path, cert)
        activity.add("security", "Saved emergency revocation certificate", operator=self.operator)
        self.activity_changed.emit()
        return dest_path

    def make_revoke_job(self, cert_path: str = "") -> Job:
        """
        Permanently revoke an identity on the relay — either the currently signed-in identity
        (authenticated) or any identity named in an offline `.ansx_revoke` certificate file.
        """
        client = self.relay
        current_op = self.operator or ""

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            if cert_path:
                progress("Reading offline revocation certificate…", 20)
                try:
                    with open(cert_path, "r") as f:
                        cert = json.load(f)
                except (OSError, ValueError) as exc:
                    raise vault_service.VaultError(f"Could not read revocation certificate: {exc}") from exc
                if not isinstance(cert, dict) or cert.get("type") != "ANSX-REVOKE-v1" or not cert.get("username"):
                    raise vault_service.VaultError("That file is not a valid ANSX revocation certificate.")
                progress(f"Submitting revocation for '{cert['username']}' to the relay…", 60)
                anon = RelayClient(relay_config.get_relay_url(), retries=1)
                anon.revoke_identity(revocation_cert=cert)
                return {"username": cert["username"], "offline_cert": True, "self_revoked": cert["username"] == current_op}
            if client is None or not current_op:
                raise IdentityError("Not connected to the relay.")
            progress(f"Revoking '{current_op}' on the relay…", 50)
            client.revoke_identity()
            return {"username": current_op, "offline_cert": False, "self_revoked": True}
        return Job(work, "revoke")

    def make_rotate_delivery_token_job(self) -> Job:
        """Generate a fresh Sealed Sender delivery token on the relay and save it encrypted locally."""
        client = self.relay
        name = self.operator
        if client is None or not name:
            raise IdentityError("Connect to the relay first to rotate your Sealed Sender token.")

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> str:
            progress("Generating a new Sealed Sender delivery token…", 50)
            tok = client.create_delivery_token()
            SecurityCore.set_delivery_token(name, tok)
            return tok
        return Job(work, "delivery-token")

    # ── relay session ────────────────────────────────────────────────────────
    def _set_relay_state(self, state: str, message: str) -> None:
        self.relay_state, self.relay_message = state, message
        self.relay_state_changed.emit(state, message)

    def _start_relay(self, name: str, identity: dict) -> None:
        self._stop_relay()
        private_pem, public_pem = identity.get("private_key"), identity.get("public_key")
        if not (private_pem and public_pem):
            self._set_relay_state("offline", "Keys are locked.")
            return
        import web3_bridge
        self.relay = RelayClient(relay_config.get_relay_url(), name, private_pem)
        mesh = web3_bridge.get_web3_engine()

        def _replenish_prekeys() -> None:
            try:
                if self.relay and self.relay.prekey_count() < 5:
                    bundle = SecurityCore.generate_prekey_bundle(name, count=10)
                    if bundle:
                        self.relay.upload_prekeys(bundle)
            except Exception as exc:
                logger.debug("Prekey replenishment skipped: %s", exc)

        def _ensure_delivery_token() -> None:
            try:
                if self.relay and not SecurityCore.get_delivery_token(name):
                    tok = self.relay.create_delivery_token()
                    SecurityCore.set_delivery_token(name, tok)
            except Exception as exc:
                logger.debug("Delivery token setup skipped: %s", exc)

        def _on_relay_start() -> str:
            res = mesh.ensure_registered(
                name, public_pem, private_pem,
                pq_public_key=identity.get("pq_public_key", ""),
                pq_sig_public_key=identity.get("pq_sig_public_key", ""),
            )
            if res in ("registered", "ok"):
                pin_path = os.path.join(paths.vault_home(), "kt_pins.json")
                has_existing_pin = False
                if os.path.exists(pin_path):
                    try:
                        with open(pin_path, "r") as pf:
                            has_existing_pin = self.relay.base in (json.load(pf) or {})
                    except Exception:
                        has_existing_pin = True   # corrupt pin store -> fail closed
                try:
                    ok_kt, _, _ = self.relay.verify_transparency_log(pin_store_path=pin_path)
                except RelayError as exc:
                    if exc.status == 404 and not has_existing_pin:
                        logger.debug("Legacy relay without KT endpoint; continuing without KT pin.")
                        ok_kt = True
                    else:
                        logger.error("[Security] Relay Key Transparency check failed (%s) — blocking session.", exc)
                        return "kt_error"
                except Exception as exc:
                    logger.error("[Security] Relay Key Transparency malformed/error (%s) — blocking session.", exc)
                    return "kt_error"
                if not ok_kt:
                    logger.error("[Security] Relay Key Transparency verification FAILED — blocking relay session.")
                    return "kt_error"
                _replenish_prekeys()
                _ensure_delivery_token()
            return res

        def _periodic_maintenance() -> None:
            _replenish_prekeys()
            try:
                if not self.relay:
                    return
                before = {c["operator"] for c in SecurityCore.list_contact_info()}
                mesh.sync_global_contacts(skip_username=name, client=self.relay)
                after = {c["operator"] for c in SecurityCore.list_contact_info()}
                if after != before:
                    self.contacts_changed.emit()
            except Exception as exc:
                logger.debug("Background directory sync skipped: %s", exc)

        self._sync = transfer.SyncPoller(self.relay, on_start=_on_relay_start, on_poll=_periodic_maintenance)
        self._sync.inbox_updated.connect(self._on_inbox)
        self._sync.outbox_updated.connect(self._on_outbox)
        self._sync.new_items.connect(self._on_new)
        self._sync.status.connect(self._on_sync_status)
        self._set_relay_state("connecting", "Connecting to the relay…")
        self._sync.start()

    def _stop_relay(self) -> None:
        if self._sync is not None:
            self._sync.stop()
            if self.relay is not None:
                try:
                    self.relay.http.close()
                except Exception:
                    pass
                self.relay._key = None
            self._sync.wait(3000)
            self._sync = None
        if self.relay is not None:
            self.relay._key = None
            try:
                self.relay.http.close()
            except Exception:
                pass
        self.relay = None

    def restart_relay(self) -> None:
        if self.operator:
            self._start_relay(self.operator, self.identity())

    def _on_sync_status(self, text: str) -> None:
        if text.startswith("●"):
            self._set_relay_state("online", "Connected")
        elif "DIFFERENT key" in text or "Key Transparency" in text:
            self._set_relay_state("conflict", text.lstrip("⚠ ").strip())
        else:
            self._set_relay_state("offline", text.lstrip("⚠ ").strip())

    def _on_inbox(self, items: list) -> None:
        self.inbox = items
        self.inbox_changed.emit(items)

    def _on_outbox(self, items: list) -> None:
        old = {o["id"]: o["state"] for o in self.outbox}
        self.outbox = items
        for it in items:                                    # tell the sender when something changes state
            before = old.get(it["id"])
            if before and before != it["state"]:
                if it["state"] == "delivered":
                    self.toast.emit(f"{it['to']} received your file.", "success")
                    activity.add("delivered", f"{it['to']} received your file", operator=self.operator or "")
                elif it["state"] == "rejected":
                    self.toast.emit(f"{it['to']} declined your file.", "warning")
                    activity.add("declined", f"{it['to']} declined your file", operator=self.operator or "")
                elif it["state"] == "expired":
                    self.toast.emit(f"Your file to {it['to']} expired before it was picked up.", "warning")
                self.activity_changed.emit()
        self.outbox_changed.emit(items)

    def _on_new(self, items: list) -> None:
        self.new_transfers.emit(items)

    # ── trust ────────────────────────────────────────────────────────────────
    @staticmethod
    def trust(sender: str, relay_fp: str = "") -> str:
        """verified | unverified | changed | unknown"""
        info = SecurityCore.get_contact_info(sender)
        if not info:
            return "unknown"
        if relay_fp and info.get("fingerprint") != relay_fp:
            return "changed"
        return "verified" if info.get("verified") else "unverified"

    def contacts(self) -> list[dict]:
        return [c for c in SecurityCore.list_contact_info() if c.get("operator") != self.operator]

    def verify_contact(self, name: str) -> bool:
        ok = SecurityCore.set_verified(name)
        if ok:
            activity.add("security", f"Verified {name}'s key", operator=self.operator or "")
            self.contacts_changed.emit()
            self.activity_changed.emit()
        return ok

    def import_contact(self, path: str, replace_existing: bool = False) -> str:
        name = SecurityCore.import_contact(path, replace_existing=replace_existing)
        activity.add("security", f"Imported and verified {name}", operator=self.operator or "")
        self.contacts_changed.emit()
        return name

    def remove_contact(self, name: str) -> bool:
        ok = SecurityCore.remove_contact(name)
        if ok:
            self.contacts_changed.emit()
        return ok

    def export_identity(self, folder: str) -> str:
        return SecurityCore.export_public_identity(self.operator, folder)

    def make_directory_job(self) -> Job:
        client = self.relay

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> list:
            import web3_bridge
            progress("Looking up people on the relay…", 30)
            return web3_bridge.get_web3_engine().sync_global_contacts(
                skip_username=self.operator or "", client=client
            )
        return Job(work, "directory")

    # ── vault ────────────────────────────────────────────────────────────────
    def vault_entries(self) -> list[dict]:
        """Only MY protected files (several people can share one computer)."""
        return VaultLedger.load(owner=self.operator)

    def make_protect_job(self, path: str) -> Job:
        identity = self.identity()

        def work(progress: ProgressFn, cancelled: Callable[[], bool]):
            return vault_service.protect(path, identity, progress=progress, cancel=cancelled)
        return Job(work, "protect")

    def after_protect(self, result: "vault_service.ProtectResult") -> None:
        e = result.entry
        activity.add("protected", f"Protected {e['original_filename']}",
                     (f"{result.cloud} of {result.cloud + result.inline} pieces in cloud storage" if result.cloud
                      else "All 12 pieces carried inside the package"),
                     operator=self.operator or "")
        self.vault_changed.emit()
        self.activity_changed.emit()

    def pending_sends(self, entry: dict) -> list[str]:
        """People this file was sent to who have not picked it up yet (their download needs its cloud pieces)."""
        try:
            with open(self._sent_names_path()) as f:
                names = json.load(f)
        except (OSError, ValueError):
            names = {}
        waiting = []
        for o in self.outbox or []:
            rec = names.get(o.get("id"), {}) if isinstance(names, dict) else {}
            same = rec.get("entry") == entry.get("id") if rec.get("entry") else rec.get("file") == entry.get("original_filename")
            if same and o.get("state") in ("uploading", "ready") and o.get("to") not in waiting:
                waiting.append(o["to"])
        return waiting

    def make_remove_job(self, entry: dict) -> Job:
        """Delete a file's pieces from cloud storage. Fails (keeping the file) unless every piece is gone."""
        private_pem = self.identity().get("private_key", "")

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            progress("Finding where its pieces are…", 15)
            result = vault_service.delete_cloud_pieces(entry, private_pem)
            progress("Deleting its pieces from your cloud storage…", 80)
            if result["problems"]:
                left = result["total"] - result["deleted"]
                raise vault_service.VaultError(
                    f"{left} of {result['total']} pieces could not be deleted: {'; '.join(result['problems'][:2])}. "
                    "The file stays in your vault, so you can fix that and try again.")
            return result
        return Job(work, "remove")

    def delete_entry(self, entry_id: str, cloud_deleted: int = 0) -> bool:
        entry = VaultLedger.get(entry_id)
        ok = VaultLedger.remove_entry(entry_id, owner=self.operator)
        if ok and entry:
            where = (f" and deleted its {cloud_deleted} pieces from cloud storage" if cloud_deleted else "")
            activity.add("security", f"Removed {entry['original_filename']} from your vault{where}",
                         operator=self.operator or "")
            self.vault_changed.emit()
            self.activity_changed.emit()
        return ok

    def make_restore_job(self, entry: dict, out_path: Optional[str] = None) -> Job:
        """Rebuild one of my own files. Default destination: Downloads/ENTANGLE/<original name>."""
        return self._make_rebuild_job(entry["ghost_map_path"], out_path, "restore",
                                      fallback_name=entry.get("original_filename", ""), expected_sender=self.operator)

    def make_open_package_job(self, package_path: str) -> Job:
        """Open a package file that arrived outside the relay (USB stick, chat, e-mail)."""
        return self._make_rebuild_job(package_path, None, "open-package")

    @staticmethod
    def sender_key(name: str) -> Optional[tuple]:
        """
        Key to check a package signature against: an identity here or a saved contact, else the relay's key for that
        name, saved as UNVERIFIED on first use (the same rule as sending; a later different key is refused).
        Always returns a 3-tuple (public_pem, trust, pq_sig_pub) so ML-DSA-65 downgrade checks are enforced.
        """
        known = vault_service.known_sender_key(name)
        if known:
            return known
        try:
            import web3_bridge
            pub = web3_bridge.get_web3_engine().resolve_trusted_public_key(name)
            pq_sig_pub = (SecurityCore.get_contact_info(name) or {}).get("pq_sig_public_key", "")
            return pub, "unverified", pq_sig_pub
        except Exception as exc:
            logger.info("No key found for signer %s: %s", name, exc)
            return None

    @staticmethod
    def signature_note(info: dict) -> tuple[str, str]:
        """(sentence, banner kind) describing who signed a package that was just opened."""
        signer, status = info.get("signer", ""), info.get("signature", "unsigned")
        if status == "verified":
            return f"Signed by {signer}, whose key you verified.", "success"
        if status == "local":
            return f"Signed by {signer}, an identity on this computer.", "success"
        if status == "unverified":
            return (f"Signed by {signer}. You haven't verified their key yet, so compare fingerprints before trusting "
                    "this file.", "warning")
        if status == "unknown":
            return (f"It says it is from {signer}, but no key for them could be found, so the signature could not be "
                    "checked.", "warning")
        return ("This package has no sender signature (it was made by an older version), so who made it cannot be "
                "confirmed.", "warning")

    def _make_rebuild_job(self, package_path: str, out_path: Optional[str], name: str, fallback_name: str = "",
                          expected_sender: Optional[str] = None) -> Job:
        ident = self.identity()
        private_pem = ident.get("private_key", "")
        pq_private = ident.get("pq_private_key", "")

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            target = out_path or os.path.join(paths.tmp_dir(), "rebuild_" + secrets.token_hex(6))
            info = vault_service.reconstruct(package_path, private_pem, target, progress=progress,
                                             lookup=self.sender_key, expected_sender=expected_sender,
                                             pq_private_b64=pq_private)
            if not out_path:
                final = vault_service.unique_path(
                    paths.downloads_dir(), vault_service.safe_filename(info.get("original_file") or fallback_name))
                vault_service.move_private_file(target, final)
                info["path"] = final
            else:
                info["path"] = out_path
            if info.get("sender_delivery_token") and info.get("signer") and info["signer"] != self.operator:
                try:
                    SecurityCore.set_contact_delivery_token(info["signer"], info["sender_delivery_token"])
                except Exception:
                    pass
            return info
        return Job(work, name)

    def after_restore(self, name: str) -> None:
        activity.add("restored", f"Restored {name}", operator=self.operator or "")
        self.activity_changed.emit()

    # ── sending ──────────────────────────────────────────────────────────────
    def has_pending_upload(self, entry_id: str, recipient: str) -> bool:
        return (entry_id, recipient) in self._send_resume

    def make_send_job(self, entry: dict, recipient: str, sealed: Optional[bool] = None) -> Job:
        """
        Wrap the package for `recipient` (their PINNED key only), then upload it.
        When the contact has a Sealed Sender `delivery_token` (and `sealed` is not explicitly False),
        uploads anonymously via `/v1/transfers/sealed` so the relay cannot observe the sender.
        If a previous identified upload for the same file and person was interrupted, it resumes.
        """
        identity, client = self.identity(), self.relay
        if client is None:
            raise IdentityError("Not connected to the relay.")
        key = (entry["id"], recipient)
        resume = self._send_resume.get(key)
        my_delivery_token = self.my_delivery_token()

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            import web3_bridge
            contact = SecurityCore.get_contact_info(recipient) or {}
            delivery_token = contact.get("delivery_token", "")
            use_sealed = bool(delivery_token) if sealed is None else (bool(sealed) and bool(delivery_token))

            if not use_sealed and resume and os.path.exists(resume["path"]):
                out_path, resume_id = resume["path"], resume["id"]
                progress(f"Resuming the upload to {recipient}…", 10)
            else:
                progress(f"Securing the package for {recipient}…", 5)
                try:
                    pub = web3_bridge.get_web3_engine().resolve_trusted_public_key(recipient)
                except ValueError as exc:
                    raise vault_service.VaultError(str(exc)) from exc
                contact = SecurityCore.get_contact_info(recipient) or {}
                delivery_token = contact.get("delivery_token", "")
                use_sealed = bool(delivery_token) if sealed is None else (bool(sealed) and bool(delivery_token))
                # Claim and verify a forward-secret one-time prekey (Mode 4 PQXDH) if the recipient has one.
                # For Sealed Sender transfers, claim anonymously using delivery_token so the relay cannot
                # correlate an authenticated prekey claim with the sealed upload seconds later!
                prekey = None
                claimed = None
                if use_sealed:
                    try:
                        claimed = RelayClient(client.base, retries=client.retries).claim_prekey_sealed(
                            recipient, delivery_token
                        )
                    except RelayError as exc:
                        if exc.status == 403:
                            SecurityCore.set_contact_delivery_token(recipient, "")
                            raise vault_service.VaultError(
                                f"{recipient}'s Sealed Sender token expired and was cleared. "
                                "Send again to use standard delivery, or import their updated ID file."
                            ) from exc
                        logger.debug("Sealed prekey claim skipped (falling back to Mode 3/2): %s", exc)
                    except Exception as exc:
                        logger.debug("Sealed prekey claim skipped (falling back to Mode 3/2): %s", exc)
                else:
                    try:
                        claimed = client.claim_prekey(recipient)
                    except Exception as exc:
                        logger.debug("Prekey claim skipped (falling back to Mode 3/2): %s", exc)
                if claimed is not None:
                    from security_core import verify_prekey_bundle
                    if not verify_prekey_bundle(
                        recipient, pub, claimed,
                        recipient_pq_sig_pub_b64=contact.get("pq_sig_public_key", ""),
                    ):
                        raise vault_service.VaultError(
                            f"The relay returned a tampered one-time prekey for '{recipient}' — refusing to send."
                        )
                    prekey = claimed
                out_path, resume_id = vault_service.rewrap_for(
                    entry, identity, pub,
                    receiver_pq_pub_b64=contact.get("pq_public_key", ""),
                    receiver_prekey=prekey,
                    sender_delivery_token=my_delivery_token,
                ), None

            if use_sealed:
                try:
                    anon = RelayClient(client.base, retries=client.retries)
                    tid = anon.send_file_sealed(
                        out_path, recipient, delivery_token, cancel=cancelled,
                        progress=lambda d, t: progress(
                            f"Uploading anonymously to {recipient}…", 10 + int(d * 88 / max(t, 1))
                        ),
                    )
                except RelayError as exc:
                    _silent_remove(out_path)
                    if exc.status == 403:
                        # Fail closed: never silently downgrade an anonymous Sealed Sender upload to identified!
                        SecurityCore.set_contact_delivery_token(recipient, "")
                        raise vault_service.VaultError(
                            f"{recipient}'s Sealed Sender token expired and was cleared. "
                            "Send again to use standard delivery, or import their updated ID file."
                        ) from exc
                    raise
                except Exception:
                    _silent_remove(out_path)
                    raise
                _silent_remove(out_path)
                try:
                    self.remember_sent(tid, entry.get("original_filename", ""), entry.get("id", ""), recipient)
                except OSError:
                    pass
                return {"id": tid, "to": recipient, "sealed": True}

            try:
                tid = client.send_file(
                    out_path, recipient, resume_id=resume_id, cancel=cancelled,
                    progress=lambda d, t: progress(f"Uploading to {recipient}…", 10 + int(d * 88 / max(t, 1))))
            except RelayCancelled:
                self._send_resume.pop(key, None)
                try:
                    if getattr(client, "last_transfer_id", ""):
                        client.cancel_transfer(client.last_transfer_id)
                except RelayError:
                    pass
                finally:
                    _silent_remove(out_path)
                raise
            except RelayError as exc:
                if exc.retryable and getattr(client, "last_transfer_id", ""):
                    self._send_resume[key] = {"path": out_path, "id": client.last_transfer_id}   # press Send again to resume
                else:
                    self._send_resume.pop(key, None)
                    _silent_remove(out_path)
                raise
            self._send_resume.pop(key, None)
            _silent_remove(out_path)                       # the sender cannot open it anyway; leave no copy
            try:
                self.remember_sent(tid, entry.get("original_filename", ""), entry.get("id", ""), recipient)
            except OSError:
                pass
            return {"id": tid, "to": recipient, "sealed": False}
        return Job(work, "send")

    # The relay only knows "a package for sam"; remember locally which file each transfer carried, so the Sent list
    # can say "Q3 board deck.pdf → sam". Kept next to the vault list (same private folder), newest 500 only.
    @staticmethod
    def _sent_names_path() -> str:
        return os.path.join(paths.vault_home(), "sent_names.json")

    def sent_file_name(self, transfer_id: str) -> str:
        try:
            with open(self._sent_names_path()) as f:
                return str(json.load(f).get(transfer_id, {}).get("file", ""))
        except (OSError, ValueError, AttributeError):
            return ""

    def remember_sent(self, transfer_id: str, file_name: str, entry_id: str = "", to: str = "") -> None:
        from security_core import _atomic_write_json
        try:
            with open(self._sent_names_path()) as f:
                names = json.load(f)
            if not isinstance(names, dict):
                names = {}
        except (OSError, ValueError):
            names = {}
        old = names.get(transfer_id) if isinstance(names.get(transfer_id), dict) else {}
        names[transfer_id] = {"file": file_name, "owner": self.operator or "",      # never lose what is already known
                              "entry": entry_id or old.get("entry", ""), "to": to or old.get("to", "")}
        if len(names) > 500:
            names = dict(list(names.items())[-500:])
        os.makedirs(paths.vault_home(), mode=0o700, exist_ok=True)
        _atomic_write_json(self._sent_names_path(), names)

    def shared_with(self) -> dict:
        """{protected file id: [people it was sent to]} for my files, from what this computer remembers."""
        try:
            with open(self._sent_names_path()) as f:
                records = json.load(f)
        except (OSError, ValueError):
            return {}
        out: dict = {}
        for r in records.values() if isinstance(records, dict) else []:
            if isinstance(r, dict) and r.get("entry") and r.get("to") and r.get("owner") in ("", self.operator):
                out.setdefault(r["entry"], [])
                if r["to"] not in out[r["entry"]]:
                    out[r["entry"]].append(r["to"])
        return out

    def after_send(self, entry: dict, recipient: str, transfer_id: str = "", sealed: bool = False) -> None:
        if transfer_id:
            self.remember_sent(transfer_id, entry.get("original_filename", ""), entry.get("id", ""), recipient)
        detail = "Sent anonymously (Sealed Sender)" if sealed else ""
        activity.add("sent", f"Sent {entry['original_filename']} to {recipient}", detail, operator=self.operator or "")
        self.activity_changed.emit()

    # ── receiving ────────────────────────────────────────────────────────────
    def make_accept_job(self, item: dict, save_path: Optional[str] = None) -> Job:
        """Download, verify and open an inbox item. Default destination: Downloads/ENTANGLE/<original name>."""
        ident = self.identity()
        client, private_pem, pq_private = self.relay, ident.get("private_key", ""), ident.get("pq_private_key", "")
        if client is None:
            raise IdentityError("Not connected to the relay.")

        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            import re
            tid = item.get("id", "")
            if not isinstance(tid, str) or not re.fullmatch(r"[0-9a-f]{32}", tid):
                raise vault_service.VaultError("Invalid transfer identifier from relay.")
            inc_dir = os.path.realpath(paths.incoming_dir())
            os.makedirs(inc_dir, mode=0o700, exist_ok=True)
            package = os.path.realpath(os.path.join(inc_dir, f"{tid}.ansx"))
            if os.path.dirname(package) != inc_dir:
                raise vault_service.VaultError("Invalid transfer path.")
            raw_from = item.get("from") or ""
            sender_label = "sealed sender" if raw_from == "sealed" else (raw_from or "?")
            client.download(item, package, cancel=cancelled,
                            progress=lambda d, t: progress(f"Downloading from {sender_label}…", int(d * 55 / max(t, 1))))
            target = save_path or os.path.join(paths.tmp_dir(), "rebuild_" + secrets.token_hex(6))
            try:
                info = vault_service.reconstruct(
                    package, private_pem, target,
                    progress=lambda label, pct: progress(label, 55 + int(pct * 0.45)),
                    lookup=self.sender_key,
                    expected_sender=None if raw_from == "sealed" else (raw_from or None),
                    require_signature=True,
                    pq_private_b64=pq_private)
            finally:
                _silent_remove(package)
            if save_path:
                info["path"] = save_path
            else:
                final = vault_service.unique_path(
                    paths.downloads_dir(), vault_service.safe_filename(info.get("original_file")))
                vault_service.move_private_file(target, final)
                info["path"] = final
            info["from"] = info.get("signer") if raw_from == "sealed" and info.get("signer") else item.get("from", "")
            if info.get("sender_delivery_token") and info.get("signer") and info["signer"] != self.operator:
                try:
                    SecurityCore.set_contact_delivery_token(info["signer"], info["sender_delivery_token"])
                except Exception:
                    pass
            return info
        return Job(work, "accept")

    def after_receive(self, info: dict) -> None:
        activity.add("received", f"Received {info.get('original_file') or 'a file'} from {info.get('from', '?')}",
                     operator=self.operator or "")
        if info.get("sender_delivery_token"):
            self.contacts_changed.emit()
        self.activity_changed.emit()

    def cancel_outgoing(self, transfer_id: str) -> None:
        if self.relay is None:
            raise IdentityError("Not connected to the relay.")
        self.relay.cancel_transfer(transfer_id)
        self.toast.emit("Transfer cancelled.", "info")

    def decline(self, item: dict) -> None:
        if self.relay is None:
            raise IdentityError("Not connected to the relay.")
        self.relay.reject(item["id"])
        who = "sealed sender" if item.get("from") == "sealed" else item.get("from", "?")
        activity.add("declined", f"Declined a file from {who}", operator=self.operator or "")
        self.activity_changed.emit()

    # ── settings ─────────────────────────────────────────────────────────────
    def make_relay_test_job(self, url: str) -> Job:
        def work(progress: ProgressFn, cancelled: Callable[[], bool]) -> dict:
            url_n = relay_config.normalize(url)
            probe = RelayClient(url_n, retries=0, timeout=(4, 6))
            if not probe.ping():
                raise vault_service.VaultError("Could not reach that address. Check the spelling and your connection.")
            limits = probe.limits()
            return {"url": url_n, "limits": limits, "secure": relay_config.is_secure(url_n)}
        return Job(work, "relay-test")

    def apply_relay_url(self, url: str) -> str:
        url = relay_config.set_relay_url(url)
        self.restart_relay()
        return url

    def storage_targets(self) -> list[dict]:
        import cloud_dispatcher
        return cloud_dispatcher.load_targets()

    def save_storage_targets(self, targets: list[dict]) -> None:
        import cloud_dispatcher
        cloud_dispatcher.save_targets(targets)

    def make_storage_test_job(self, target: dict) -> Job:
        def work(progress: ProgressFn, cancelled: Callable[[], bool]):
            import check_storage
            progress("Testing the connection…", 40)
            return check_storage.run_checks(target)
        return Job(work, "storage-test")


def _silent_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


# ── preferences (stored in config.json) ─────────────────────────────────────────────────────────
def pref(key: str, default=None):
    return relay_config.load_config().get(key, default)


def set_pref(key: str, value) -> None:
    relay_config.save_config(**{key: value})
