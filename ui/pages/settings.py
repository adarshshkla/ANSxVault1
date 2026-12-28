"""ui/pages/settings.py — connection, cloud storage, appearance and security details."""
from __future__ import annotations

import time

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QVBoxLayout, QWidget

import engine
import paths
import platform_secret
import relay_config
from ui import motion, theme
from ui.controller import pref, set_pref
from ui.dialogs import StorageDialog, ask_passphrase, ask_revoke_mode, confirm, info
from ui.pages.base import Page
from ui.pages.vault import open_folder
from ui.widgets import clear_layout, Banner, Button, Card, EmptyState, IconBadge, KeyValue, Pill, label

AUTO_LOCK_CHOICES = [("Never", 0), ("After 5 minutes", 5), ("After 10 minutes", 10), ("After 30 minutes", 30), ("After 1 hour", 60)]


def _provider(target: dict) -> tuple[str, str]:
    """(provider name, badge colour) from a storage account's endpoint, so the mix of companies shows at a glance."""
    from urllib.parse import urlparse
    end = (target.get("endpoint_url") or "").strip().lower()
    host = (urlparse(end).hostname or "") if end else ""
    if host == "r2.cloudflarestorage.com" or host.endswith(".r2.cloudflarestorage.com"):
        return "Cloudflare R2", "warning"
    if host == "backblazeb2.com" or host.endswith(".backblazeb2.com"):
        return "Backblaze B2", "danger"
    return ("Amazon S3", "info") if not end else ("S3-compatible", "primary")


class StorageRow(QWidget):
    def __init__(self, target: dict, on_edit, on_remove):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(12)
        provider, kind = _provider(target)
        lay.addWidget(IconBadge("cloud", kind, 38))
        col = QVBoxLayout()
        col.setSpacing(1)
        name = label(target["name"], "body", wrap=False)
        name.setStyleSheet("font-weight: 650;")
        host = (target.get("endpoint_url") or "Amazon S3").replace("https://", "")
        col.addWidget(name)
        col.addWidget(label(f"{target['bucket']} · {host}", "muted", wrap=False))
        lay.addLayout(col, 1)
        lay.addWidget(Pill(provider.upper(), kind))
        edit = Button("Edit", "secondary", size="sm")
        rm = Button("", "ghost", "trash", "sm")
        rm.setToolTip("Remove this storage account")
        edit.clicked.connect(lambda: on_edit(target))
        rm.clicked.connect(lambda: on_remove(target))
        lay.addWidget(edit)
        lay.addWidget(rm)


def _title(text: str, icon: str) -> QWidget:
    """A section title with its icon, so the long settings page can be scanned at a glance."""
    w = QWidget()
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 0, 0, 2)
    row.setSpacing(10)
    row.addWidget(IconBadge(icon, "primary", 30))
    row.addWidget(label(text, "h2", wrap=False), 1)
    return w


class SettingsPage(Page):
    theme_changed = pyqtSignal(str)
    lock_requested = pyqtSignal()
    autolock_changed = pyqtSignal(int)
    navigate = pyqtSignal(str)

    def __init__(self, ctl):
        super().__init__(ctl, "Settings", "Connection, cloud storage and security.")

        # ── account ──
        acct = Card(padding=20, spacing=10)
        acct.body.addWidget(_title("Account", "key"))
        self.acct_name = KeyValue("Name")
        self.acct_mode = KeyValue("Sign-in")
        self.acct_fp = KeyValue("Key fingerprint", mono=True)
        self.acct_sealed = KeyValue("Sealed sender")
        acct.body.addWidget(self.acct_name)
        acct.body.addWidget(self.acct_mode)
        acct.body.addWidget(self.acct_fp)
        acct.body.addWidget(self.acct_sealed)
        row = QHBoxLayout()
        lock = Button("Lock now", "secondary", "lock")
        lock.clicked.connect(self.lock_requested)
        self.rotate_btn = Button("Rotate keys…", "secondary", "refresh")
        self.rotate_btn.setToolTip(
            "Generate fresh RSA-4096 + ML-KEM-768 + ML-DSA-65 keys, update relay Key Transparency, and re-seal your local vault."
        )
        self.rotate_btn.clicked.connect(self._rotate_keys)
        self.rev_cert_btn = Button("Save revocation cert…", "secondary", "shield")
        self.rev_cert_btn.setToolTip(
            "Export an offline emergency revocation certificate (.ansx_revoke) so you can revoke this account even if your device is lost."
        )
        self.rev_cert_btn.clicked.connect(self._save_revocation_cert)
        self.rot_tok_btn = Button("Rotate sealed token", "ghost", "key", "sm")
        self.rot_tok_btn.setToolTip("Issue a fresh Sealed Sender delivery token on the relay, invalidating the previous one.")
        self.rot_tok_btn.clicked.connect(self._rotate_delivery_token)
        row.addWidget(lock)
        row.addWidget(self.rotate_btn)
        row.addWidget(self.rev_cert_btn)
        row.addWidget(self.rot_tok_btn)
        row.addStretch()
        acct.body.addLayout(row)

        danger_row = QHBoxLayout()
        self.revoke_btn = Button("Revoke on relay…", "danger", "alert", "sm")
        self.revoke_btn.setToolTip("Permanently revoke your current account or an offline .ansx_revoke certificate on the relay.")
        self.revoke_btn.clicked.connect(self._revoke_account)
        self.remove_btn = Button("Remove this identity…", "danger", "trash", "sm")
        self.remove_btn.clicked.connect(self._remove_identity)
        danger_row.addWidget(self.revoke_btn)
        danger_row.addStretch()
        danger_row.addWidget(self.remove_btn)
        acct.body.addLayout(danger_row)

        self.acct_msg = Banner("", "info")
        self.acct_msg.hide()
        acct.body.addWidget(self.acct_msg)
        self.root.addWidget(acct)

        # ── relay ──
        rel = self.relay_card = Card(padding=20, spacing=10)
        rel.body.addWidget(_title("Connection", "wifi"))
        rel.body.addWidget(label("The encrypted transport endpoint (Serverless Edge Inbox or self-hosted node) "
                                 "carries only blind post-quantum envelopes. It can never read your files.", "muted"))
        r = QHBoxLayout()
        self.relay_edit = QLineEdit()
        self.relay_edit.setPlaceholderText("https://entangle-edge-inbox.your-subdomain.workers.dev")
        self.relay_test = Button("Test", "secondary", "wifi")
        self.relay_save = Button("Save", "primary", "check")
        self.relay_test.clicked.connect(self._test_relay)
        self.relay_save.clicked.connect(self._save_relay)
        self.relay_edit.textChanged.connect(lambda _t: self.relay_msg.hide())
        r.addWidget(self.relay_edit, 1)
        r.addWidget(self.relay_test)
        r.addWidget(self.relay_save)
        rel.body.addLayout(r)
        self.relay_msg = Banner("", "info")
        self.relay_msg.hide()
        rel.body.addWidget(self.relay_msg)
        self.root.addWidget(rel)

        # ── storage ──
        sto = self.storage_card = Card(padding=20, spacing=10)
        head = QHBoxLayout()
        head.addWidget(_title("Cloud storage", "cloud"), 1)
        add = Button("Add an account", "primary", "plus", "sm")
        add.clicked.connect(self._add_storage)
        head.addWidget(add)
        sto.body.addLayout(head)
        sto.body.addWidget(label("When you protect a file, its encrypted pieces are spread across these accounts, so no single "
                                 "company holds everything. Use two different providers if you can.", "muted"))
        self.storage_box = QVBoxLayout()
        self.storage_box.setSpacing(0)
        sto.body.addLayout(self.storage_box)
        self.storage_tip = Banner("Tip: add a second provider so no single company holds all the pieces.", "info")
        sto.body.addWidget(self.storage_tip)
        self.root.addWidget(sto)

        # ── appearance / lock ──
        app = Card(padding=20, spacing=10)
        app.body.addWidget(_title("Appearance and privacy", "moon"))
        r = QHBoxLayout()
        r.addWidget(label("Theme", "body", wrap=False), 1)
        self.theme_combo = QComboBox()
        self.theme_combo.addItem("Dark", "dark")
        self.theme_combo.addItem("Light", "light")
        self.theme_combo.addItem("Automatic", "auto")
        self.theme_combo.setItemData(2, "Follows your computer's light or dark appearance, and changes with it.",
                                     Qt.ItemDataRole.ToolTipRole)
        self.theme_combo.currentIndexChanged.connect(self._theme_picked)
        r.addWidget(self.theme_combo)
        app.body.addLayout(r)
        r = QHBoxLayout()
        r.addWidget(label("Lock automatically when idle", "body", wrap=False), 1)
        self.lock_combo = QComboBox()
        for text, mins in AUTO_LOCK_CHOICES:
            self.lock_combo.addItem(text, mins)
        self.lock_combo.currentIndexChanged.connect(self._lock_picked)
        r.addWidget(self.lock_combo)
        app.body.addLayout(r)
        r = QHBoxLayout()
        r.addWidget(label("When you close the window", "body", wrap=False), 1)
        self.close_combo = QComboBox()
        self.close_combo.addItem("Keep running in the background", True)
        self.close_combo.addItem("Quit the app", False)
        self.close_combo.currentIndexChanged.connect(self._close_picked)
        r.addWidget(self.close_combo)
        app.body.addLayout(r)
        self.close_note = label("In the background it keeps receiving files and tells you when one arrives, until it "
                                "locks (see “Lock automatically”). Quit from the tray / menu bar icon.", "muted")
        app.body.addWidget(self.close_note)
        r = QHBoxLayout()
        motion_label = label("Animations", "body", wrap=False)
        motion_label.setToolTip("Short fades and slides that show what changed. Choose “Reduced” if motion bothers you.")
        r.addWidget(motion_label, 1)
        self.motion_combo = QComboBox()
        self.motion_combo.addItem("On", False)
        self.motion_combo.addItem("Reduced", True)
        self.motion_combo.currentIndexChanged.connect(self._motion_picked)
        r.addWidget(self.motion_combo)
        app.body.addLayout(r)
        self.root.addWidget(app)

        # ── keyboard shortcuts ──
        keys = self.shortcuts_card = Card(padding=20, spacing=6)
        keys.body.addWidget(_title("Keyboard shortcuts", "code"))

        def native(seq: str) -> str:
            from PyQt6.QtGui import QKeySequence
            return QKeySequence(seq).toString(QKeySequence.SequenceFormat.NativeText)
        for what, seq in (("Home, Protect, Send", f"{native('Ctrl+1')}  {native('Ctrl+2')}  {native('Ctrl+3')}"),
                          ("Inbox, People, Settings", f"{native('Ctrl+4')}  {native('Ctrl+5')}  {native('Ctrl+6')}"),
                          ("Protect a file", native("Ctrl+O")),
                          ("Lock now", native("Ctrl+L")),
                          ("Search on this page", native("Ctrl+F")),
                          ("This list of shortcuts", native("Ctrl+/")),
                          ("Move between buttons", "Tab  /  Shift+Tab")):
            kv = KeyValue(what, seq, key_width=190)
            keys.body.addWidget(kv)
        keys.body.addWidget(label("You can also drop a file anywhere on the window to protect it.", "muted"))
        self.root.addWidget(keys)

        # ── security details ──
        sec = Card(padding=20, spacing=6)
        sec.body.addWidget(_title("Security details", "shield"))
        self.sec_keys = KeyValue("Key protection")
        self.sec_engine = KeyValue("Encryption engine")
        self.sec_data = KeyValue("Data folder", mono=True)
        sec.body.addWidget(self.sec_keys)
        sec.body.addWidget(self.sec_engine)
        sec.body.addWidget(self.sec_data)
        opn = Button("Open data folder", "ghost", "folder", "sm")
        opn.clicked.connect(lambda: open_folder(paths.vault_home()))
        report = Button("Save a support report…", "ghost", "download", "sm")
        report.setToolTip("A zip with app and system facts and the recent log, for someone helping you. "
                          "No keys, passphrases, file contents or storage secrets.")
        report.clicked.connect(self.save_support_report)
        tools = QHBoxLayout()
        tools.addWidget(opn)
        tools.addWidget(report)
        tools.addStretch()
        sec.body.addLayout(tools)
        self.report_msg = Banner("", "success", "Show in folder", lambda: open_folder(self._report_path))
        self.report_msg.hide()
        self._report_path = ""
        sec.body.addWidget(self.report_msg)
        self.root.addWidget(sec)
        self.root.addStretch(1)

        self._loading = True
        ctl.session_started.connect(self._session_started)
        ctl.relay_state_changed.connect(self._relay_changed)

    def _session_started(self, _name: str) -> None:
        self.acct_msg.hide()
        self.on_show()

    def _relay_changed(self, _state: str, _msg: str) -> None:
        self._refresh_account()

    def _refresh_account(self) -> None:
        ctl = self.ctl
        name = ctl.operator or ""
        self.acct_name.set(name or "—")
        self.acct_mode.set("NFC card" if ctl.auth_mode(name) == "nfc" else "Passphrase")
        fp = ctl.my_fingerprint()
        self.acct_fp.set(fp[:35] + "…" if len(fp) > 35 else (fp or "—"))
        tok = ctl.my_delivery_token()
        self.acct_sealed.set("Active — delivery token ready" if tok else "Waiting for connection")
        self.rot_tok_btn.setEnabled(bool(name) and ctl.relay_state == "online")
        self.rotate_btn.setEnabled(bool(name))
        self.rev_cert_btn.setEnabled(bool(name))

    def on_show(self) -> None:
        self._loading = True
        self._refresh_account()
        self.relay_edit.setText(relay_config.get_relay_url())
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(theme.choice())))
        mins = int(pref("auto_lock_minutes", 10) or 0)
        idx = max(0, self.lock_combo.findData(mins))
        self.lock_combo.setCurrentIndex(idx)
        self.motion_combo.setCurrentIndex(1 if pref("reduce_motion", False) else 0)
        self.close_combo.setCurrentIndex(0 if pref("close_to_tray", True) else 1)
        self.close_note.setVisible(bool(pref("close_to_tray", True)))
        try:
            backend = platform_secret.backend_name()
        except Exception:
            backend = "unknown"
        self.sec_keys.set({"tpm2": "Your computer's TPM chip", "keyring": "Your system's secure storage",
                           "file": "A protected file on this computer (weaker; no secure storage was available)"}.get(backend, backend))
        pq_note = " · ML-KEM-768 + ML-DSA-65" if engine.pq_available() else ""
        self.sec_engine.set(f"Version {engine.EXPECTED_VERSION} · AES-256-GCM, 12 pieces, any 8 rebuild{pq_note}" if engine.available()
                            else "NOT AVAILABLE — run python build_engine.py")
        self.sec_data.set(paths.vault_home())
        self._fill_storage()
        self._loading = False

    # ── relay ────────────────────────────────────────────────────────────────
    def _test_relay(self) -> None:
        self.relay_msg.set("Testing…", "info")
        self.relay_msg.show()
        self.relay_test.set_busy(True, "Testing…")
        self._test_started = time.monotonic()
        job = self.ctl.make_relay_test_job(self.relay_edit.text())
        self.ctl.run_job(job, on_success=self._relay_ok, on_fail=self._relay_bad)

    def _relay_ok(self, res: dict) -> None:
        self.relay_test.set_busy(False)
        mb = res["limits"]["max_transfer_bytes"] // (1024 * 1024)
        took = f" in {max(1, round((time.monotonic() - getattr(self, '_test_started', time.monotonic())) * 1000))} ms"
        if res["secure"]:
            self.relay_msg.set(f"Connected{took}. Files up to {mb} MB, kept up to {res['limits']['ttl_seconds'] // 86400} "
                               "days.", "success")
        else:
            self.relay_msg.set(f"Connected{took}, but this address is not encrypted (http). Your files stay end-to-end "
                               "encrypted, but who you talk to and when is visible on the network. Use https:// for real "
                               "use.", "warning")

    def _relay_bad(self, message: str) -> None:
        self.relay_test.set_busy(False)
        self.relay_msg.set(message, "danger")
        self.relay_msg.show()

    def _save_relay(self) -> None:
        try:
            url = self.ctl.apply_relay_url(self.relay_edit.text())
        except ValueError as exc:
            self.relay_msg.set(str(exc), "danger")
            self.relay_msg.show()
            return
        self.relay_edit.setText(url)
        self.relay_msg.set("Saved. Reconnecting…", "success")
        self.relay_msg.show()
        self.ctl.toast.emit("Service address saved.", "success")

    # ── storage ──────────────────────────────────────────────────────────────
    def _fill_storage(self) -> None:
        clear_layout(self.storage_box)
        targets = self.ctl.storage_targets()
        if not targets:
            self.storage_box.addWidget(EmptyState("cloud", "No storage accounts",
                                                  "Without one, pieces are kept inside the protected package. That works for small files."))
        for t in targets:
            self.storage_box.addWidget(StorageRow(t, self._edit_storage, self._remove_storage))
        self.storage_tip.setVisible(len(targets) == 1)

    def _add_storage(self) -> None:
        dlg = StorageDialog(self.ctl, self)
        if dlg.exec() and dlg.target():
            targets = [t for t in self.ctl.storage_targets() if t["name"] != dlg.target()["name"]]
            self.ctl.save_storage_targets(targets + [dlg.target()])
            self._fill_storage()
            self.ctl.toast.emit("Storage account saved.", "success")
            self.ctl.activity_changed.emit()

    def _edit_storage(self, target: dict) -> None:
        dlg = StorageDialog(self.ctl, self, existing=target)
        if dlg.exec() and dlg.target():
            targets = [t for t in self.ctl.storage_targets() if t["name"] != target["name"]]
            self.ctl.save_storage_targets(targets + [dlg.target()])
            self._fill_storage()
            self.ctl.toast.emit("Storage account updated.", "success")

    def _remove_storage(self, target: dict) -> None:
        if confirm(self, "Remove this storage account?",
                   f"“{target['name']}” is removed from this app. Files already stored there stay there, but this computer "
                   "can no longer refresh their download links.", ok="Remove", danger=True):
            self.ctl.save_storage_targets([t for t in self.ctl.storage_targets() if t["name"] != target["name"]])
            self._fill_storage()
            self.ctl.activity_changed.emit()

    # ── appearance ───────────────────────────────────────────────────────────
    def _theme_picked(self) -> None:
        if self._loading:
            return
        self.theme_changed.emit(self.theme_combo.currentData())

    def save_support_report(self, path: str = "") -> str:
        """Ask where, then write the support report there. Returns the path ("" if cancelled or failed)."""
        import datetime
        import os
        import support
        from PyQt6.QtWidgets import QFileDialog
        if not path:
            default = os.path.join(paths.downloads_dir(),
                                   f"ansx-support-{datetime.datetime.now():%Y%m%d-%H%M}.zip")
            path, _ = QFileDialog.getSaveFileName(self, "Save a support report", default, "Zip files (*.zip)")
            if not path:
                return ""
        try:
            from ui.main_window import APP_VERSION
            support.build_report(path, APP_VERSION, self.ctl.relay_state)
        except OSError as exc:
            self.report_msg.set(f"Could not save the report: {exc}", "danger")
            self.report_msg._btn.hide()
            motion.reveal(self.report_msg)
            return ""
        self._report_path = path
        self.report_msg.set("Saved. It has no keys, passphrases, file contents or storage secrets. Its log can mention "
                            "the names of people you exchanged files with: look through it before you share it.",
                            "success")
        self.report_msg._btn.show()
        motion.reveal(self.report_msg)
        return path

    def _close_picked(self) -> None:
        if self._loading:
            return
        keep = bool(self.close_combo.currentData())
        set_pref("close_to_tray", keep)
        self.close_note.setVisible(keep)

    def _motion_picked(self) -> None:
        if self._loading:
            return
        value = bool(self.motion_combo.currentData())
        set_pref("reduce_motion", value)
        motion.set_reduced(value)

    def _lock_picked(self) -> None:
        if self._loading:
            return
        mins = int(self.lock_combo.currentData())
        set_pref("auto_lock_minutes", mins)
        self.autolock_changed.emit(mins)

    def _rotate_keys(self) -> None:
        name = self.ctl.operator
        if not name:
            return
        mode = self.ctl.auth_mode(name)
        passphrase = ""
        if mode == "passphrase":
            pw = ask_passphrase(
                self, "Rotate your encryption keys?",
                "Generates fresh RSA-4096, ML-KEM-768 and ML-DSA-65 keys, proves the rotation in the relay's "
                "Key Transparency log so your contacts verify it automatically, and re-seals your local vault files.",
                ok="Rotate keys",
            )
            if pw is None:
                return
            passphrase = pw
        else:
            if not confirm(
                self, "Rotate your encryption keys?",
                "Generates fresh RSA-4096, ML-KEM-768 and ML-DSA-65 keys, publishes a signed rotation proof to the "
                "relay, and re-seals your local vault files. Hold your NFC card on the reader when prompted.",
                ok="Rotate keys",
            ):
                return
        self.rotate_btn.set_busy(True, "Rotating…")
        self.acct_msg.set("Rotating encryption keys…", "info")
        self.acct_msg.show()
        job = self.ctl.make_rotate_keys_job(passphrase)
        self.ctl.run_job(
            job,
            on_progress=lambda text, _pct: self.acct_msg.set(text, "info"),
            on_success=self._rotate_done,
            on_fail=self._rotate_failed,
            on_cancel=lambda: (self.rotate_btn.set_busy(False), self.acct_msg.set("Key rotation cancelled.", "info")),
        )

    def _rotate_done(self, result: dict) -> None:
        self.rotate_btn.set_busy(False)
        self.ctl.after_rotate_keys(result)
        self._refresh_account()
        fp = result.get("fingerprint", "")[:17]
        rw = result.get("rewrapped", 0)
        failed = result.get("rewrap_failed") or []
        parts = [f"Keys rotated (new fingerprint {fp}…)."]
        if rw:
            parts.append(f"Re-sealed {rw} local vault file(s).")
        if not result.get("relay_synced"):
            parts.append("Relay was offline; the new key will register when connected.")
        if failed:
            parts.append(f"Could not re-seal: {', '.join(failed[:3])}.")
        kind = "warning" if (failed or not result.get("relay_synced")) else "success"
        self.acct_msg.set(" ".join(parts), kind)
        motion.reveal(self.acct_msg)
        self.ctl.toast.emit("Encryption keys rotated.", "success" if kind == "success" else "warning")

    def _rotate_failed(self, message: str) -> None:
        self.rotate_btn.set_busy(False)
        self.acct_msg.set(message, "danger")
        motion.reveal(self.acct_msg)

    def _save_revocation_cert(self) -> None:
        import os
        from PyQt6.QtWidgets import QFileDialog
        name = self.ctl.operator
        if not name:
            return
        default = os.path.join(paths.downloads_dir(), f"{name}.ansx_revoke")
        path, _ = QFileDialog.getSaveFileName(
            self, "Save emergency revocation certificate", default, "Revocation certificate (*.ansx_revoke)"
        )
        if not path:
            return
        try:
            saved = self.ctl.export_revocation_cert(path)
        except Exception as exc:
            self.acct_msg.set(f"Could not save revocation certificate: {exc}", "danger")
            motion.reveal(self.acct_msg)
            return
        self.acct_msg.set(
            f"Saved emergency revocation certificate to {saved}. Store it offline (USB / password manager); "
            "anyone with this file can permanently revoke your account on the relay.", "success"
        )
        motion.reveal(self.acct_msg)
        self.ctl.toast.emit("Emergency revocation certificate saved.", "success")

    def _rotate_delivery_token(self) -> None:
        self.rot_tok_btn.set_busy(True, "Rotating…")
        try:
            job = self.ctl.make_rotate_delivery_token_job()
        except Exception as exc:
            self.rot_tok_btn.set_busy(False)
            self.acct_msg.set(str(exc), "danger")
            motion.reveal(self.acct_msg)
            return
        self.ctl.run_job(
            job,
            on_success=lambda _tok: (
                self.rot_tok_btn.set_busy(False),
                self._refresh_account(),
                self.acct_msg.set(
                    "Issued a new Sealed Sender delivery token. Your previous token is invalidated; "
                    "export your ID file or send a message so contacts receive the new token.", "success"
                ),
                motion.reveal(self.acct_msg),
                self.ctl.toast.emit("Sealed Sender token rotated.", "success"),
            ),
            on_fail=lambda m: (
                self.rot_tok_btn.set_busy(False),
                self.acct_msg.set(m, "danger"),
                motion.reveal(self.acct_msg),
            ),
        )

    def _revoke_account(self) -> None:
        name = self.ctl.operator or ""
        choice = ask_revoke_mode(self, name, online=(self.ctl.relay_state == "online"))
        if not choice:
            return
        mode, cert_path = choice
        self.revoke_btn.set_busy(True, "Revoking…")
        self.acct_msg.set("Submitting revocation to the relay…", "warning")
        self.acct_msg.show()
        try:
            job = self.ctl.make_revoke_job(cert_path=cert_path if mode == "cert" else "")
        except Exception as exc:
            self.revoke_btn.set_busy(False)
            self.acct_msg.set(str(exc), "danger")
            motion.reveal(self.acct_msg)
            return
        self.ctl.run_job(job, on_success=self._revoke_done, on_fail=self._revoke_failed)

    def _revoke_done(self, result: dict) -> None:
        self.revoke_btn.set_busy(False)
        who = result.get("username", "")
        self.ctl.toast.emit(f"'{who}' has been permanently revoked on the relay.", "warning")
        if result.get("self_revoked"):
            info(
                self, "Account revoked",
                f"'{who}' is now permanently marked REVOKED on the relay. Other users will refuse to send to it. "
                "You will now be signed out.", "info"
            )
            self.ctl.logout()
        else:
            self.acct_msg.set(f"'{who}' was permanently revoked on the relay using the offline certificate.", "success")
            motion.reveal(self.acct_msg)

    def _revoke_failed(self, message: str) -> None:
        self.revoke_btn.set_busy(False)
        self.acct_msg.set(f"Revocation failed: {message}", "danger")
        motion.reveal(self.acct_msg)

    def _remove_identity(self) -> None:
        name = self.ctl.operator
        if name and confirm(self, "Remove this identity?",
                            f"'{name}' and its keys will be deleted from this computer. Files protected with it can never be "
                            "opened again unless you have a backup. This cannot be undone.", ok="Remove permanently", danger=True):
            self.ctl.delete_identity(name)
