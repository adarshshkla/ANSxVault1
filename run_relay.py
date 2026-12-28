#!/usr/bin/env python3
"""
run_relay.py — start the ANSX relay on this computer, optionally with a free public HTTPS address.

    python run_relay.py                # relay only, http://127.0.0.1:8000 (same computer / same network)
    python run_relay.py --tunnel       # relay + free Cloudflare tunnel: prints an https://….trycloudflare.com address
    python run_relay.py --tailscale    # relay + Tailscale Funnel: a PERMANENT https://<computer>.<tailnet>.ts.net address

With --tunnel or --tailscale the address is also saved as this computer's relay setting, so the app on THIS
computer is already connected. Everyone else pastes the printed address into Settings → Connection.

Keep this window open while people use the relay. Ctrl+C stops everything. The free Cloudflare address changes
every time you start it; the Tailscale address never does, so people only need to enter it once. The relay's
data (names, waiting files) lives in ./relay_data and survives restarts.

--tailscale needs the Tailscale app, signed in (`tailscale up`), with Funnel allowed for your tailnet. The first
run prints a link to switch Funnel on if it is not. People who USE the relay do not need Tailscale. Once the
permanent address is confirmed online it is also written to default_config.json, so apps built from this folder
already know it (see relay_config.bundled_default).

Start it automatically whenever you log in to this computer (macOS launchd, Linux systemd, Windows Task Scheduler):

    python run_relay.py --tailscale --install-autostart     # remembers these options; runs at every login
    python run_relay.py --remove-autostart
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import socket
import ssl
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
AUTOSTART_LABEL = "com.ansx.relay"
AUTOSTART_TASK = "ANSX Relay"
URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


TAILSCALE_APP = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"     # CLI bundled with the macOS app
TAILSCALE_MIN = (1, 52)            # first version with `tailscale funnel <port>`; older ones use a different command


def tailscale_exe() -> str:
    exe = shutil.which("tailscale")
    if exe:
        return exe
    return TAILSCALE_APP if platform.system() == "Darwin" and os.path.exists(TAILSCALE_APP) else ""


def tailscale_install_hint() -> str:
    if platform.system() == "Darwin":
        return "brew install --cask tailscale-app    (or get the app from tailscale.com/download), then sign in"
    return "see https://tailscale.com/download, then run:  tailscale up"


def check_tailscale_version(exe: str) -> str:
    """The installed version (e.g. "1.102.4"). Exits with an update hint if it is too old for `tailscale funnel <port>`."""
    try:
        out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"Could not run Tailscale ({exc}). Is the Tailscale app running?")
    first = (out.strip().splitlines() or [""])[0].strip()
    m = re.match(r"(\d+)\.(\d+)", first)
    if not m:
        print(f"[tailscale] could not read the version from {first!r}; trying anyway.")
        return first
    if (int(m.group(1)), int(m.group(2))) < TAILSCALE_MIN:
        update = ("brew upgrade --cask tailscale-app  (or update it from the App Store / tailscale.com/download)"
                  if platform.system() == "Darwin" else "see https://tailscale.com/download")
        sys.exit(f"Tailscale {first} is too old: --tailscale needs version "
                 f"{TAILSCALE_MIN[0]}.{TAILSCALE_MIN[1]} or newer.\nUpdate it:  {update}")
    return first


def tailscale_address(exe: str) -> str:
    """This computer's permanent https address on the tailnet. Exits with a clear message if Tailscale is not ready."""
    try:
        out = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=15)
        status = json.loads(out.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"Could not ask Tailscale for its status ({exc}). Is the Tailscale app running?")
    if status.get("BackendState") != "Running":
        sys.exit("Tailscale is installed but not connected. Sign in first:  tailscale up")
    name = ((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
    if not name:
        sys.exit("Tailscale did not report a name for this computer. Turn on MagicDNS in the Tailscale admin console.")
    return f"https://{name}"


def install_hint() -> str:
    system = platform.system()
    if system == "Darwin":
        return "brew install cloudflared"
    if system == "Windows":
        return "winget install --id Cloudflare.cloudflared    (or download it from developers.cloudflare.com)"
    return "see https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"


_ORIG_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked for security", headers, fp)


def _no_redirect_open(req_or_url, timeout: float = 8):
    # Preserve monkeypatched urllib.request.urlopen in unit tests; in production always block redirects.
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req_or_url, timeout=timeout)  # nosec B310
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req_or_url, timeout=timeout)


def _atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    import secrets
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.tmp.{secrets.token_hex(6)}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def wait_until_up(url: str, seconds: float = 45) -> bool:
    if not url.startswith(("http://", "https://")):
        return False
    end = time.time() + seconds
    while time.time() < end:
        try:
            with _no_redirect_open(url + "/", timeout=4) as r:
                if b"ANSX Relay" in r.read(65536):
                    return True
        except Exception:
            time.sleep(1.5)
    return False


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


PUBLIC_DNS = ("https://1.1.1.1/dns-query", "https://dns.google/resolve")   # DNS-over-HTTPS, JSON answers


def resolve_via_public_dns(host: str) -> str:
    """
    The address the internet sees, from public DNS (ignoring this computer's own resolver). Asks more than one: a
    resolver that looked the name up before it existed keeps answering "no such name" for a while.
    Only returns validated global public IPv4 addresses (rejects private/loopback/link-local/metadata IPs).
    """
    import ipaddress
    from urllib.parse import quote
    for server in PUBLIC_DNS:
        try:
            req = urllib.request.Request(
                f"{server}?name={quote(host, safe='')}&type=A", headers={"accept": "application/dns-json"}
            )
            with _no_redirect_open(req, timeout=8) as r:
                for ans in json.loads(r.read(65536)).get("Answer", []):
                    if ans.get("type") == 1:
                        cand = str(ans.get("data", "")).strip()
                        try:
                            ip = ipaddress.IPv4Address(cand)
                        except ValueError:
                            continue
                        if ip.is_global and not (
                            ip.is_private or ip.is_loopback or ip.is_link_local
                            or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                        ):
                            return str(ip)
        except (OSError, ValueError):
            continue
    return ""


def probe_public(url: str) -> bool:
    """Is the relay reachable through the tunnel? Uses public DNS so a slow local resolver cannot fool the check."""
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").strip()
    if not host:
        return False
    try:
        ip = resolve_via_public_dns(host)
        if not ip:
            return False
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((ip, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                conn = http.client.HTTPSConnection(host, context=ctx)
                conn.sock = tls
                conn.request("GET", "/")
                return b"ANSX Relay" in conn.getresponse().read(65536)
    except Exception:
        return False


def local_dns_ready(url: str) -> bool:
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").strip()
    if not host:
        return False
    try:
        socket.gethostbyname(host)
        return True
    except OSError:
        return False


class Tunnel:
    """Runs `cloudflared tunnel --url …`, captures the public address from its log, and restarts it if it dies."""

    def __init__(self, port: int, on_url):
        self.port, self.on_url = port, on_url
        self.proc: subprocess.Popen | None = None
        self.url = ""
        self._stop = False

    def start(self) -> None:
        exe = shutil.which("cloudflared")
        if not exe:
            sys.exit(f"cloudflared is not installed.\nInstall it with:  {install_hint()}")
        threading.Thread(target=self._loop, args=(exe,), daemon=True).start()

    def _loop(self, exe: str) -> None:
        while not self._stop:
            self.proc = subprocess.Popen(
                [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{self.port}"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in self.proc.stdout:                       # cloudflared logs to stderr; merged above
                m = URL_RE.search(line)
                if m and m.group(0) != self.url:
                    self.url = m.group(0)
                    self.on_url(self.url)
            if self._stop:
                return
            print("\n[tunnel] stopped unexpectedly; restarting in 5 s (the address will change)…")
            self.url = ""
            time.sleep(5)

    def stop(self) -> None:
        self._stop = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


class TailscaleFunnel:
    """Runs `tailscale funnel <port>` in the foreground (it stops when we do) and restarts it if it dies or goes stale."""

    def __init__(self, exe: str, port: int, url: str, on_up, *,
                 health_interval: float = 60.0, fail_threshold: int = 2, restart_delay: float = 5.0, probe=None):
        self.exe, self.port, self.url, self.on_up = exe, port, url, on_up
        self.health_interval, self.fail_threshold = health_interval, fail_threshold
        self.restart_delay = restart_delay
        self._probe = probe or probe_public
        self.proc: subprocess.Popen | None = None
        self._stop = False
        self._stop_ev = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True).start()

    def _watch(self, proc: subprocess.Popen, done: threading.Event) -> None:
        """Restart `tailscale funnel` if it silently stops answering from the public internet (e.g. after Wi-Fi/IP changes)."""
        if self.health_interval <= 0:
            return
        fails = 0
        while not self._stop_ev.wait(self.health_interval):
            if done.is_set() or proc.poll() is not None:
                return
            ok = False
            try:
                ok = bool(self._probe(self.url))
            except Exception:
                ok = False
            if done.is_set() or self._stop or proc.poll() is not None:
                return
            if ok:
                fails = 0
                continue
            fails += 1
            if fails >= self.fail_threshold:
                print("\n[tailscale] funnel stopped answering from the internet; restarting…")
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                except OSError:
                    pass
                return

    def _loop(self) -> None:
        announced = False
        while not self._stop:
            proc = subprocess.Popen([self.exe, "funnel", str(self.port)],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.proc = proc
            if not announced:
                announced = True
                threading.Thread(target=self.on_up, args=(self.url,), daemon=True).start()
            done = threading.Event()
            threading.Thread(target=self._watch, args=(proc, done), daemon=True).start()
            try:
                for line in proc.stdout:                     # shows e.g. the link to switch Funnel on
                    if line.strip():
                        print(f"[tailscale] {line.rstrip()}")
            finally:
                done.set()
                proc.wait()
            if self._stop:
                return
            print("\n[tailscale] funnel stopped unexpectedly; restarting in 5 s (the address stays the same)…")
            self._stop_ev.wait(self.restart_delay)

    def stop(self) -> None:
        self._stop = True
        self._stop_ev.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


def announce(url: str, save: bool, permanent: bool = False, background: bool = False) -> None:
    kind = "permanent address" if permanent else "address created"
    print(f"\n[tunnel] {kind}: {url}\n[tunnel] checking that it works from the internet…")
    end, works = time.time() + 90, False
    while time.time() < end and not works:
        works = probe_public(url)
        if not works:
            time.sleep(3)
    if not works:
        if permanent:
            print("[tunnel] could not confirm the address yet. If the [tailscale] lines above show a link, open it to allow "
                  "Funnel, then check again in a browser. A brand-new ts.net name can take a few minutes to appear.")
        else:
            print("[tunnel] could not confirm the address yet. Cloudflare's free tunnels can take a minute; try opening it in a browser.")
        return
    bar = "═" * 66
    print(f"\n{bar}\n  YOUR RELAY IS ONLINE (verified from the internet)\n\n  Address to share:  {url}\n{bar}")
    print("  Everyone pastes this into the app:  Settings → Connection → Test → Save")
    if permanent:
        print("  This address stays the same every time you start the relay.")
    if save:
        sys.path.insert(0, ROOT)
        try:
            import relay_config
            relay_config.set_relay_url(url)
            print("  (Saved as this computer's relay setting.)")
        except Exception as exc:                                  # never let this stop the relay
            print(f"  (Could not save the setting automatically: {exc})")
        if permanent:
            if not background:                             # a login item runs from a copy: nothing to bundle there
                write_bundled_address(url)
    if not local_dns_ready(url):
        print("\n  NOTE: THIS computer has not learned the new name yet (common with free tunnels).")
        print("  Other computers and phones are usually fine. Here, wait 1-2 minutes, or flush the DNS cache:")
        if platform.system() == "Darwin":
            print("      sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder")
        elif platform.system() == "Windows":
            print("      ipconfig /flushdns")
        else:
            print("      sudo resolvectl flush-caches")
        print("  (Or set this computer's DNS servers to 1.1.1.1 and 8.8.8.8.)")
    print("\n  Running in the background; it starts again at every login.\n" if background
          else "\n  Keep this window open. Press Ctrl+C to stop.\n")


def write_bundled_address(url: str, root: str = ROOT) -> None:
    """Ship the permanent address with the app: relay_config.bundled_default() reads this file, and the spec bundles it."""
    path = os.path.join(root, "default_config.json")
    try:
        with open(path) as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    if data.get("relay_url") == url:
        return
    data["relay_url"] = url
    try:
        _atomic_write_bytes(path, (json.dumps(data, indent=2) + "\n").encode("utf-8"), mode=0o644)
        print(f"  (Written to {os.path.basename(path)}: apps built or run from this folder use it by default.)")
    except OSError as exc:
        print(f"  (Could not write {os.path.basename(path)}: {exc})")


# ── start at login ───────────────────────────────────────────────────────────────────────────────
# macOS does not let programs started at login read Desktop, Documents or Downloads (or iCloud Drive) until someone
# clicks "Allow" in a prompt: the relay would just hang at startup. From there, a copy of the few files the relay needs
# (and its data) is installed in ~/Library/Application Support/ANSX Relay instead.
_MAC_PROTECTED = ("Desktop", "Documents", "Downloads", os.path.join("Library", "Mobile Documents"))
RELAY_FILES = ("run_relay.py", "relay_config.py", "paths.py", "engine.py")   # + relay/ + native libshatter
_NATIVE_LIBS = ("libshatter.dylib", "libshatter.so", "shatter.dll")


def in_protected_folder(path: str) -> bool:
    if platform.system() != "Darwin":
        return False
    home = os.path.realpath(os.path.expanduser("~"))
    p = os.path.realpath(path)
    return any(p == os.path.join(home, d) or p.startswith(os.path.join(home, d) + os.sep) for d in _MAC_PROTECTED)


def login_home() -> str:
    return os.path.join(os.path.expanduser("~"), "Library", "Application Support", "ANSX Relay")


def stage_for_login(args) -> tuple[str, str]:
    """Copy the relay out of a protected folder. Returns (script, data folder). Existing relay data is copied once."""
    app_dir, data_dir = os.path.join(login_home(), "app"), os.path.join(login_home(), "data")
    os.makedirs(app_dir, mode=0o700, exist_ok=True)
    for name in RELAY_FILES:
        src = os.path.join(ROOT, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(app_dir, name))
    for lib_name in _NATIVE_LIBS:
        src = os.path.join(ROOT, lib_name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(app_dir, lib_name))
        sha_src = f"{src}.sha256"
        if os.path.isfile(sha_src):
            shutil.copy2(sha_src, os.path.join(app_dir, f"{lib_name}.sha256"))
    pkg = os.path.join(app_dir, "relay")
    if os.path.isdir(pkg):
        shutil.rmtree(pkg)                                # always the current version of the server
    shutil.copytree(os.path.join(ROOT, "relay"), pkg, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    src_data = os.path.abspath(args.data)
    if not os.path.exists(data_dir):
        if os.path.isdir(src_data):
            shutil.copytree(src_data, data_dir)           # keep registered names and files waiting to be picked up
        else:
            os.makedirs(data_dir, mode=0o700)
    return os.path.join(app_dir, "run_relay.py"), data_dir


def autostart_command(args, script: str = "", data: str = "") -> list[str]:
    """The command that login should run: this script with the same options, marked as an automatic start."""
    cmd = [python_for_autostart(), script or os.path.join(ROOT, "run_relay.py"), "--port", str(args.port),
           "--host", args.host, "--data", data or os.path.abspath(args.data), "--autostart"]
    cmd += ["--tunnel"] if args.tunnel else ["--tailscale"] if args.tailscale else []
    cmd += ["--no-save"] if args.no_save else []
    return cmd


def python_for_autostart() -> str:
    """On Windows, pythonw.exe runs without a console window popping up at every login."""
    if platform.system() == "Windows":
        w = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if os.path.exists(w):
            return w
    return sys.executable


def autostart_log() -> str:
    home = os.path.expanduser("~")
    if platform.system() == "Darwin":
        return os.path.join(home, "Library", "Logs", "ANSX Relay", "relay.log")
    return os.path.join(home, ".ansx_vault", "relay.log")


def launchd_plist(cmd: list[str], log: str, path_env: str) -> bytes:
    return plistlib.dumps({
        "Label": AUTOSTART_LABEL, "ProgramArguments": cmd, "WorkingDirectory": os.path.dirname(cmd[1]),
        "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 30,        # restarted if it ever stops
        "StandardOutPath": log, "StandardErrorPath": log,
        "EnvironmentVariables": {"PATH": path_env},       # login items get a bare PATH: keep tailscale/cloudflared findable
    })


def _systemd_escape(val: str) -> str:
    if "\n" in val or "\r" in val:
        raise ValueError("Invalid control character in systemd value.")
    val = val.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{val}"' if any(ch in val for ch in (" ", "\t", ";")) else val


def systemd_unit(cmd: list[str], path_env: str) -> str:
    quoted = " ".join(_systemd_escape(c) for c in cmd)
    safe_root = _systemd_escape(ROOT)
    safe_path = path_env.replace("\n", "").replace("\r", "").replace("%", "%%")
    return (f"[Unit]\nDescription=ANSX relay\nAfter=network-online.target\n\n"
            f"[Service]\nWorkingDirectory={safe_root}\nEnvironment=PATH={safe_path}\nExecStart={quoted}\n"
            f"Restart=on-failure\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n")


def windows_task_command(cmd: list[str], log: str) -> list[str]:
    for part in list(cmd) + [log]:
        if any(ch in part for ch in ("\n", "\r", "&", "|", "^")):
            raise ValueError(f"Unsafe character in Windows scheduled task argument: {part!r}")
    run = subprocess.list2cmdline(cmd + ["--log", log])
    return ["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", AUTOSTART_TASK, "/TR", run]


def _launchd_paths() -> tuple[str, str]:
    agent = os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", AUTOSTART_LABEL + ".plist")
    return agent, f"gui/{os.getuid()}"


def _wait_until_unloaded(domain: str, seconds: float = 15) -> None:
    """launchd stops a running job asynchronously; registering it again before it is gone fails with error 5."""
    end = time.time() + seconds
    while time.time() < end:
        if subprocess.run(["launchctl", "print", f"{domain}/{AUTOSTART_LABEL}"], capture_output=True).returncode != 0:
            return
        time.sleep(0.5)


def _systemd_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", "ansx-relay.service")


def install_autostart(args) -> int:
    staged = in_protected_folder(ROOT)
    if staged:
        script, data = stage_for_login(args)
        cmd = autostart_command(args, script, data)
    else:
        cmd = autostart_command(args)
    log, system = autostart_log(), platform.system()
    os.makedirs(os.path.dirname(log), exist_ok=True)
    path_env = os.environ.get("PATH", "")
    if system == "Darwin":
        agent, domain = _launchd_paths()
        os.makedirs(os.path.dirname(agent), exist_ok=True)
        subprocess.run(["launchctl", "bootout", f"{domain}/{AUTOSTART_LABEL}"], capture_output=True)   # replace an old one
        _wait_until_unloaded(domain)
        _atomic_write_bytes(agent, launchd_plist(cmd, log, path_env), mode=0o600)
        for attempt in range(5):                           # "Bootstrap failed: 5" while an old copy is still stopping
            r = subprocess.run(["launchctl", "bootstrap", domain, agent], capture_output=True, text=True)
            if r.returncode == 0:
                break
            time.sleep(1.5)
    elif system == "Linux":
        unit = _systemd_path()
        os.makedirs(os.path.dirname(unit), exist_ok=True)
        _atomic_write_bytes(unit, systemd_unit(cmd, path_env).encode("utf-8"), mode=0o600)
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
        r = subprocess.run(["systemctl", "--user", "enable", "--now", "ansx-relay.service"], capture_output=True, text=True)
    elif system == "Windows":
        r = subprocess.run(windows_task_command(cmd, log), capture_output=True, text=True)
    else:
        sys.exit(f"Starting at login is not supported on {system}.")
    if r.returncode != 0:
        sys.exit(f"Could not register the relay to start at login: {(r.stderr or r.stdout).strip()}")
    print("The relay will now start by itself whenever you log in"
          + (" (and it has been started now)." if system != "Windows" else " (from your next login)."))
    print(f"  runs:  {subprocess.list2cmdline(cmd)}\n  log:   {log if system != 'Linux' else 'journalctl --user -u ansx-relay'}")
    print("  undo:  python run_relay.py --remove-autostart")
    if staged:
        print(f"  (This folder is protected by macOS, so the relay runs from a copy in {login_home()},\n"
              "   with its own data folder. After updating the app, run this command again to refresh the copy.)")
    return 0


def remove_autostart() -> int:
    system = platform.system()
    if system == "Darwin":
        agent, domain = _launchd_paths()
        subprocess.run(["launchctl", "bootout", f"{domain}/{AUTOSTART_LABEL}"], capture_output=True)
        existed = os.path.exists(agent)
        if existed:
            os.remove(agent)
    elif system == "Linux":
        subprocess.run(["systemctl", "--user", "disable", "--now", "ansx-relay.service"], capture_output=True)
        existed = os.path.exists(_systemd_path())
        if existed:
            os.remove(_systemd_path())
    elif system == "Windows":
        existed = subprocess.run(["schtasks", "/Delete", "/F", "/TN", AUTOSTART_TASK], capture_output=True).returncode == 0
    else:
        existed = False
    print("The relay no longer starts at login." if existed else "The relay was not set to start at login.")
    return 0


def _keep_trying(step, autostart: bool):
    """At login the network or Tailscale may not be up yet: an automatic start waits for them instead of giving up."""
    while True:
        try:
            return step()
        except SystemExit as exc:
            if not autostart:
                raise
            print(f"{exc}\n(Started at login: trying again in 30 s.)")
            time.sleep(30)


def main() -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)     # show output immediately, even when piped to a file or a service
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Run the ANSX relay on this computer.")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to allow other computers on your network directly")
    ap.add_argument("--data", default=os.path.join(ROOT, "relay_data"), help="where names and waiting files are kept")
    public = ap.add_mutually_exclusive_group()
    public.add_argument("--tunnel", action="store_true", help="also create a free public https address (Cloudflare; changes each start)")
    public.add_argument("--tailscale", action="store_true",
                        help="also publish a PERMANENT https address with Tailscale Funnel (needs Tailscale, signed in)")
    ap.add_argument("--no-save", action="store_true", help="do not save the public address as this computer's setting")
    ap.add_argument("--install-autostart", action="store_true",
                    help="start the relay (with these options) automatically at every login")
    ap.add_argument("--remove-autostart", action="store_true", help="stop starting the relay at login")
    ap.add_argument("--autostart", action="store_true", help=argparse.SUPPRESS)       # set by the login entry
    ap.add_argument("--log", help=argparse.SUPPRESS)                                  # Windows login entry: output file
    args = ap.parse_args()
    if args.remove_autostart:
        return remove_autostart()
    if args.log:                                  # the Windows login entry has no console: send all output to a file
        os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
        fd = os.open(args.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        os.close(fd)
        sys.stdout = sys.stderr = open(1, "w", buffering=1, closefd=False)

    ts_exe = ts_url = ""
    if args.tailscale:                            # check before starting anything, so a mistake costs nothing
        ts_exe = tailscale_exe()
        if not ts_exe:
            sys.exit(f"Tailscale is not installed.\nInstall it with:  {tailscale_install_hint()}")
        check_tailscale_version(ts_exe)
        if not args.install_autostart:            # at login the address is looked up then (Tailscale may start later)
            ts_url = _keep_trying(lambda: tailscale_address(ts_exe), args.autostart)
    if args.install_autostart:
        if args.tunnel:
            print("Note: a Cloudflare tunnel gets a NEW address at every login. Use --tailscale for one that stays the same.")
        return install_autostart(args)

    local = f"http://127.0.0.1:{args.port}"
    relay = None                                  # stays None when we reuse a relay that is already running
    if wait_until_up(local, 1.5):
        print(f"A relay is already running on port {args.port}. Reusing it (its data is untouched).")
    else:
        if port_in_use(args.port):
            sys.exit(f"Port {args.port} is used by another program that is not an ANSX relay.\n"
                     f"Use a different port:  python3 run_relay.py --tunnel --port {args.port + 1}")
        env = dict(os.environ, ANSX_RELAY_DATA=args.data)
        if args.tunnel or args.tailscale:
            env["ANSX_TRUST_PROXY"] = "1"
        relay = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "relay.server:create_app", "--factory", "--host", args.host,
             "--port", str(args.port), "--log-level", "warning", "--proxy-headers",
             "--ws", "none"],                                  # the relay has no WebSocket routes
            cwd=ROOT, env=env)
        if not wait_until_up(local, 20):
            relay.terminate()
            sys.exit("The relay did not start. See the error above; you can also try --port %d." % (args.port + 1))
        print(f"Relay running at {local}   (data folder: {args.data})")

    tunnel = None
    if args.tunnel:
        print("Opening a free public tunnel (takes a few seconds)…")
        tunnel = Tunnel(args.port, lambda u: announce(u, save=not args.no_save, background=args.autostart))
        tunnel.start()
    elif args.tailscale:
        print(f"Publishing {ts_url} with Tailscale Funnel…")
        tunnel = TailscaleFunnel(ts_exe, args.port, ts_url,
                                 lambda u: announce(u, save=not args.no_save, permanent=True, background=args.autostart))
        tunnel.start()
    else:
        print("No tunnel: only this computer (and your local network, with --host 0.0.0.0) can reach it.")

    awake = None
    if platform.system() == "Darwin" and shutil.which("caffeinate"):
        awake = subprocess.Popen(["caffeinate", "-i", "-w", str(os.getpid())])   # stop the Mac idling to sleep while we run

    def shutdown(*_a):
        print("\nStopping…")
        if tunnel:
            tunnel.stop()
        if relay is not None:                       # only stop a relay that this launcher started
            relay.terminate()
        if awake:
            awake.terminate()
        sys.exit(0)

    if relay is None and tunnel is None:
        print("Nothing to start: a relay is already running and no tunnel was requested (add --tunnel or --tailscale).")
        return 0
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    while True:
        if relay is not None and relay.poll() is not None:
            print("The relay stopped unexpectedly (exit code %s)." % relay.returncode)
            if tunnel:
                tunnel.stop()
            return 1
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
