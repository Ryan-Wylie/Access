#!/usr/bin/env python3
"""final.py - single-file Mullvad-tunneled browser.

mullvad.py (userspace WireGuard tunnel + loopback SOCKS5 proxy) and
browser.py (PyQt6/QtWebEngine browser) merged into one runnable file.

    python final.py --config mullvad.conf
    python final.py --account 1234... mullvad.conf --country gb
"""

from __future__ import annotations

"""mullvad.py - userspace WireGuard tunnel + local SOCKS5 proxy for Mullvad.

The whole tunnel runs in-process (no admin rights, no system-wide interface)
on top of the `wireguard-requests` Rust backend. A loopback SOCKS5 proxy is
exposed that the browser points at. Hostnames are resolved through the
tunnel's DNS server (Mullvad 10.64.0.1), so lookups never touch the local
resolver.

Public surface:
    load_config(path)              -> WireGuardConfig
    fetch_config(account, path)    -> WireGuardConfig   (Mullvad API)
    Tunnel(config)                 -> userspace tunnel
    Socks5Proxy(tunnel)            -> loopback proxy (fan-out to the tunnel)
    SystemTunnel(conf_path)        -> wg-quick / wireguard.exe backend
    self_test(tunnel)              -> dict of exit-node info

CLI:
    python mullvad.py test wg.conf
    python mullvad.py proxy wg.conf        # block, print port, serve SOCKS5
    python mullvad.py fetch ACCOUNTNUM out.conf
"""


import argparse
import base64
import json
import os
import platform
import shutil
import logging
import logging.handlers
import faulthandler
import traceback
import random
import socket
import ssl
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

# --------------------------------------------------------------------------- #
# Startup diagnostics and Python interpreter discovery
# --------------------------------------------------------------------------- #
_LOG_DIR = Path.home() / ".shield_browser" / "logs"
_LOG_FILE = _LOG_DIR / "startup.log"
_LOGGER = logging.getLogger("shield_browser")
_FAULT_LOG_HANDLE = None


def _setup_startup_logging() -> None:
    """Create a rotating diagnostic log; never make logging fatal."""
    global _FAULT_LOG_HANDLE
    try:
        _LOG_DIR.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            _LOG_FILE, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(process)d %(name)s: %(message)s"
        ))
        _LOGGER.setLevel(logging.INFO)
        if not _LOGGER.handlers:
            _LOGGER.addHandler(handler)
        _LOGGER.propagate = False
        try:
            _FAULT_LOG_HANDLE = open(
                _LOG_DIR / "faults.log", "a", encoding="utf-8"
            )
            faulthandler.enable(_FAULT_LOG_HANDLE, all_threads=True)
        except Exception:
            _LOGGER.exception("Could not enable faulthandler")
    except Exception:
        # Logging must never prevent the application from starting.
        pass


def _install_exception_logging() -> None:
    def _handle_exception(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        _LOGGER.critical(
            "Uncaught exception", exc_info=(exc_type, exc_value, exc_tb)
        )
        try:
            print("\nShield Browser crashed. Details:", _LOG_FILE, file=sys.stderr)
            traceback.print_exception(exc_type, exc_value, exc_tb)
        except Exception:
            pass

    sys.excepthook = _handle_exception
    if hasattr(threading, "excepthook"):
        def _thread_exception(args):
            _LOGGER.error(
                "Uncaught exception in thread %s",
                getattr(args.thread, "name", "unknown"),
                exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
            )
        threading.excepthook = _thread_exception


def _find_python_launcher() -> tuple[list[str], str]:
    """Find a Python executable matching the currently running interpreter.

    Prefer pythonw.exe beside the active interpreter for detached GUI mode.
    Fall back to the active python.exe rather than accidentally selecting an
    unrelated Python installation from PATH.
    """
    override = os.environ.get("SHIELD_PYTHON", "").strip().strip('"')
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_file():
            return [str(candidate.resolve())], f"SHIELD_PYTHON={candidate}"
        _LOGGER.warning("Ignoring invalid SHIELD_PYTHON override: %s", override)

    active = Path(sys.executable).expanduser()
    candidates: list[Path] = []
    if active.name.lower() == "pythonw.exe":
        candidates.append(active)
        candidates.append(active.with_name("python.exe"))
    else:
        # Same-install pythonw is the ideal detached GUI launcher.
        candidates.append(active.with_name("pythonw.exe"))
        candidates.append(active)

    base_exe = getattr(sys, "_base_executable", None)
    if base_exe:
        base = Path(base_exe).expanduser()
        candidates.extend([base.with_name("pythonw.exe"), base])

    seen: set[str] = set()
    for candidate in candidates:
        try:
            key = os.path.normcase(str(candidate.resolve()))
            if key in seen:
                continue
            seen.add(key)
            if candidate.is_file():
                return [str(candidate.resolve())], "active Python installation"
        except OSError:
            continue

    # Last resort: search PATH. Keep pythonw ahead of python for GUI startup.
    for name in ("pythonw.exe", "python.exe", "pythonw", "python"):
        found = shutil.which(name)
        if found and Path(found).is_file():
            return [str(Path(found).resolve())], f"PATH lookup: {name}"

    # sys.executable is the only safe final fallback; the caller will log it.
    return [sys.executable], "sys.executable fallback (existence not verified)"


def _diagnose() -> int:
    """Print useful environment/dependency diagnostics without launching UI."""
    print("Shield Browser diagnostics")
    print("--------------------------")
    print(f"Platform:       {platform.platform()}")
    print(f"Python:         {sys.version.split()[0]}")
    print(f"Executable:     {sys.executable}")
    print(f"Prefix:         {sys.prefix}")
    print(f"Base prefix:    {sys.base_prefix}")
    launcher, why = _find_python_launcher()
    print(f"GUI launcher:   {' '.join(launcher)} ({why})")
    print(f"Startup log:    {_LOG_FILE}")
    failures = 0
    for module in ("wireguard_requests", "PyQt6", "PyQt6.QtWebEngineWidgets",
                   "PyQt6.QtWebEngineCore"):
        try:
            __import__(module)
            print(f"[ OK ] {module}")
        except Exception as exc:
            failures += 1
            print(f"[FAIL] {module}: {type(exc).__name__}: {exc}")
            _LOGGER.exception("Diagnostic import failed: %s", module)
    return 0 if failures == 0 else 1


_setup_startup_logging()
_install_exception_logging()
_LOGGER.info("Module loading; executable=%s; platform=%s", sys.executable, sys.platform)


try:
    import wireguard_requests as _wgr
    from wireguard_requests import WireGuardConfig, Peer
    from wireguard_requests import _native
    _WGR_IMPORT_ERROR = None
except ImportError as exc:  # defer failure so --help/--diagnose still work
    _wgr = None
    WireGuardConfig = None
    Peer = None
    _native = None
    _WGR_IMPORT_ERROR = exc
    _LOGGER.exception("Could not import wireguard-requests")


def _require_wireguard() -> None:
    if _WGR_IMPORT_ERROR is not None:
        raise RuntimeError(
            "wireguard-requests is required for VPN functionality. Install it "
            "with: python -m pip install 'wireguard-requests>=0.0.2'. "
            f"Import error: {_WGR_IMPORT_ERROR}"
        ) from _WGR_IMPORT_ERROR

MULLVAD_DNS = "10.64.0.1"


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
def load_config(path: str | os.PathLike) -> WireGuardConfig:
    """Parse a Mullvad WireGuard .conf file."""
    _require_wireguard()
    cfg = WireGuardConfig.from_file(path)
    if not cfg.dns:
        cfg.dns = [MULLVAD_DNS]
    return cfg


# --------------------------------------------------------------------------- #
# Account API + key generation (pure Python X25519, RFC 7748)
# --------------------------------------------------------------------------- #
_P = 2**255 - 19
_A24 = 121665


def _x25519(scalar: bytes, base: bytes = (9).to_bytes(32, "little")) -> bytes:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(base, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0

    def cswap(s, a, b):
        dummy = s * ((a - b) % _P)
        return (a - dummy) % _P, (b + dummy) % _P

    for t in range(254, -1, -1):
        kt = (n >> t) & 1
        swap ^= kt
        x2, x3 = cswap(swap, x2, x3)
        z2, z3 = cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    x2, x3 = cswap(swap, x2, x3)
    z2, z3 = cswap(swap, z2, z3)
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def generate_keypair() -> tuple[str, str]:
    """Return (private_b64, public_b64) as WireGuard-formatted keys."""
    raw = bytearray(os.urandom(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    priv = bytes(raw)
    return (base64.b64encode(priv).decode(),
            base64.b64encode(_x25519(priv)).decode())


def public_from_private(private_b64: str) -> str:
    return base64.b64encode(_x25519(base64.b64decode(private_b64))).decode()


class MullvadError(RuntimeError):
    def __init__(self, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.code = code


class DeviceLimitError(MullvadError):
    def __init__(self, devices: list):
        super().__init__("account device limit reached")
        self.devices = devices


class MullvadClient:
    """Minimal client for the Mullvad account + relay API."""

    HOST = "https://api.mullvad.net"

    def __init__(self, account: str):
        self.account = account.replace(" ", "").strip()
        self._token: Optional[str] = None

    def _request(self, method: str, path: str, body=None, auth: bool = False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.HOST + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "mullvad-browser/1.0")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode()
            try:
                meta = json.loads(payload)
            except ValueError:
                meta = {}
            raise MullvadError(
                f"{exc.code} {meta.get('code') or ''} "
                f"{meta.get('detail') or payload}".strip(),
                code=meta.get("code"),
            )

    @property
    def token(self) -> str:
        if self._token is None:
            data = self._request("POST", "/auth/v1/webtoken",
                                 {"account_number": self.account})
            self._token = data["access_token"]
        return self._token

    def list_devices(self) -> list:
        return self._request("GET", "/accounts/v1/devices", auth=True)

    def create_device(self, pubkey: str) -> dict:
        return self._request("POST", "/accounts/v1/devices",
                             {"pubkey": pubkey, "hijack_dns": True}, auth=True)

    def rotate_device(self, device_id: str, pubkey: str) -> dict:
        return self._request("PUT", f"/accounts/v1/devices/{device_id}/pubkey",
                             {"pubkey": pubkey}, auth=True)

    def delete_device(self, device_id: str) -> None:
        self._request("DELETE", f"/accounts/v1/devices/{device_id}", auth=True)

    def relays(self, country: Optional[str] = None,
               city: Optional[str] = None) -> list:
        data = self._request("GET", "/public/relays/wireguard/v1")
        picked = []
        for c in data.get("countries", []):
            code = (c.get("code") or "").lower()
            name = (c.get("name") or "").lower()
            if country:
                q = country.lower()
                if q != code and q not in name:
                    continue
            for ci in c.get("cities", []):
                if city and city.lower() not in ci.get("name", "").lower():
                    continue
                for r in ci.get("relays", []):
                    if r.get("ipv4_addr_in"):
                        picked.append(r)
        return picked


def _existing_private(out_path) -> Optional[str]:
    p = Path(out_path)
    if not p.exists():
        return None
    for line in p.read_text().splitlines():
        line = line.strip()
        if line.lower().startswith("privatekey"):
            return line.split("=", 1)[1].strip()
    return None


def _build_conf(private_b64: str, addresses: list, peer_pub: str,
                endpoint: str) -> str:
    return (
        "[Interface]\n"
        f"PrivateKey = {private_b64}\n"
        f"Address = {', '.join(addresses)}\n"
        f"DNS = {MULLVAD_DNS}\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {peer_pub}\n"
        f"Endpoint = {endpoint}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
    )


def fetch_config(account: str, out_path: str | os.PathLike,
                 device_id: Optional[str] = None,
                 country: Optional[str] = None,
                 city: Optional[str] = None) -> WireGuardConfig:
    """Create (or reuse) a Mullvad device and write a complete .conf.

    A working config needs YOUR private key, which Mullvad never stores, so a
    keypair is generated and its public half registered as a device. If
    `out_path` already holds a key registered to a device, that device is
    reused and no new slot is consumed. When the account is full, pass
    `device_id` to take over one existing slot (its pubkey is rotated).
    """
    client = MullvadClient(account)
    private_b64, public_b64 = generate_keypair()
    addresses: list = []

    existing = _existing_private(out_path)
    if existing:
        try:
            existing_pub = public_from_private(existing)
            for dev in client.list_devices():
                if dev.get("pubkey") == existing_pub:
                    private_b64 = existing
                    addresses = [dev["ipv4_address"]]
                    if dev.get("ipv6_address"):
                        addresses.append(dev["ipv6_address"])
                    break
        except MullvadError:
            pass

    if not addresses:
        try:
            if device_id:
                dev = client.rotate_device(device_id, public_b64)
            else:
                dev = client.create_device(public_b64)
            addresses = [dev["ipv4_address"]]
            if dev.get("ipv6_address"):
                addresses.append(dev["ipv6_address"])
        except MullvadError as exc:
            if exc.code == "MAX_DEVICES_REACHED":
                raise DeviceLimitError(client.list_devices())
            raise

    relays = client.relays(country, city)
    if not relays:
        raise MullvadError("no relays matched the given country/city")
    relay = random.choice(relays)

    Path(out_path).write_text(
        _build_conf(private_b64, addresses, relay["public_key"],
                    f"{relay['ipv4_addr_in']}:51820")
    )
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return load_config(out_path)


# --------------------------------------------------------------------------- #
# Userspace tunnel
# --------------------------------------------------------------------------- #
class Tunnel:
    """A single userspace WireGuard tunnel backed by boringtun/smoltcp."""

    def __init__(self, config: WireGuardConfig):
        _require_wireguard()
        self.config = config
        self._tunnel = _native.WgTunnel(config.to_native())

    @classmethod
    def from_file(cls, path: str | os.PathLike) -> "Tunnel":
        return cls(load_config(path))

    def connect(self, host: str, port: int):
        """Open a TCP stream through the tunnel; DNS resolves via tunnel."""
        return self._tunnel.create_stream(host, port)

    def resolve(self, hostname: str) -> str:
        return self._tunnel.resolve_dns(hostname)

    def alive(self) -> bool:
        return self._tunnel.is_alive()

    def close(self) -> None:
        try:
            self._tunnel.close()
        except Exception:
            pass

    def __enter__(self) -> "Tunnel":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# --------------------------------------------------------------------------- #
# SOCKS5 proxy -> tunnel
# --------------------------------------------------------------------------- #
class Socks5Proxy:
    """Minimal RFC 1928 SOCKS5 CONNECT proxy whose upstream is the tunnel.

    One thread per client; each accepted connection is pumped bidirectionally
    between the real loopback socket and a WireGuard stream. Only CONNECT is
    supported (what browsers use for HTTP and HTTPS).
    """

    def __init__(self, tunnel: Tunnel, host: str = "127.0.0.1", port: int = 0):
        self.tunnel = tunnel
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((host, port))
        self._listener.listen(128)
        self.host, self.port = self._listener.getsockname()[:2]
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "Socks5Proxy":
        self._thread = threading.Thread(target=self._serve, name="socks5-accept", daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._listener.accept()
            except OSError:
                break
            threading.Thread(
                target=self._handle, args=(client,), daemon=True
            ).start()

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("short read")
            buf += chunk
        return bytes(buf)

    def _handshake(self, client: socket.socket) -> tuple[str, int]:
        ver, nmethods = self._recv_exact(client, 2)
        if ver != 5:
            raise ConnectionError(f"bad socks version {ver}")
        self._recv_exact(client, nmethods)
        client.sendall(b"\x05\x00")  # no auth

        ver, cmd, _rsv, atyp = self._recv_exact(client, 4)
        if ver != 5:
            raise ConnectionError("bad request version")
        if atyp == 1:        # IPv4
            host = socket.inet_ntoa(self._recv_exact(client, 4))
        elif atyp == 3:      # domain
            (dlen,) = self._recv_exact(client, 1)
            host = self._recv_exact(client, dlen).decode("idna")
        elif atyp == 4:      # IPv6
            host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(client, 16))
        else:
            raise ConnectionError(f"bad atyp {atyp}")
        (port,) = struct.unpack("!H", self._recv_exact(client, 2))
        if cmd != 1:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            raise ConnectionError("only CONNECT supported")
        return host, port

    @staticmethod
    def _reply(client: socket.socket, code: int) -> None:
        client.sendall(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))

    def _handle(self, client: socket.socket) -> None:
        stream = None
        try:
            client.settimeout(120)
            host, port = self._handshake(client)
            try:
                stream = self.tunnel.connect(host, port)
            except Exception:
                self._reply(client, 0x05)  # connection refused
                return
            self._reply(client, 0x00)
            client.settimeout(None)
            self._pump(client, stream)
        except Exception:
            pass
        finally:
            for closer in (lambda: client.close(),
                           lambda: stream and stream.close()):
                try:
                    closer()
                except Exception:
                    pass

    @staticmethod
    def _pump(client: socket.socket, stream) -> None:
        done = threading.Event()

        def close_both() -> None:
            if done.is_set():
                return
            done.set()
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                stream.close()
            except Exception:
                pass

        def local_to_remote() -> None:
            try:
                while not done.is_set():
                    data = client.recv(65536)
                    if not data:
                        break
                    stream.sendall(data)
            except Exception:
                pass
            finally:
                close_both()

        def remote_to_local() -> None:
            try:
                while not done.is_set():
                    data = stream.recv(65536)
                    if not data:
                        break
                    client.sendall(data)
            except Exception:
                pass
            finally:
                close_both()

        t = threading.Thread(target=local_to_remote, daemon=True)
        t.start()
        remote_to_local()
        t.join(timeout=5)

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# System tunnel (full-device) - fallback, needs privileges
# --------------------------------------------------------------------------- #
class SystemTunnel:
    """Bring Mullvad up as a real OS interface via wg-quick / wireguard.exe."""

    def __init__(self, conf_path: str | os.PathLike):
        self.conf = Path(conf_path).resolve()
        self.name = self.conf.stem
        self.os = platform.system()

    def up(self) -> None:
        if self.os == "Windows":
            exe = self._windows_wireguard()
            self._run([exe, "/installtunnelservice", str(self.conf)])
        else:
            self._run(["wg-quick", "up", str(self.conf)], sudo=True)

    def down(self) -> None:
        if self.os == "Windows":
            exe = self._windows_wireguard()
            self._run([exe, "/uninstalltunnelservice", self.name])
        else:
            self._run(["wg-quick", "down", str(self.conf)], sudo=True)

    @staticmethod
    def _windows_wireguard() -> str:
        for candidate in (
            r"C:\Program Files\WireGuard\wireguard.exe",
            r"C:\Program Files (x86)\WireGuard\wireguard.exe",
        ):
            if os.path.exists(candidate):
                return candidate
        return "wireguard.exe"

    def _run(self, cmd: list[str], sudo: bool = False) -> None:
        if sudo and os.geteuid() != 0 if hasattr(os, "geteuid") else False:
            cmd = ["sudo", *cmd]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"{' '.join(cmd)} failed ({proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()}"
            )


# --------------------------------------------------------------------------- #
# Self-test: prove the exit node through the tunnel
# --------------------------------------------------------------------------- #
def self_test(tunnel: Tunnel, timeout: float = 20.0) -> dict:
    _require_wireguard()
    from wireguard_requests import WireGuardSocket

    sock = WireGuardSocket(tunnel._tunnel)
    sock.settimeout(timeout)
    sock.connect(("am.i.mullvad.net", 443))
    ctx = ssl.create_default_context()
    tls = sock.wrap_tls("am.i.mullvad.net", ctx)
    req = (
        "GET /json HTTP/1.1\r\n"
        "Host: am.i.mullvad.net\r\n"
        "User-Agent: mullvad-py/1.0\r\n"
        "Connection: close\r\n\r\n"
    )
    tls.sendall(req.encode())
    raw = bytearray()
    while True:
        chunk = tls.recv(65536)
        if not chunk:
            break
        raw += chunk
    body = bytes(raw).split(b"\r\n\r\n", 1)[-1]
    return json.loads(body.decode())

# --------------------------------------------------------------------------- #
# Single-file merge shim: the browser code referred to mullvad as `mw`.
# Point `mw` at this module's own namespace so mw.Tunnel, mw.MullvadError,
# mw.Socks5Proxy, mw.self_test, mw.fetch_config, etc. resolve to the
# definitions above.
# --------------------------------------------------------------------------- #
mw = sys.modules[__name__]


import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote_plus


CHECK_URL = "https://am.i.mullvad.net/"
SEARCH_URL = "https://duckduckgo.com/?q="


# --------------------------------------------------------------------------- #
# Proxy / tunnel bring-up + environment (must run before QApplication)
# --------------------------------------------------------------------------- #
def _proxy_process(conf_path: str, conn) -> None:
    """Child process: own the WireGuard tunnel + SOCKS5 proxy.

    The Rust WgStream bindings block while pumping; with a Python proxy in the
    GUI process that holds the GIL and starves the Qt event loop on high
    connection-count pages (speed tests). Running it out-of-process keeps the
    window responsive no matter how saturated the tunnel gets.
    """

    try:
        tunnel = mw.Tunnel.from_file(conf_path)
        proxy = mw.Socks5Proxy(tunnel).start()
    except Exception as exc:  # report, then die
        _LOGGER.exception("WireGuard proxy worker failed during startup")
        try:
            conn.send(("error", f"{type(exc).__name__}: {exc}"))
        except Exception:
            pass
        return

    try:
        conn.send(("ready", proxy.port,
                   f"tunnel up - socks5 127.0.0.1:{proxy.port}"))
        while True:
            try:
                msg = conn.recv()
            except EOFError:
                break
            if msg == "stop":
                break
    finally:
        proxy.close()
        tunnel.close()


def _start_proxy_process(conf_path) -> tuple[int, str, Callable[[], None]]:
    import multiprocessing as mp

    ctx = mp.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe()
    proc = ctx.Process(target=_proxy_process,
                       args=(str(Path(conf_path).resolve()), child_conn),
                       daemon=True)
    try:
        proc.start()
    except Exception:
        _LOGGER.exception("Could not start WireGuard proxy worker")
        parent_conn.close()
        child_conn.close()
        raise
    child_conn.close()
    if not parent_conn.poll(30):
        _LOGGER.error("Proxy worker did not report ready within 30 seconds; pid=%s", proc.pid)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=3)
        parent_conn.close()
        raise mw.MullvadError(
            "tunnel process did not become ready within 30 seconds; "
            f"see startup log: {_LOG_FILE}"
        )
    try:
        msg = parent_conn.recv()
    except EOFError as exc:
        _LOGGER.exception("Proxy worker exited before sending startup status")
        proc.join(timeout=3)
        raise mw.MullvadError(
            f"tunnel process exited during startup; see {_LOG_FILE}"
        ) from exc
    if msg[0] == "error":
        proc.join(timeout=5)
        raise mw.MullvadError(f"tunnel process error: {msg[1]}")
    _tag, port, status = msg

    def cleanup() -> None:
        try:
            parent_conn.send("stop")
        except Exception:
            pass
        proc.join(timeout=5)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=3)
        try:
            parent_conn.close()
        except Exception:
            pass

    return port, status, cleanup


def _prepare(args) -> tuple[Optional[int], str, str, Callable[[], None]]:
    """Return (proxy_port, start_url, status, cleanup)."""
    if not args.config and not args.account:
        return None, (args.home or "https://duckduckgo.com/"), "direct - no VPN", lambda: None

    conf_path = args.config
    if not conf_path:
        conf_dir = Path.home() / ".mullvad_browser"
        conf_dir.mkdir(mode=0o700, exist_ok=True)
        conf_path = str(conf_dir / "mullvad.conf")
        mw.fetch_config(args.account, conf_path, device_id=args.device,
                        country=args.country)

    if args.system:
        sys_tunnel = mw.SystemTunnel(conf_path)
        sys_tunnel.up()
        status = f"system tunnel - {Path(conf_path).stem}"
        return None, (args.home or CHECK_URL), status, lambda: None

    if args.check:
        check_tunnel = mw.Tunnel.from_file(conf_path)
        try:
            info = mw.self_test(check_tunnel)
            print(json.dumps({
                "mullvad_exit_ip": info.get("mullvad_exit_ip"),
                "exit_hostname": info.get("mullvad_exit_ip_hostname"),
                "ip": info.get("ip"),
                "country": info.get("country"),
            }, indent=2))
        except Exception as exc:
            print(f"self-test failed: {exc}")
        finally:
            check_tunnel.close()

    port, status, cleanup = _start_proxy_process(conf_path)
    return port, (args.home or CHECK_URL), status, cleanup


def _apply_chromium_flags(proxy_port: Optional[int]) -> None:
    flags: list[str] = [
        # Report as plain Chrome, not an embedded automation runtime.
        "--disable-blink-features=AutomationControlled",
    ]
    if proxy_port:
        flags += [
            f"--proxy-server=socks5://127.0.0.1:{proxy_port}",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]
    base = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "").strip()
    combined = " ".join([base, *flags]).strip()
    if combined:
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = combined


# --------------------------------------------------------------------------- #
# GUI
# --------------------------------------------------------------------------- #
NTP_HTML = """<!doctype html><html><head><meta charset="utf-8"><style>
  html,body{height:100%;margin:0;background:#fff;color:#202124;
    font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
  .wrap{display:flex;flex-direction:column;align-items:center;justify-content:center;
    height:100%;gap:26px;padding-bottom:60px;box-sizing:border-box}
  .logo{font-size:46px;font-weight:800;letter-spacing:-1.5px}
  .logo b{color:#1a73e8}
  form{width:min(580px,84vw)}
  input{width:100%;height:50px;border-radius:25px;border:1px solid #dfe1e5;
    padding:0 22px;font-size:16px;outline:none;box-shadow:0 1px 2px rgba(0,0,0,.06);
    transition:border-color .15s,box-shadow .15s}
  input:focus{border-color:#1a73e8;box-shadow:0 1px 8px rgba(26,115,232,.28)}
  .tiles{display:flex;gap:16px;flex-wrap:wrap;justify-content:center;max-width:660px}
  a.tile{width:98px;height:86px;border-radius:14px;display:flex;flex-direction:column;
    align-items:center;justify-content:center;gap:8px;text-decoration:none;
    color:#3c4043;background:#f8f9fa;border:1px solid #eef0f2}
  a.tile:hover{background:#eef2f7;border-color:#e3e7ee}
  .dot{width:36px;height:36px;border-radius:11px;background:#e8f0fe;
    display:flex;align-items:center;justify-content:center;font-size:18px}
  .lab{font-size:12px}
</style></head><body><div class="wrap">
  <div class="logo">Shield<b>.</b></div>
  <form action="https://duckduckgo.com/" method="get" autocomplete="off">
    <input name="q" placeholder="Search DuckDuckGo or type a URL" autofocus>
  </form>
  <div class="tiles">
    <a class="tile" href="https://am.i.mullvad.net/"><div class="dot">&#128737;</div><div class="lab">Exit node</div></a>
    <a class="tile" href="https://duckduckgo.com/"><div class="dot">&#128269;</div><div class="lab">DuckDuckGo</div></a>
    <a class="tile" href="https://mullvad.net/"><div class="dot">&#127480;&#127466;</div><div class="lab">Mullvad</div></a>
    <a class="tile" href="https://check.torproject.org/"><div class="dot">&#129682;</div><div class="lab">Tor check</div></a>
    <a class="tile" href="https://proton.me/mail"><div class="dot">&#9993;</div><div class="lab">Mail</div></a>
  </div>
</div></body></html>"""

APP_QSS = """
* { font-family: __FONT__;
    font-size: 13px; color: #202124; }
QMainWindow, QWidget#central { background: #ffffff; }
QWidget#tabrow { background: #dee1e6; }
QWidget#navrow { background: #ffffff; border-bottom: 1px solid #e4e6eb; }
QToolButton#navbtn { border: none; border-radius: 15px; }
QToolButton#navbtn:hover { background: #f1f3f4; }
QToolButton#navbtn:pressed { background: #e3e6ea; }
QLineEdit#omnibox { background: #f1f3f4; border: 1px solid transparent;
    border-radius: 17px; padding: 7px 14px; color: #202124; }
QLineEdit#omnibox:focus { background: #ffffff; border: 1px solid #1a73e8; }
QFrame#tab { background: transparent; border-top-left-radius: 9px;
    border-top-right-radius: 9px; }
QFrame#tab[active="true"] { background: #ffffff; }
QFrame#tab:hover { background: #e7e9ed; }
QFrame#tab[active="true"]:hover { background: #ffffff; }
QLabel#tabtitle { color: #5f6368; }
QFrame#tab[active="true"] QLabel#tabtitle { color: #202124; }
QToolButton#tabclose { border: none; border-radius: 9px; color: #8a8f94; }
QToolButton#tabclose:hover { background: #dadce0; color: #202124; }
QToolButton#newtab { border: none; border-radius: 14px; font-size: 18px;
    color: #5f6368; }
QToolButton#newtab:hover { background: #e7e9ed; }
QProgressBar#loadbar { border: none; background: transparent; }
QProgressBar#loadbar::chunk { background: #1a73e8; border-radius: 1px; }
QToolButton#chip { border: none; border-radius: 14px; padding: 4px 10px;
    font-weight: 700; }
QToolButton#chip[active="true"] { color: #137333; background: #e6f4ea; }
QToolButton#chip[active="false"] { color: #5f6368; background: #f1f3f4; }
QToolButton#chip:hover { border: 1px solid #d2d5da; }
QMenu { background: #ffffff; border: 1px solid #dadce0; border-radius: 8px;
    padding: 6px; }
QMenu::item { padding: 7px 24px 7px 16px; border-radius: 6px; }
QMenu::item:selected { background: #e8f0fe; color: #1a73e8; }
QMenu::separator { height: 1px; background: #e4e6eb; margin: 6px 8px; }
"""


def _ui_font_family() -> str:
    if sys.platform == "darwin":
        return "'Helvetica Neue', 'Lucida Grande'"
    if sys.platform.startswith("win"):
        return "'Segoe UI', Tahoma"
    return "Roboto, 'DejaVu Sans', 'Noto Sans'"


def _ui_font_name() -> str:
    if sys.platform == "darwin":
        return "Helvetica Neue"
    if sys.platform.startswith("win"):
        return "Segoe UI"
    return "DejaVu Sans"


def _user_agent() -> str:
    # Report the bundled Chromium version (130) as stock Chrome, without the
    # QtWebEngine token that some sites use to serve degraded or blocked pages.
    if sys.platform == "darwin":
        platform = "Macintosh; Intel Mac OS X 10_15_7"
    elif sys.platform.startswith("win"):
        platform = "Windows NT 10.0; Win64; x64"
    else:
        platform = "X11; Linux x86_64"
    return ("Mozilla/5.0 (" + platform + ") AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")


def _compat_script() -> str:
    # A Chrome UA with a null navigator.userAgentData is a "fake browser" tell
    # that makes some sites serve legacy or blocked variants. Provide a
    # consistent Client Hints object so header and DOM fingerprints agree.
    if sys.platform == "darwin":
        platform_name, platform_version = "macOS", "15.0.0"
    elif sys.platform.startswith("win"):
        platform_name, platform_version = "Windows", "10.0.0"
    else:
        platform_name, platform_version = "Linux", "6.0.0"
    return ("""
(function () {
  try {
    var brands = [
      {brand: "Chromium", version: "130"},
      {brand: "Google Chrome", version: "130"},
      {brand: "Not?A_Brand", version: "24"}
    ];
    if (!navigator.userAgentData) {
      var uaData = {
        brands: brands,
        mobile: false,
        platform: "__PLATFORM__",
        getHighEntropyValues: function () {
          return Promise.resolve({
            architecture: "x86",
            bitness: "64",
            model: "",
            platformVersion: "__PVERSION__",
            uaFullVersion: "130.0.0.0",
            fullVersionList: brands
          });
        },
        toJSON: function () {
          return {brands: brands, mobile: false, platform: "__PLATFORM__"};
        }
      };
      Object.defineProperty(navigator, "userAgentData", {
        configurable: true,
        get: function () { return uaData; }
      });
    }
  } catch (e) {}
})();
"""
            .replace("__PLATFORM__", platform_name)
            .replace("__PVERSION__", platform_version))


def _windows_lockdown(window) -> None:
    """Windows-only: tool window (no taskbar/Alt-Tab) + capture exclusion.

    WS_EX_TOOLWINDOW keeps the window out of the taskbar and Alt-Tab; clearing
    WS_EX_APPWINDOW enforces it. SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)
    blanks the window in screen captures/recordings (Win10 2004+); older builds
    fall back to WDA_MONITOR, which shows black in captures. Both are best-effort
    and never raise into the UI thread.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        hwnd = wintypes.HWND(int(window.winId()))

        GWL_EXSTYLE = -20
        WS_EX_TOOLWINDOW = 0x00000080
        WS_EX_APPWINDOW = 0x00040000
        long_t = ctypes.c_ssize_t if ctypes.sizeof(ctypes.c_void_p) == 8 \
            else ctypes.c_long
        get_long = (user32.GetWindowLongPtrW
                    if ctypes.sizeof(ctypes.c_void_p) == 8
                    else user32.GetWindowLongW)
        set_long = (user32.SetWindowLongPtrW
                    if ctypes.sizeof(ctypes.c_void_p) == 8
                    else user32.SetWindowLongW)
        get_long.restype = long_t
        get_long.argtypes = [wintypes.HWND, ctypes.c_int]
        set_long.restype = long_t
        set_long.argtypes = [wintypes.HWND, ctypes.c_int, long_t]

        ex = get_long(hwnd, GWL_EXSTYLE)
        ex = (ex | WS_EX_TOOLWINDOW) & ~WS_EX_APPWINDOW
        set_long(hwnd, GWL_EXSTYLE, ex)

        user32.SetWindowPos.argtypes = [
            wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        user32.SetWindowPos.restype = wintypes.BOOL
        SWP_NOSIZE, SWP_NOMOVE, SWP_NOZORDER = 0x1, 0x2, 0x4
        SWP_NOACTIVATE, SWP_FRAMECHANGED = 0x10, 0x20
        user32.SetWindowPos(
            hwnd, None, 0, 0, 0, 0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
            | SWP_FRAMECHANGED)

        set_aff = user32.SetWindowDisplayAffinity
        set_aff.argtypes = [wintypes.HWND, wintypes.DWORD]
        set_aff.restype = wintypes.BOOL
        WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR = 0x00000011, 0x00000001
        if not set_aff(hwnd, WDA_EXCLUDEFROMCAPTURE):
            set_aff(hwnd, WDA_MONITOR)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Settings + hotkey parsing (module-level; no Qt needed)
# --------------------------------------------------------------------------- #
SETTINGS_DIR = Path.home() / ".shield_browser"
SETTINGS_FILE = SETTINGS_DIR / "settings.json"
DEFAULT_HOTKEY = "F10"

_WIN_MOD = {
    "ctrl": 0x0002, "control": 0x0002, "shift": 0x0004,
    "alt": 0x0001, "option": 0x0001,
    "meta": 0x0008, "win": 0x0008, "super": 0x0008, "cmd": 0x0008,
}
_WIN_SPECIAL_VK = {
    "space": 0x20, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
    "return": 0x0D, "enter": 0x0D, "backspace": 0x08,
    "del": 0x2E, "delete": 0x2E, "ins": 0x2D, "insert": 0x2D,
    "home": 0x24, "end": 0x23, "pgup": 0x21, "pageup": 0x21,
    "pgdown": 0x22, "pagedown": 0x22,
    "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "print": 0x2C, "pause": 0x13, "capslock": 0x14,
    "numlock": 0x90, "scrolllock": 0x91, "menu": 0x5D, "help": 0x2F,
}
_WIN_OEM_VK = {
    ",": 0xBC, ".": 0xBE, "/": 0xBF, ";": 0xBA, "'": 0xDE,
    "[": 0xDB, "]": 0xDD, "\\": 0xDC, "-": 0xBD, "=": 0xBB, "`": 0xC0,
}


def _load_settings() -> dict:
    try:
        data = json.loads(SETTINGS_FILE.read_text())
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _save_settings(data: dict) -> None:
    try:
        SETTINGS_DIR.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(data, indent=2))
    except Exception:
        pass


def _key_to_vk(name: str):
    low = name.lower()
    if low in _WIN_SPECIAL_VK:
        return _WIN_SPECIAL_VK[low]
    if len(name) >= 2 and name[0] in "Ff" and name[1:].isdigit():
        n = int(name[1:])
        if 1 <= n <= 24:
            return 0x6F + n
    if len(name) == 1:
        if name.upper().isalnum():
            return ord(name.upper())
        if name in _WIN_OEM_VK:
            return _WIN_OEM_VK[name]
    return None


def _is_function_key(name: str) -> bool:
    return (len(name) >= 2 and name[0] in "Ff" and name[1:].isdigit()
            and 1 <= int(name[1:]) <= 24)


def _parse_hotkey(text: str):
    """Return ((mods, vk), "") on success or (None, error)."""
    text = (text or "").strip()
    if not text:
        return None, "Press a key combination (e.g. F10, Ctrl+Shift+H)."
    if "," in text:
        return None, "Use a single key combination, not a sequence."
    parts = [p.strip() for p in text.split("+") if p.strip()]
    if not parts:
        return None, "Press a key combination (e.g. F10, Ctrl+Shift+H)."
    key = parts[-1]
    if len(parts) == 1 and len(key) == 1 and key.isalnum():
        return None, ("Single letters and numbers are not allowed on their own. "
                      "Use a modifier (Ctrl+H, Shift+2) or a function key (F10).")
    mods = 0
    for m in parts[:-1]:
        mod = _WIN_MOD.get(m.lower())
        if mod is None:
            return None, f"Unknown modifier: {m}"
        mods |= mod
    if mods == 0 and not _is_function_key(key):
        return None, ("A bare key is only allowed for F1-F24. Add Ctrl/Shift/Alt "
                      "for other keys, or pick a function key.")
    vk = _key_to_vk(key)
    if vk is None:
        return None, f"Unsupported key: {key}"
    return (mods, vk), ""


def _windows_background_tuning() -> None:
    """Drop to below-normal priority so the detached app sits quietly like a
    normal background process instead of competing with foreground work."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.SetPriorityClass.restype = ctypes.c_bool
        kernel32.SetPriorityClass(kernel32.GetCurrentProcess(),
                                  BELOW_NORMAL_PRIORITY_CLASS)
    except Exception:
        pass


def _maybe_detach_windows(argv: list[str]) -> bool:
    """Relaunch in a console-less process, with diagnostics preserved.

    Returns True only when a child process was successfully created. If
    launching fails, returns False so the current foreground process carries
    on and the user can see errors.
    """
    if sys.platform != "win32":
        return False
    if os.environ.get("SHIELD_DETACHED") == "1":
        return False
    if "--smoke" in argv or "--no-detach" in argv or "--foreground" in argv:
        return False

    try:
        launcher, source = _find_python_launcher()
        script = str(Path(__file__).resolve())
        command = [*launcher, script, *argv]
        env = os.environ.copy()
        env["SHIELD_DETACHED"] = "1"
        env["SHIELD_STARTUP_LOG"] = str(_LOG_FILE)

        DETACHED_PROCESS = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        exe_name = Path(launcher[0]).name.lower()
        if exe_name == "python.exe":
            flags |= 0x08000000  # CREATE_NO_WINDOW

        _LOGGER.info("Detaching child using %s (%s)", launcher[0], source)
        _LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(_LOG_FILE, "a", encoding="utf-8", buffering=1) as log:
            child = subprocess.Popen(
                command,
                cwd=os.getcwd(),
                env=env,
                creationflags=flags,
                close_fds=True,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        _LOGGER.info("Detached child created; pid=%s", child.pid)
        return True
    except Exception:
        _LOGGER.exception("Windows detachment failed; continuing in foreground")
        try:
            print(
                f"Could not detach Shield Browser; continuing in this console. "
                f"See {_LOG_FILE}", file=sys.stderr
            )
        except Exception:
            pass
        return False


def run_gui(start_url: str, status: str, cleanup: Callable[[], None],
            smoke: bool = False) -> int:
    from PyQt6.QtCore import (Qt, QUrl, QSize, QPoint, QStandardPaths, QTimer,
                             QAbstractNativeEventFilter)
    from PyQt6.QtGui import (QIcon, QPixmap, QPainter, QColor, QFont,
                             QKeySequence, QDesktopServices, QShortcut)
    from PyQt6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QToolButton, QLineEdit, QLabel, QFrame, QStackedWidget, QProgressBar,
        QMenu, QFileDialog, QSizePolicy, QStyleFactory,
        QKeySequenceEdit, QDialog, QDialogButtonBox, QMessageBox,
    )
    from PyQt6.QtWebEngineWidgets import QWebEngineView
    from PyQt6.QtWebEngineCore import (
        QWebEnginePage, QWebEngineProfile, QWebEngineSettings, QWebEngineScript,
    )

    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts,
                             True)

    def _build_profile(app: QApplication) -> QWebEngineProfile:
        root = Path.home() / ".shield_browser"
        (root / "storage").mkdir(parents=True, exist_ok=True)
        (root / "cache").mkdir(parents=True, exist_ok=True)
        profile = QWebEngineProfile("shield", app)
        profile.setPersistentStoragePath(str(root / "storage"))
        profile.setCachePath(str(root / "cache"))
        profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.DiskHttpCache)
        profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.ForcePersistentCookies)
        profile.setHttpUserAgent(_user_agent())
        profile.setHttpAcceptLanguage("en-GB,en;q=0.9")
        script = QWebEngineScript()
        script.setName("client-hints")
        script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
        script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        script.setRunsOnSubFrames(True)
        script.setSourceCode(_compat_script())
        profile.scripts().insert(script)
        settings = profile.settings()
        for attr in (
            QWebEngineSettings.WebAttribute.JavascriptEnabled,
            QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows,
            QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard,
            QWebEngineSettings.WebAttribute.LocalStorageEnabled,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls,
            QWebEngineSettings.WebAttribute.WebGLEnabled,
            QWebEngineSettings.WebAttribute.Accelerated2dCanvasEnabled,
            QWebEngineSettings.WebAttribute.FullScreenSupportEnabled,
            QWebEngineSettings.WebAttribute.PdfViewerEnabled,
            QWebEngineSettings.WebAttribute.PluginsEnabled,
            QWebEngineSettings.WebAttribute.DnsPrefetchEnabled,
            QWebEngineSettings.WebAttribute.ErrorPageEnabled,
            QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled,
            QWebEngineSettings.WebAttribute.JavascriptCanPaste,
            QWebEngineSettings.WebAttribute.AllowWindowActivationFromJavaScript,
        ):
            settings.setAttribute(attr, True)
        return profile

    def repolish(w: QWidget) -> None:
        w.style().unpolish(w)
        w.style().polish(w)
        w.update()

    def glyph_icon(glyph: str, color: str = "#5f6368", px: int = 20,
                   size: Optional[int] = None) -> QIcon:
        size = size or int(px * 0.78)
        pix = QPixmap(px, px)
        pix.fill(Qt.GlobalColor.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        f = QFont()
        f.setPixelSize(size)
        p.setFont(f)
        p.setPen(QColor(color))
        p.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, glyph)
        p.end()
        return QIcon(pix)

    # ---- widgets -------------------------------------------------------- #
    class Omnibox(QLineEdit):
        def focusInEvent(self, event):
            super().focusInEvent(event)
            self.selectAll()

    class TabButton(QFrame):
        def __init__(self) -> None:
            super().__init__()
            self.tab = None
            self._title = "New Tab"
            self.setObjectName("tab")
            self.setProperty("active", "false")
            self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            self.setFixedHeight(36)
            self.setMinimumWidth(110)
            self.setMaximumWidth(240)
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            lay = QHBoxLayout(self)
            lay.setContentsMargins(10, 0, 6, 0)
            lay.setSpacing(8)
            self.fav = QLabel()
            self.fav.setFixedSize(16, 16)
            self.fav.setPixmap(glyph_icon("◍", "#9aa0a6", 16, 12).pixmap(16, 16))
            self.title = QLabel(self._title)
            self.title.setObjectName("tabtitle")
            self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            self.title.setMinimumWidth(10)
            self.closebtn = QToolButton()
            self.closebtn.setObjectName("tabclose")
            self.closebtn.setText("✕")
            self.closebtn.setToolTip("Close tab")
            self.closebtn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.closebtn.setFixedSize(18, 18)
            self.closebtn.clicked.connect(self._close)
            lay.addWidget(self.fav)
            lay.addWidget(self.title, 1)
            lay.addWidget(self.closebtn)

        def _close(self) -> None:
            if self.tab is not None:
                self.tab.window._close_tab(self.tab)

        def set_active(self, active: bool) -> None:
            self.setProperty("active", "true" if active else "false")
            repolish(self)
            repolish(self.title)

        def set_title(self, title: str) -> None:
            self._title = title or "Untitled"
            self._render_title()

        def set_icon(self, icon: QIcon) -> None:
            if isinstance(icon, QIcon) and not icon.isNull():
                self.fav.setPixmap(icon.pixmap(16, 16))

        def _render_title(self) -> None:
            fm = self.title.fontMetrics()
            self.title.setText(fm.elidedText(self._title, Qt.TextElideMode.ElideRight,
                                             max(20, self.title.width())))

        def resizeEvent(self, event):
            super().resizeEvent(event)
            self._render_title()

        def mousePressEvent(self, event):
            if event.button() == Qt.MouseButton.MiddleButton:
                self._close()
                return
            if event.button() == Qt.MouseButton.LeftButton and self.tab is not None:
                self.tab.window._activate_tab(self.tab)
            super().mousePressEvent(event)

    class Tab:
        def __init__(self, window, view, page, button) -> None:
            self.window = window
            self.view = view
            self.page = page
            self.button = button

    class WebPage(QWebEnginePage):
        def __init__(self, owner: "Browser", profile: QWebEngineProfile):
            super().__init__(profile, owner)
            self.owner = owner
            self.fullScreenRequested.connect(self._on_fullscreen)
            self.printRequested.connect(lambda: None)

        def _on_fullscreen(self, request) -> None:
            request.accept()
            if request.toggleOn():
                self.owner.showFullScreen()
            else:
                self.owner.showNormal()

        def createWindow(self, _type):
            return self.owner.add_tab(None, load_ntp=False).page

        # Suppress native JS modals, which otherwise stall the tab.
        def javaScriptAlert(self, _origin, _msg):
            pass

        def javaScriptConfirm(self, _origin, _msg):
            return False

        def javaScriptPrompt(self, _origin, _msg, _default):
            return (False, "")

    class Browser(QMainWindow):
        def __init__(self, profile: QWebEngineProfile) -> None:
            super().__init__()
            self.profile = profile
            self.tabs = []
            self.current: Optional[Tab] = None
            self.bookmarks = []
            self.settings_cb = None
            self._loading = False
            self.home_url = start_url
            self.download_dir = (
                QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
                or str(Path.home())
            )

            self.setWindowTitle("Shield Browser")
            central = QWidget()
            central.setObjectName("central")
            outer = QVBoxLayout(central)
            outer.setContentsMargins(0, 0, 0, 0)
            outer.setSpacing(0)
            self.setCentralWidget(central)

            top = QWidget()
            top.setObjectName("topbar")
            tv = QVBoxLayout(top)
            tv.setContentsMargins(0, 0, 0, 0)
            tv.setSpacing(0)

            tabrow = QWidget()
            tabrow.setObjectName("tabrow")
            self.tab_layout = QHBoxLayout(tabrow)
            self.tab_layout.setContentsMargins(8, 6, 8, 0)
            self.tab_layout.setSpacing(2)
            tv.addWidget(tabrow)

            navrow = QWidget()
            navrow.setObjectName("navrow")
            nav = QHBoxLayout(navrow)
            nav.setContentsMargins(8, 6, 12, 8)
            nav.setSpacing(4)
            tv.addWidget(navrow)

            self.loadbar = QProgressBar()
            self.loadbar.setObjectName("loadbar")
            self.loadbar.setTextVisible(False)
            self.loadbar.setFixedHeight(3)
            self.loadbar.setRange(0, 100)
            self.loadbar.hide()
            tv.addWidget(self.loadbar)
            outer.addWidget(top)

            self.btn_back = self._nav_button("←", "Back (Alt+Left)",
                                             lambda: self._call("back"))
            self.btn_fwd = self._nav_button("→", "Forward (Alt+Right)",
                                            lambda: self._call("forward"))
            self.btn_reload = self._nav_button("⟳", "Reload (Ctrl+R)",
                                               self._reload_or_stop)
            self.btn_home = self._nav_button("⌂", "Home",
                                             lambda: self._navigate(self.home_url))
            for b in (self.btn_back, self.btn_fwd, self.btn_reload, self.btn_home):
                nav.addWidget(b)

            self.omni = Omnibox()
            self.omni.setObjectName("omnibox")
            self.omni.setPlaceholderText("Search DuckDuckGo or type a URL")
            self.omni.returnPressed.connect(self._on_omni)
            self.omni.setMinimumHeight(34)
            self.omni.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            self._omni_icon = self.omni.addAction(
                glyph_icon("⌕", "#5f6368", 16, 14), QLineEdit.ActionPosition.LeadingPosition
            )
            nav.addWidget(self.omni, 1)

            self.vpn_chip = QToolButton()
            self.vpn_chip.setObjectName("chip")
            self.vpn_chip.setCursor(Qt.CursorShape.PointingHandCursor)
            self.vpn_chip.setToolTip(status)
            self.vpn_chip.clicked.connect(lambda: self._navigate(CHECK_URL))
            nav.addWidget(self.vpn_chip)

            self.btn_star = self._nav_button("☆", "Bookmark this page",
                                             self._toggle_star)
            nav.addWidget(self.btn_star)
            self.btn_menu = self._nav_button("⋮", "Menu", self._show_menu)
            nav.addWidget(self.btn_menu)

            self.stack = QStackedWidget()
            outer.addWidget(self.stack, 1)

            self.btn_newtab = QToolButton()
            self.btn_newtab.setObjectName("newtab")
            self.btn_newtab.setText("+")
            self.btn_newtab.setToolTip("New tab (Ctrl+T)")
            self.btn_newtab.setCursor(Qt.CursorShape.PointingHandCursor)
            self.btn_newtab.setFixedSize(28, 28)
            self.btn_newtab.clicked.connect(lambda: self.add_tab(None))
            self.tab_layout.addWidget(self.btn_newtab)
            self.tab_layout.addStretch(1)

            self.profile.downloadRequested.connect(self._on_download)

            self._install_shortcuts()
            self._update_vpn_chip()
            self.add_tab(start_url)

        # ---- construction helpers -------------------------------------- #
        def _nav_button(self, glyph, tip, cb) -> QToolButton:
            b = QToolButton()
            b.setObjectName("navbtn")
            b.setIcon(glyph_icon(glyph, "#5f6368", 20))
            b.setIconSize(QSize(18, 18))
            b.setToolTip(tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setFixedSize(30, 30)
            b.clicked.connect(cb)
            return b

        def _install_shortcuts(self) -> None:
            for seq, slot in (
                ("Ctrl+T", lambda: self.add_tab(None)),
                ("Ctrl+W", lambda: self.current and self._close_tab(self.current)),
                ("Ctrl+L", self._focus_omni),
                ("Ctrl+R", self._reload_or_stop),
                ("F5", self._reload_or_stop),
                ("Alt+Left", lambda: self._call("back")),
                ("Alt+Right", lambda: self._call("forward")),
            ):
                shortcut = QShortcut(QKeySequence(seq), self)
                shortcut.activated.connect(slot)

        # ---- tabs ------------------------------------------------------- #
        def add_tab(self, url: Optional[str], load_ntp: bool = True) -> Tab:
            view = QWebEngineView()
            page = WebPage(self, self.profile)
            view.setPage(page)
            button = TabButton()
            tab = Tab(self, view, page, button)
            button.tab = tab
            self.tabs.append(tab)

            idx = self.tab_layout.indexOf(self.btn_newtab)
            self.tab_layout.insertWidget(idx, button)
            self.stack.addWidget(view)

            view.urlChanged.connect(lambda u, t=tab: self._on_url(t, u))
            view.titleChanged.connect(lambda s, t=tab: self._on_title(t, s))
            view.iconChanged.connect(lambda ic, t=tab: t.button.set_icon(ic))
            view.loadProgress.connect(lambda p, t=tab: self._on_progress(t, p))
            view.loadFinished.connect(lambda ok, t=tab: self._on_loaded(t, ok))

            if url:
                view.setUrl(QUrl(url))
            elif load_ntp:
                view.setHtml(NTP_HTML, QUrl("https://duckduckgo.com/"))

            self._activate_tab(tab)
            return tab

        def _activate_tab(self, tab: Tab) -> None:
            if tab not in self.tabs:
                return
            self.current = tab
            for t in self.tabs:
                t.button.set_active(t is tab)
            self.stack.setCurrentWidget(tab.view)
            self._sync_toolbar()
            tab.view.setFocus()

        def _close_tab(self, tab: Tab) -> None:
            if tab not in self.tabs:
                return
            idx = self.tabs.index(tab)
            self.tabs.remove(tab)
            self.stack.removeWidget(tab.view)
            tab.view.deleteLater()
            tab.button.setParent(None)
            tab.button.deleteLater()
            if not self.tabs:
                self.add_tab(None)
                return
            if self.current is tab:
                self._activate_tab(self.tabs[min(idx, len(self.tabs) - 1)])

        # ---- navigation ------------------------------------------------ #
        def _call(self, method: str) -> None:
            if self.current:
                getattr(self.current.view, method)()

        def _reload_or_stop(self) -> None:
            if not self.current:
                return
            if self._loading:
                self.current.view.stop()
            else:
                self.current.view.reload()

        def _navigate(self, text: str) -> None:
            text = text.strip()
            if not text:
                return
            if text.startswith(("http://", "https://", "file:", "about:",
                                "view-source:", "data:")):
                url = text
            elif " " in text or "." not in text:
                url = SEARCH_URL + quote_plus(text)
            else:
                url = "https://" + text
            if self.current:
                self.current.view.setUrl(QUrl(url))

        def _on_omni(self) -> None:
            self._navigate(self.omni.text())
            if self.current:
                self.current.view.setFocus()

        def _focus_omni(self) -> None:
            self.omni.setFocus()
            self.omni.selectAll()

        # ---- signals --------------------------------------------------- #
        def _on_url(self, tab: Tab, url: QUrl) -> None:
            if tab is self.current:
                self._sync_toolbar()

        def _on_title(self, tab: Tab, title: str) -> None:
            tab.button.set_title(title)
            if tab is self.current:
                self.setWindowTitle(f"{title} — Shield Browser" if title
                                    else "Shield Browser")

        def _on_progress(self, tab: Tab, p: int) -> None:
            if tab is not self.current:
                return
            self._loading = 0 < p < 100
            self.loadbar.setValue(p)
            self.loadbar.setVisible(self._loading)
            self.btn_reload.setIcon(glyph_icon("✕" if self._loading else "⟳",
                                               "#5f6368", 20))

        def _on_loaded(self, tab: Tab, _ok: bool) -> None:
            if tab is not self.current:
                return
            self._loading = False
            self.loadbar.hide()
            self.btn_reload.setIcon(glyph_icon("⟳", "#5f6368", 20))
            self._sync_toolbar()

        def _sync_toolbar(self) -> None:
            if not self.current:
                return
            view = self.current.view
            url = view.url().toString()
            if url in ("", "about:blank"):
                self.omni.clear()
            else:
                self.omni.setText(url)
                self.omni.setCursorPosition(0)
            secure = url.startswith("https://")
            self._omni_icon.setIcon(
                glyph_icon("🔒" if secure else "⌕", "#5f6368" if secure
                           else "#9aa0a6", 16, 13)
            )
            hist = view.history()
            self.btn_back.setEnabled(hist.canGoBack())
            self.btn_fwd.setEnabled(hist.canGoForward())
            self._sync_star()

        # ---- bookmarks ------------------------------------------------- #
        def _toggle_star(self) -> None:
            if not self.current:
                return
            url = self.current.view.url().toString()
            if url in ("", "about:blank"):
                return
            if any(u == url for _t, u in self.bookmarks):
                self.bookmarks = [(t, u) for t, u in self.bookmarks if u != url]
            else:
                self.bookmarks.append((self.current.view.title(), url))
            self._sync_star()

        def _sync_star(self) -> None:
            if not self.current:
                return
            url = self.current.view.url().toString()
            marked = any(u == url for _t, u in self.bookmarks)
            self.btn_star.setIcon(
                glyph_icon("★", "#fbbc04" if marked else "#5f6368", 20)
            )

        # ---- menu ------------------------------------------------------ #
        def _show_menu(self) -> None:
            menu = QMenu(self)
            menu.addAction("New tab\tCtrl+T", lambda: self.add_tab(None))
            menu.addAction("Check exit node", lambda: self._navigate(CHECK_URL))
            if self.settings_cb is not None:
                menu.addAction("Settings…\tCtrl+,", self.settings_cb)
            bm = menu.addMenu("Bookmarks")
            if self.bookmarks:
                for title, url in self.bookmarks:
                    bm.addAction((title or url)[:60],
                                 lambda u=url: self._navigate(u))
            else:
                act = bm.addAction("No bookmarks yet")
                act.setEnabled(False)
            menu.addSeparator()
            menu.addAction("Open downloads folder", self._open_downloads)
            vpn = menu.addAction(f"VPN: {status}")
            vpn.setEnabled(False)
            menu.addSeparator()
            menu.addAction("Quit", self.close)
            menu.exec(self.btn_menu.mapToGlobal(
                QPoint(0, self.btn_menu.height() + 4)))

        def _open_downloads(self) -> None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.download_dir))

        def _update_vpn_chip(self) -> None:
            active = "no vpn" not in status.lower()
            self.vpn_chip.setText("● VPN" if active else "● Off")
            self.vpn_chip.setProperty("active", "true" if active else "false")
            repolish(self.vpn_chip)

        # ---- downloads ------------------------------------------------- #
        def _on_download(self, item) -> None:
            suggested = item.suggestedFileName() or item.downloadFileName() or "download"
            path, _ = QFileDialog.getSaveFileName(
                self, "Save file", os.path.join(self.download_dir, suggested)
            )
            if not path:
                item.cancel()
                return
            item.setDownloadDirectory(os.path.dirname(path) or self.download_dir)
            item.setDownloadFileName(os.path.basename(path))
            item.accept()
            self.statusBar().showMessage(f"Downloading to {path}", 5000)

    app = QApplication(sys.argv)
    app.setApplicationName("Shield Browser")
    app.setFont(QFont(_ui_font_name()))
    fusion = QStyleFactory.create("Fusion")
    if fusion is not None:
        app.setStyle(fusion)
    app.setStyleSheet(APP_QSS.replace("__FONT__", _ui_font_family()))

    profile = _build_profile(app)
    window = Browser(profile)
    window.resize(1280, 880)
    _windows_lockdown(window)
    window.show()
    if sys.platform == "win32":
        QTimer.singleShot(0, lambda: _windows_lockdown(window))

    # ---- hide/show hotkey + settings --------------------------------- #
    MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_WIN = 0x0001, 0x0002, 0x0004, 0x0008
    MOD_NOREPEAT = 0x4000
    WM_HOTKEY = 0x0312

    class _HotkeyFilter(QAbstractNativeEventFilter):
        def __init__(self, callback, hotkey_id):
            super().__init__()
            self._cb = callback
            self._id = hotkey_id
            import ctypes
            from ctypes import wintypes

            class MSG(ctypes.Structure):
                _fields_ = [
                    ("hwnd", wintypes.HWND),
                    ("message", wintypes.UINT),
                    ("wParam", wintypes.WPARAM),
                    ("lParam", wintypes.LPARAM),
                    ("time", wintypes.DWORD),
                    ("pt", wintypes.POINT),
                ]

            self._MSG = MSG
            self._ctypes = ctypes

        def nativeEventFilter(self, eventType, message):
            try:
                if eventType == b"windows_generic_MSG":
                    msg = self._ctypes.cast(
                        int(message),
                        self._ctypes.POINTER(self._MSG)).contents
                    if msg.message == WM_HOTKEY and int(msg.wParam) == self._id:
                        self._cb()
                        return True, 0
            except Exception:
                pass
            return False, 0

    class _HotkeyController:
        HK_ID = 0xA17

        def __init__(self, app, window):
            self.app = app
            self.window = window
            self._win = sys.platform == "win32"
            self._user32 = None
            self._hwnd = None
            self._filter = None
            self._current = None
            self._fallback = None
            if self._win:
                import ctypes
                self._user32 = ctypes.WinDLL("user32", use_last_error=True)
                self._user32.RegisterHotKey.argtypes = [
                    ctypes.c_void_p, ctypes.c_int, ctypes.c_uint, ctypes.c_uint]
                self._user32.RegisterHotKey.restype = ctypes.c_bool
                self._user32.UnregisterHotKey.argtypes = [
                    ctypes.c_void_p, ctypes.c_int]
                self._user32.UnregisterHotKey.restype = ctypes.c_bool
                self._hwnd = int(window.winId())
                self._filter = _HotkeyFilter(self.toggle, self.HK_ID)
                app.installNativeEventFilter(self._filter)

        def _register(self, mods, vk):
            return bool(self._user32.RegisterHotKey(
                self._hwnd, self.HK_ID, mods | MOD_NOREPEAT, vk))

        def _unregister(self):
            if self._win and self._user32 is not None:
                self._user32.UnregisterHotKey(self._hwnd, self.HK_ID)

        def set_sequence(self, text):
            parsed, err = _parse_hotkey(text)
            if parsed is None:
                return False, err
            mods, vk = parsed
            if self._win:
                prev = self._current
                self._unregister()
                if not self._register(mods, vk):
                    if prev is not None:
                        self._register(*prev)
                    return False, ("That hotkey is already in use by Windows or "
                                   "another program. Pick a different one.")
                self._current = (mods, vk)
            else:
                try:
                    if self._fallback is None:
                        self._fallback = QShortcut(self.window)
                        self._fallback.activated.connect(self.toggle)
                    self._fallback.setKey(QKeySequence(text))
                except Exception:
                    pass
            return True, ""

        def toggle(self):
            w = self.window
            if w.isVisible() and not w.isMinimized():
                w.hide()
            else:
                w.show()
                w.raise_()
                w.activateWindow()

        def close(self):
            try:
                self._unregister()
            except Exception:
                pass
            if self._filter is not None:
                try:
                    self.app.removeNativeEventFilter(self._filter)
                except Exception:
                    pass
                self._filter = None

    settings = _load_settings()
    controller = _HotkeyController(app, window)
    saved_hotkey = settings.get("toggle_hotkey", DEFAULT_HOTKEY)
    ok, _err = controller.set_sequence(saved_hotkey)
    if not ok and saved_hotkey != DEFAULT_HOTKEY:
        controller.set_sequence(DEFAULT_HOTKEY)

    def open_settings():
        dlg = QDialog(window)
        dlg.setWindowTitle("Settings")
        dlg.setMinimumWidth(440)
        lay = QVBoxLayout(dlg)
        info = QLabel(
            "Toggle window hotkey\n\n"
            "Click the field and press a combination, e.g. F10, Ctrl+Shift+H, "
            "or Alt+`. Single letters and numbers need a modifier; F1-F24 can "
            "be used alone.")
        info.setWordWrap(True)
        lay.addWidget(info)
        edit = QKeySequenceEdit(QKeySequence(
            settings.get("toggle_hotkey", DEFAULT_HOTKEY)))
        lay.addWidget(edit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel)
        lay.addWidget(buttons)

        def on_ok():
            text = edit.keySequence().toString(
                QKeySequence.SequenceFormat.PortableText)
            good, err = controller.set_sequence(text)
            if not good:
                QMessageBox.warning(dlg, "Invalid hotkey", err)
                return
            settings["toggle_hotkey"] = text
            _save_settings(settings)
            dlg.accept()

        buttons.accepted.connect(on_ok)
        buttons.rejected.connect(dlg.reject)
        dlg.exec()

    window.settings_cb = open_settings
    settings_shortcut = QShortcut(QKeySequence("Ctrl+,"), window)
    settings_shortcut.activated.connect(open_settings)
    app.aboutToQuit.connect(controller.close)

    if smoke:
        QTimer.singleShot(1500, app.quit)
    try:
        return app.exec()
    finally:
        try:
            cleanup()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Entry
# --------------------------------------------------------------------------- #
def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description="Mullvad-tunneled Python browser")
    ap.add_argument("--config", help="Mullvad WireGuard .conf file")
    ap.add_argument("--account", help="Mullvad account number (create a device)")
    ap.add_argument("--device", help="existing device id to take over (with --account)")
    ap.add_argument("--country", help="relay country filter (with --account)")
    ap.add_argument("--system", action="store_true",
                    help="use full-device wg-quick/wireguard.exe instead of userspace")
    ap.add_argument("--home", help="start URL")
    ap.add_argument("--no-detach", "--foreground", dest="no_detach",
                    action="store_true",
                    help="stay in this console; do not relaunch in the background")
    ap.add_argument("--diagnose", action="store_true",
                    help="check Python and required dependencies, then exit")
    ap.add_argument("--check", action="store_true",
                    help="run the exit-node self-test before opening")
    ap.add_argument("--smoke", action="store_true",
                    help="build the window headlessly and exit (self-check)")
    args = ap.parse_args(argv)

    if args.diagnose:
        return _diagnose()

    # Parse first: --help and invalid arguments must never spawn a hidden child.
    if not args.no_detach and _maybe_detach_windows(raw_argv):
        return 0
    if os.environ.get("SHIELD_DETACHED") == "1":
        _windows_background_tuning()

    _LOGGER.info("Starting application; foreground=%s; smoke=%s",
                 args.no_detach, args.smoke)

    if args.smoke:
        _apply_chromium_flags(None)
        return run_gui(args.home or "about:blank", "smoke", lambda: None,
                       smoke=True)

    try:
        proxy_port, start_url, status, cleanup = _prepare(args)
    except mw.DeviceLimitError as exc:
        print("account device limit reached. Existing devices:\n")
        for d in exc.devices:
            print(f"  {d['id']}  {d['name']:<16} {d['created']}")
        print("\nRe-run with --device <id> to take over one slot, "
              "or free a device in the Mullvad app.")
        return 2
    except mw.MullvadError as exc:
        print(f"Mullvad error: {exc}")
        return 2
    _apply_chromium_flags(proxy_port)
    return run_gui(start_url, status, cleanup)


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        _LOGGER.info("Interrupted by user")
        exit_code = 130
    except SystemExit as exc:
        # Preserve argparse's normal --help / usage exit codes.
        code = exc.code
        exit_code = code if isinstance(code, int) else (0 if code is None else 1)
        if exit_code:
            _LOGGER.exception("SystemExit during startup: %s", code)
    except BaseException:
        _LOGGER.exception("Fatal application startup/runtime failure")
        try:
            print(
                f"Shield Browser failed. See startup log: {_LOG_FILE}",
                file=sys.stderr,
            )
            traceback.print_exc()
        except Exception:
            pass
        exit_code = 1
    sys.exit(exit_code)
