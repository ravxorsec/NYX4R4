"""Network reachability configuration, IP allowlist, and address auto-detection.

The configuration is stored in ``<data>/network.json`` (mode 0600) so the
middleware can read it without a database query. By default only loopback is
reachable; enabling LAN reachability is an explicit administrator action.
"""
from __future__ import annotations

from copy import deepcopy
from urllib.parse import urlsplit
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any

from .config import settings

_LOCK = threading.RLock()
_CACHE: dict[str, Any] | None = None
_CACHE_KEY = None

DEFAULT_ALLOWED = ["127.0.0.1/32", "::1/128"]


def _path() -> Path:
    return settings.data_dir / "network.json"


def _defaults() -> dict[str, Any]:
    loopback = settings.host in ("127.0.0.1", "localhost", "::1")
    return {
        "lan_enabled": not loopback,
        "allowlist_enabled": False,
        "allowed_cidrs": list(DEFAULT_ALLOWED),
        "client_mode": "dynamic",
        "server_url": "",
    }


def _validate_cidrs(values: Any) -> list[str]:
    if not isinstance(values, list):
        raise ValueError("allowed_cidrs must be a list")
    clean: list[str] = []
    if len(values) > 200:
        raise ValueError("at most 200 CIDRs are supported")
    for raw in values:
        text = str(raw).strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR or IP: {text}") from exc
        value = str(net)
        if value not in clean:
            clean.append(value)
    return clean


def load_config(force: bool = False) -> dict[str, Any]:
    """Read network.json. Bad or missing files fall back to safe defaults."""
    global _CACHE, _CACHE_KEY
    with _LOCK:
        path = _path()
        try:
            stat = path.stat()
            key = (path, stat.st_mtime_ns, stat.st_ino, settings.host)
        except FileNotFoundError:
            return _defaults()
        except OSError:
            return {**_defaults(), "lan_enabled": False}
        if not force and _CACHE is not None and key == _CACHE_KEY:
            return deepcopy(_CACHE)
        config = _defaults()
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(stored, dict) or not isinstance(stored.get("lan_enabled"), bool):
                raise ValueError("invalid network settings")
            config = _merge(config, stored)
        except (ValueError, OSError):
            config = {**_defaults(), "lan_enabled": False}
        _CACHE = config
        _CACHE_KEY = key
        return deepcopy(config)


def _merge(config: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    if "lan_enabled" in patch:
        if not isinstance(patch["lan_enabled"], bool):
            raise ValueError("lan_enabled must be true or false")
        config["lan_enabled"] = patch["lan_enabled"]
    if "allowlist_enabled" in patch:
        if not isinstance(patch["allowlist_enabled"], bool):
            raise ValueError("allowlist_enabled must be true or false")
        config["allowlist_enabled"] = patch["allowlist_enabled"]
    if "client_mode" in patch:
        if patch["client_mode"] not in ("static", "dynamic"):
            raise ValueError("client_mode must be static or dynamic")
        config["client_mode"] = patch["client_mode"]
    if "allowed_cidrs" in patch:
        config["allowed_cidrs"] = _validate_cidrs(patch["allowed_cidrs"])
    if "server_url" in patch:
        raw_url = patch["server_url"]
        if raw_url is not None and not isinstance(raw_url, str):
            raise ValueError("server_url must be text")
        url = str(raw_url or "").strip()
        if url:
            if len(url) > 300 or any(ch.isspace() or ord(ch) < 32 or ch == chr(92) for ch in url):
                raise ValueError("invalid server_url")
            parsed = urlsplit(url)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
                    or parsed.port == 0 or parsed.query or parsed.fragment):
                raise ValueError("server_url requires an HTTP(S) host without credentials, query or fragment")
        config["server_url"] = url.rstrip("/")
    if config["allowlist_enabled"] and not config["allowed_cidrs"]:
        raise ValueError("allowed_cidrs must contain at least one address when the allowlist is enabled")
    return config


def save_config(patch: dict[str, Any]) -> dict[str, Any]:
    with _LOCK:
        return _save(_merge(load_config(force=True), patch))


def _save(config: dict[str, Any]) -> dict[str, Any]:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(config, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    load_config(force=True)
    return config


def _detect_interfaces() -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            out = subprocess.run([ip_bin, "-4", "-o", "addr", "show"], capture_output=True, text=True,
                                 timeout=2, check=False).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                iface = parts[1]
                addr = parts[3]
                if addr.startswith("127."):
                    continue
                try:
                    net = ipaddress.ip_interface(addr).network
                except ValueError:
                    continue
                ip_text = str(ipaddress.ip_interface(addr).ip)
                result.append({"interface": iface, "ip": ip_text, "cidr": addr,
                               "subnet": str(net), "prefix": str(net.prefixlen)})
        except (OSError, subprocess.SubprocessError):
            pass
    if not result:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))  # no packet is sent for a UDP connect
            ip_text = s.getsockname()[0]
            s.close()
            if ip_text and not ip_text.startswith("127."):
                result.append({"interface": "primary", "ip": ip_text, "cidr": f"{ip_text}/24",
                               "subnet": str(ipaddress.ip_network(f"{ip_text}/24", strict=False)),
                               "prefix": "24"})
        except OSError:
            pass
    return result


def detect() -> dict[str, Any]:
    """Detect local IPv4 addresses, subnet, hostname, and a suggested server URL."""
    interfaces = _detect_interfaces()
    primary = interfaces[0] if interfaces else {"ip": "127.0.0.1", "subnet": "127.0.0.0/8", "cidr": "127.0.0.1/8"}
    hostname = socket.gethostname()
    try:
        fqdn = socket.getfqdn()
    except OSError:
        fqdn = hostname
    scheme = "https" if settings.tls_cert else "http"
    port = settings.port
    suggested = f"{scheme}://{primary['ip']}:{port}"
    return {
        "hostname": hostname,
        "fqdn": fqdn,
        "primary_ip": primary.get("ip"),
        "subnet": primary.get("subnet"),
        "interfaces": interfaces,
        "port": port,
        "tls": bool(settings.tls_cert),
        "suggested_server_url": suggested,
        "loopback_suggested_url": f"{scheme}://127.0.0.1:{port}",
        "loopback_only": "127.0.0.1",
    }


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(host or "").strip().split("%", 1)[0]
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        addr = ipaddress.ip_address(text)
        return (addr.ipv4_mapped or addr) if isinstance(addr, ipaddress.IPv6Address) else addr
    except ValueError:
        return None


def _client_ip_allowed(host: str, config: dict[str, Any]) -> bool:
    addr = _parse_ip(host)
    if addr is None:
        # Test clients and Unix sockets have no IP. Do not lock them out.
        return True
    if not config.get("lan_enabled") and not addr.is_loopback:
        return False
    if not config.get("allowlist_enabled"):
        return True
    for raw in config.get("allowed_cidrs") or []:
        try:
            if addr in ipaddress.ip_network(raw, strict=False):
                return True
        except ValueError:
            continue
    return False


def client_allowed(host: str) -> bool:
    return _client_ip_allowed(host, load_config())


def runtime(config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or load_config()
    loopback_bound = settings.host in ("127.0.0.1", "localhost", "::1")
    detected = detect()
    server_url = config.get("server_url") or detected["suggested_server_url"]
    return {
        "config": config,
        "bind": {"host": settings.host, "port": settings.port, "loopback_only": loopback_bound,
                 "tls": bool(settings.tls_cert)},
        "lan_reachable": bool(config.get("lan_enabled")) and not loopback_bound,
        "restart_required": bool(config.get("lan_enabled")) and loopback_bound,
        "restart_hint": (
            "Set NYX4R4_HOST=0.0.0.0 and NYX4R4_ALLOW_PUBLIC_BIND=1 in /etc/nyx4r4.env, then restart the service."
            if config.get("lan_enabled") and loopback_bound else ""
        ),
        "server_url": server_url,
        "detected": detected,
        "allowlist": {"enabled": bool(config.get("allowlist_enabled")),
                      "allowed_cidrs": config.get("allowed_cidrs", [])},
    }
