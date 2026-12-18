"""Optional update checks against GitHub releases and SHA-256 helpers.

The weekly scheduler checks the latest release when maintenance runs with
update checks enabled. An update is only applied after the operator enters the
SHA-256 value shown on the GitHub release and it matches the downloaded asset.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__
from .config import settings
from datetime import datetime, timezone

GITHUB_REPO = "ravxorsec/NYX4R4"
API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_URL = f"https://github.com/{GITHUB_REPO}/releases/latest"
CHECK_INTERVAL = 7 * 24 * 3600


def validate_sha256(value: Any) -> str:
    """Return a lower-case 64 character hex digest or raise ValueError."""
    text = str(value or "").strip().lower()
    if len(text) != 64 or any(ch not in "0123456789abcdef" for ch in text):
        raise ValueError("SHA256 must be 64 hexadecimal characters from the GitHub release page")
    return text


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _status_path() -> Path:
    return settings.data_dir / "update_check.json"


def load_status() -> dict[str, Any]:
    path = _status_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {"current_version": __version__, "latest_version": None, "update_available": False,
                "checked_at": None, "error": None}


def _save_status(data: dict[str, Any]) -> None:
    path = _status_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        tmp.replace(path)
    except OSError:
        pass


def update_instructions() -> dict[str, Any]:
    return {
        "release_page": RELEASES_URL,
        "command": "python3 tools/update.py",
        "steps": [
            "Open the GitHub release page and copy the SHA256 line for the .tar.gz asset.",
            "Run: python3 tools/update.py",
            "Paste the SHA256 value when asked. The tool downloads the release and checks the hash.",
            "If the hash matches the file and SHA256SUMS, the files are extracted to the app folder.",
            "Restart the service: sudo systemctl restart nyx4r4",
        ],
        "note": "Update is optional. No update runs unless the SHA256 input matches GitHub.",
    }


def _fetch_json(url: str, timeout: float = 6.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={
        "User-Agent": f"RAVXOR-NYXARA/{__version__}", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed GitHub API URL
            data = resp.read(512 * 1024)
        parsed = json.loads(data.decode("utf-8", "ignore"))
        if not isinstance(parsed, dict):
            raise ValueError("GitHub returned an unexpected response")
        return parsed
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise RuntimeError(f"cannot reach GitHub: {str(exc)[:160]}") from exc


def _fetch_text(url: str, timeout: float = 6.0, limit: int = 256 * 1024) -> str:
    if not url.startswith(f"https://github.com/{GITHUB_REPO}/releases/download/"):
        raise ValueError("unexpected release asset location")
    req = urllib.request.Request(url, headers={"User-Agent": f"RAVXOR-NYXARA/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - asset URL from GitHub release
        return resp.read(limit).decode("utf-8", "ignore")


def _version_tuple(text: str) -> tuple[int, ...]:
    parts = []
    for piece in str(text or "").strip().lstrip("v").split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts[:4]) or (0,)


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse a SHA256SUMS file into {asset_name: digest}."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            name = parts[-1].lstrip("*").split("/")[-1]
            if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest) and name:
                if name in out:
                    raise ValueError("duplicate release checksum")
                out[name] = digest
    return out


def fetch_release(timeout: float = 8.0) -> dict[str, Any]:
    """Return the latest GitHub release object or raise RuntimeError."""
    return _fetch_json(API_URL, timeout=timeout)


def check_for_update(store: bool = True, timeout: float = 6.0) -> dict[str, Any]:
    """Ask GitHub for the latest release. Network errors are returned, never raised."""
    result: dict[str, Any] = {
        "current_version": __version__, "latest_version": None, "update_available": False,
        "release_url": RELEASES_URL, "assets": [], "sha256sums": {}, "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "error": None,
    }
    try:
        release = fetch_release(timeout=timeout)
        tag = str(release.get("tag_name") or "").strip().lstrip("v")
        result["latest_version"] = tag or None
        result["release_url"] = str(release.get("html_url") or RELEASES_URL)
        assets = []
        sums_url = ""
        for asset in release.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")[:200]
            url = str(asset.get("browser_download_url") or "")
            if not name or not url.startswith("https://github.com/"):
                continue
            assets.append({"name": name, "url": url, "size": int(asset.get("size") or 0)})
            if name == "SHA256SUMS":
                sums_url = url
        result["assets"] = assets
        if sums_url:
            try:
                result["sha256sums"] = parse_sha256sums(_fetch_text(sums_url, timeout=timeout))
            except Exception:
                result["sha256sums"] = {}
        result["update_available"] = bool(tag and _version_tuple(tag) > _version_tuple(__version__))
        result["sha256"] = result["sha256sums"]
    except Exception as exc:
        result["error"] = str(exc)[:200]
    if store:
        _save_status(result)
    return result


def weekly_update_check(force: bool = False, now: float | None = None) -> dict[str, Any]:
    """Run at most one GitHub release check every seven days."""
    status = load_status()
    now = now if now is not None else time.time()
    checked_at = status.get("checked_at")
    if not force and checked_at:
        try:
            from datetime import datetime, timezone
            last = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00")).timestamp()
            if now - last < CHECK_INTERVAL:
                return {"skipped": True, "next_check_in": int(CHECK_INTERVAL - (now - last)),
                        "last": status}
        except (TypeError, ValueError):
            pass
    result = check_for_update(store=True)
    result["skipped"] = False
    return result
