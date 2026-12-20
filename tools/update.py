#!/usr/bin/env python3
"""Optional NYXARA updater: check GitHub, ask for SHA256, verify, then apply.

Usage:
  python3 tools/update.py [--asset nyx4r4-1.0.0-source.tar.gz] [--target DIR]
                          [--sha256 HEX] [--check] [--dry-run]

The tool always asks for the SHA256 value shown on the GitHub release page.
It downloads the release asset, hashes it, compares the hash with your input
and with the release SHA256SUMS file, and only then extracts the files.
A mismatch stops the update before any file is written.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from nyx4r4 import __version__, updater  # noqa: E402

MAX_BYTES = 256 * 1024 * 1024


def _download(url: str, dest: Path) -> None:
    if not url.startswith(f"https://github.com/{updater.GITHUB_REPO}/releases/download/"):
        raise ValueError("release asset URL is not from github.com")
    req = urllib.request.Request(url, headers={"User-Agent": f"RAVXOR-NYXARA/{__version__}"})
    size = 0
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as fh:  # noqa: S310
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("release asset is larger than 256 MB")
            fh.write(chunk)


def _safe_members(tar: tarfile.TarFile, base: Path) -> list[tarfile.TarInfo]:
    members = []
    base_resolved = base.resolve()
    total = 0
    seen = set()
    for item in tar:
        path = Path(item.name)
        total += item.size
        if len(members) >= 10000 or total > MAX_BYTES:
            raise ValueError("release exceeds extraction limits")
        if (not (item.isdir() or item.isfile()) or path.is_absolute() or ".." in path.parts
                or path in seen or item.size < 0):
            raise ValueError(f"unsafe or duplicate entry: {item.name}")
        seen.add(path)
        item.mode = 0o755 if item.isdir() or item.mode & 0o111 else 0o644
        item.uid = item.gid = None
        item.uname = item.gname = None
        target = (base / item.name).resolve()
        if base_resolved not in target.parents and target != base_resolved:
            raise ValueError(f"release archive contains a path outside the archive: {item.name}")
        members.append(item)
    return members


def _extract(archive: Path, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError("extraction directory must be empty")
    with tarfile.open(archive, "r:gz") as tar:
        members = _safe_members(tar, dest)
        if not hasattr(tarfile, "data_filter"):
            raise ValueError("upgrade Python to a patched release supporting archive data filters")
        tar.extractall(dest, members=members, filter="data")
    entries = [p for p in dest.iterdir() if not p.name.startswith(".")]
    dirs = [p for p in entries if p.is_dir()]
    if len(dirs) == 1 and len(entries) == 1:
        return dirs[0]
    return dest


def _plan(source: Path, target: Path) -> list[tuple[Path, Path]]:
    for required in ("backend/nyx4r4/__init__.py", "frontend/index.html", "requirements.txt"):
        if not (source / required).is_file():
            raise ValueError(f"release is missing {required}")
    if target.is_symlink() or target.resolve() == Path(target.anchor):
        raise ValueError("choose a dedicated application directory")
    plan = []
    for item in source.rglob("*"):
        rel = item.relative_to(source)
        if any(part in (".git", "__pycache__", ".venv", ".pytest_cache", "data", "certs",
                        ".env", "secret.key", "initial-admin.txt") for part in rel.parts):
            continue
        if item.suffix in (".db", ".sqlite", ".sqlite3", ".pem", ".key", ".crt"):
            continue
        out = target
        for part in rel.parts:
            out = out / part
            if out.is_symlink():
                raise ValueError(f"update destination is a symlink: {out}")
        if out.exists() and (item.is_file() != out.is_file() or item.is_dir() != out.is_dir()):
            raise ValueError(f"incompatible destination: {out}")
        if item.is_file():
            plan.append((item, out))
    return plan


def _apply(plan: list[tuple[Path, Path]]) -> int:
    for item, out in plan:
        out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=out.parent, delete=False) as tmp:
            staged = Path(tmp.name)
        try:
            shutil.copy2(item, staged)
            os.replace(staged, out)
        finally:
            staged.unlink(missing_ok=True)
    return len(plan)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify and apply a NYXARA GitHub release")
    parser.add_argument("--asset", default="", help="release asset name (default: source tar.gz)")
    parser.add_argument("--target", default="", help="folder to update (default: /opt/nyx4r4/app or this repo)")
    parser.add_argument("--sha256", default="", help="SHA256 value (asked at the prompt if omitted)")
    parser.add_argument("--check", action="store_true", help="show release info only; do not ask or download")
    parser.add_argument("--dry-run", action="store_true", help="download and verify, but do not write target files")
    args = parser.parse_args(argv)

    print("NYXARA by Eftekhar Alam Pranto | Checking release metadata")
    print(f"Installed version: {__version__}")
    try:
        release = updater.fetch_release(timeout=10)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Release check failed: {exc}", file=sys.stderr)
        return 1
    tag = str(release.get("tag_name") or "").lstrip("v") or "unknown"
    print(f"Latest GitHub release: {tag}")
    print(f"Release page: {release.get('html_url') or updater.RELEASES_URL}")
    assets = [a for a in (release.get("assets") or []) if isinstance(a, dict)]
    names = [str(a.get("name") or "") for a in assets]
    if args.check:
        for a in assets:
            print(f"  {a.get('name')} ({a.get('size')} bytes)")
        print("Run again without --check, paste the SHA256 from the release page, and the update will run if it matches.")
        return 0
    chosen_name = args.asset.strip()
    if not chosen_name:
        candidates = [n for n in names if n.endswith("-source.tar.gz")]
        chosen_name = candidates[0] if candidates else ""
    asset = next((a for a in assets if a.get("name") == chosen_name), None)
    if not asset:
        print("Release asset not found. Available assets: " + ", ".join(names), file=sys.stderr)
        return 2
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*[.]tar[.]gz", chosen_name):
        print("Select a source tar.gz archive.", file=sys.stderr)
        return 2
    sums = {}
    sum_asset = next((a for a in assets if a.get("name") == "SHA256SUMS"), None)
    if sum_asset:
        try:
            text = updater._fetch_text(str(sum_asset.get("browser_download_url")), timeout=10)
            sums = updater.parse_sha256sums(text)
        except Exception as exc:
            print(f"Cannot verify SHA256SUMS: {exc}", file=sys.stderr)
            return 1
    if chosen_name not in sums:
        print("Missing release checksum. Update cancelled.", file=sys.stderr)
        return 1
    if sums:
        print("SHA256 in release SHA256SUMS:")
        for name, digest in sorted(sums.items()):
            print(f"  {digest}  {name}")
    expected = args.sha256.strip()
    if not expected:
        try:
            expected = input(f"Paste the SHA256 for {chosen_name} from the GitHub release page: ")
        except EOFError:
            print("SHA256 input is required. Update cancelled.", file=sys.stderr)
            return 2
    try:
        expected = updater.validate_sha256(expected)
    except ValueError as exc:
        print(f"Invalid SHA256: {exc}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="nyx4r4-update-") as tmp:
        tmp_path = Path(tmp)
        archive = tmp_path / chosen_name
        print(f"Downloading {chosen_name} ...")
        try:
            _download(str(asset.get("browser_download_url")), archive)
        except Exception as exc:
            print(f"Download failed: {exc}", file=sys.stderr)
            return 1
        actual = updater.sha256_file(archive)
        print(f"Downloaded SHA256: {actual}")
        if actual != expected:
            print("SHA256 does not match your input. Update stopped. No files changed.", file=sys.stderr)
            return 1
        if sums[chosen_name] != actual:
            print("SHA256 does not match the GitHub SHA256SUMS file. Update stopped.", file=sys.stderr)
            return 1
        print("SHA256 matched your input" + (" and GitHub SHA256SUMS." if sums else "."))
        try:
            source = _extract(archive, tmp_path / "extract")
        except (tarfile.TarError, ValueError, OSError, EOFError) as exc:
            print(f"Archive rejected: {exc}", file=sys.stderr)
            return 1
        target = Path(args.target).expanduser().absolute() if args.target else (
            Path("/opt/nyx4r4/app") if Path("/opt/nyx4r4/app").is_dir() else ROOT)
        try:
            plan = _plan(source, target)
            if args.dry_run:
                print(f"Dry run complete. Would update {len(plan)} files in {target}")
                return 0
            copied = _apply(plan)
        except (ValueError, OSError) as exc:
            print(f"Update stopped: {exc}", file=sys.stderr)
            return 1
        print(f"Update applied: {copied} files written to {target}")
        print("Restart the service if it is installed as a service: sudo systemctl restart nyx4r4")
        print("Your data folder, database, and certificates were not touched.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)
