"""Regression tests for first-run setup, network policy and release handling."""
import io
import runpy
import subprocess
import sys
import tarfile

import pytest

from conftest import ROOT, login_raw, read_initial_password


def test_setup_rejects_incomplete_password_and_rolls_back(ctx):
    client, data = ctx
    login = login_raw(client, read_initial_password(data))
    body = dict(organization="Sample", admin_email="changed@example.org", admin_name="Test Admin")
    for password in ("", "short"):
        r = client.post("/api/setup/complete", json=dict(body, password=password),
                        headers={"X-CSRF-Token": login["csrf"]})
        assert r.status_code == 400
        assert client.get("/api/auth/me").json()["user"]["email"] == "admin@nyx4r4.local"
        assert (data / "initial-admin.txt").exists()


def test_setup_preserves_active_session_and_revokes_others(api, admin):
    from nyx4r4.auth import create_session
    from nyx4r4.db import get_db
    db = get_db()
    user = db.one("SELECT * FROM users WHERE id=?", (admin["user"]["id"],))
    create_session(user, ip="127.0.0.1", user_agent="test")
    r = api.post("/setup/complete", dict(organization="Sample", admin_email="changed@example.org",
                                         admin_name="Owner", password="New-Example-Password-91"))
    assert r.status_code == 200, r.text
    assert api.get("/auth/me").json()["user"]["username"] == "Owner"
    assert db.one("SELECT count(*) n FROM sessions WHERE user_id=? AND revoked=0", (user["id"],))["n"] == 1


def test_network_config_isolated_and_fail_closed(tmp_path, monkeypatch):
    from nyx4r4 import network_settings as net
    monkeypatch.setattr(net.settings, "data_dir", tmp_path)
    monkeypatch.setattr(net.settings, "host", "0.0.0.0")
    net.save_config({"allowed_cidrs": ["192.0.2.0/24"], "allowlist_enabled": True})
    net.load_config()["allowed_cidrs"].clear()
    assert net.client_allowed("::ffff:192.0.2.9")
    assert not net.client_allowed("198.51.100.9")
    (tmp_path / "network.json").write_text("{")
    assert not net.client_allowed("192.0.2.9")
    assert net.client_allowed("127.0.0.1")
    for url in ("http:///", "https://host:99999", "http://account@host", "https://host/#frag"):
        with pytest.raises(ValueError):
            net.save_config({"server_url": url})


def test_update_manifest_required(monkeypatch):
    from nyx4r4 import updater
    main = runpy.run_path(str(ROOT / "tools/update.py"))["main"]
    assets = [{"name": "package-source.tar.gz"}]
    monkeypatch.setattr(updater, "fetch_release", lambda **kw: {"assets": assets})
    monkeypatch.setitem(main.__globals__, "_download", lambda *args: pytest.fail("unexpected download"))
    assert main(["--dry-run", "--sha256", "a"*64]) == 1
    assets.append({"name": "SHA256SUMS", "browser_download_url": "https://example.invalid"})
    assert main(["--dry-run", "--sha256", "a"*64]) == 1
    with pytest.raises(ValueError):
        updater.parse_sha256sums(("a"*64 + "  file\n")*2)


def test_update_archive_and_plan(tmp_path):
    mod = runpy.run_path(str(ROOT / "tools/update.py"))
    archive = tmp_path / "package.tar.gz"
    files = ["backend/nyx4r4/__init__.py", "frontend/index.html", "requirements.txt", "data/secret.key"]
    with tarfile.open(archive, "w:gz") as tar:
        for name in files:
            info = tarfile.TarInfo("release/" + name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    src = mod["_extract"](archive, tmp_path / "extract")
    dst = tmp_path / "app"
    dst.mkdir()
    (dst / "frontend").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        mod["_plan"](src, dst)
    (dst / "frontend").unlink()
    assert mod["_apply"](mod["_plan"](src, dst)) == 3
    assert not (dst / "data").exists()
    assert (dst / "frontend/index.html").read_bytes() == b"x"


def test_updater_cli_has_no_runtime_dependencies():
    subprocess.run([sys.executable, "-S", str(ROOT / "tools/update.py"), "--help"], check=True)


@pytest.mark.parametrize("args,expected", [
    ([], "0.0.0.0:9999"), (["--training"], "127.0.0.1:9999"), (["--lan"], "0.0.0.0:9999"), (["--no-tls"], "127.0.0.1:9999"),
    (["--lan", "--no-tls"], None), (["--port", "65536"], None),
])
def test_install_preflight(args, expected):
    result = subprocess.run(["bash", str(ROOT / "install.sh"), "--check", *args],
                            text=True, capture_output=True)
    if expected:
        assert result.returncode == 0 and expected in result.stdout, result.stderr
    else:
        assert result.returncode != 0


def test_telemetry_counts_all_retained_archives(api):
    from nyx4r4.config import settings
    for i in range(14):
        (settings.backup_dir / f"nyx4r4-backup-{i:02d}.zip").touch()
    hot = api.get("/telemetry").json()["backups"]["hot"]
    assert hot["count"] == 14
    assert hot["last"]["name"] == "nyx4r4-backup-13.zip"


def test_cli_updates_runtime_address(monkeypatch):
    import argparse
    import uvicorn
    from nyx4r4.__main__ import serve_command
    from nyx4r4.config import settings
    for name in ("host", "port", "scheduler_enabled"):
        monkeypatch.setattr(settings, name, getattr(settings, name))
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: None)
    assert serve_command(argparse.Namespace(host="localhost", port=8456, reload=False)) == 0
    assert (settings.host, settings.port) == ("localhost", 8456)


def test_offline_preflight_validates_manifest(tmp_path):
    import hashlib
    import os
    import shutil

    # Exercise the release-tree builder without a package download or live credentials.
    source = tmp_path / "source"
    for folder in ("backend", "frontend", "agent", "detections", "playbooks", "deploy", "docs", "tools"):
        (source / folder).mkdir(parents=True)
    for name in ("install.sh", "uninstall.sh", "requirements.txt", "Makefile", "README.md",
                 "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
        (source / name).write_text("fixture")
    builder = source / "deploy/make_offline_bundle.sh"
    shutil.copyfile(ROOT / "deploy/make_offline_bundle.sh", builder)
    private = ["backend/data/secret.key", "backend/data/initial-admin.txt", "backend/data/reports/example.csv",
               "backend/data/backups/example.zip", "backend/example.db-wal", "agent/.nyx4r4-agent/state.json"]
    for name in private:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    bundle = tmp_path / "bundle"
    subprocess.run(["bash", str(builder), str(bundle)], env={**os.environ, "PYTHON": "true"}, check=True)
    with tarfile.open(tmp_path / "bundle.tar.gz") as archive:
        assert "bundle/install.sh" in archive.getnames()
        assert not any("bundle/" + name in archive.getnames() for name in private)

    (tmp_path / "wheels").mkdir()
    sample = tmp_path / "sample"
    sample.write_bytes(b"original")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    (tmp_path / "SHA256SUMS").write_text(f"{digest}  sample\n")
    cmd = ["bash", str(ROOT / "install.sh"), "--check", "--offline", str(tmp_path)]
    assert subprocess.run(cmd, capture_output=True).returncode == 0
    sample.write_bytes(b"changed")
    assert subprocess.run(cmd, capture_output=True).returncode != 0


def test_site_metadata_and_content_match_distribution():
    import json
    import re
    html = (ROOT / "docs/index.html").read_text()
    data = json.loads(html.split('<script type="application/ld+json">')[1].split("</script>")[0])
    app = next(obj for obj in data["@graph"] if obj["@type"] == "SoftwareApplication")
    from nyx4r4 import __version__, reports

    assert app["softwareVersion"] == __version__
    for document in ("MASTER_CHECKLIST.md", "VERIFICATION.md"):
        heading = (ROOT / "docs" / document).read_text(encoding="utf-8").splitlines()[0]
        assert heading.endswith(f" · {__version__}"), document

    checklist = (ROOT / "docs/MASTER_CHECKLIST.md").read_text(encoding="utf-8")
    appendix = checklist.split("## Scenario evidence", 1)[1]
    total = int(appendix.split(" pytest executions", 1)[0].strip())
    assert total == sum(map(int, re.findall(r"^\| .*? \| (\d+) \|$", appendix, re.M)))

    reference = (ROOT / "docs/api.md").read_text(encoding="utf-8")
    for label, values in (("kinds", reports.ALLOWED_KINDS), ("formats", reports.ALLOWED_FORMATS)):
        row = next(line for line in reference.splitlines() if line.startswith(f"- Report {label}:"))
        assert sorted(re.findall(r"`([a-z_]+)`", row)) == sorted(values)

    assert app["license"] == "https://github.com/ravxorsec/NYX4R4/blob/main/LICENSE"
    assert "Apache-2.0" in html and "source-available" not in html.lower()
    count = len(list((ROOT / "detections").glob("*.yml")))
    assert f"{count} bundled rules" in html
    books = len(list((ROOT / "playbooks").glob("*.yml")))
    assert f"<b>{count - 2}</b> detection families" in html
    assert f"{books} playbooks" in html
    assert f"<b>{runpy.run_path(str(ROOT / 'tools/quality_inventory.py'))['workflows']()}</b> response workflows" in html
    from nyx4r4.parsers import PARSERS
    assert f"in {len(PARSERS)} formats" in html
    assert f"{len(PARSERS)} parser profiles" in (ROOT / "README.md").read_text()
    for name in ("README.md", "docs/DETECTION_EXPANSION_REPORT.md", "docs/MASSIVE_EXPANSION_REPORT.md"):
        content = (ROOT / name).read_text(encoding="utf-8")
        assert f"{count} bundled rules" in content and f"{books} playbooks" in content
    for anchor in re.findall(r'href="#([^"]+)"', html):
        assert f'id="{anchor}"' in html


def test_backup_manifest_and_failure_cleanup(ctx, monkeypatch):
    import hashlib
    import json
    import zipfile
    from nyx4r4 import backups, network_settings
    _, data = ctx
    network_settings.save_config({"lan_enabled": False})
    (data / "reports" / "link").symlink_to(data / "secret.key")
    (data / "evidence" / "large.bin").write_bytes(bytes(21 * 1024 * 1024))
    with monkeypatch.context() as patch:
        def fail_digest(path):
            raise OSError("simulated failure")
        patch.setattr(backups, "sha256_file", fail_digest)
        with pytest.raises(OSError, match="simulated"):
            backups.create_backup()
        assert not list((data / "backups").iterdir())
    archive = backups.create_backup()
    with zipfile.ZipFile(data / "backups" / archive["name"]) as zf:
        files = json.loads(zf.read("manifest.json"))["files"]
        assert "reports/link" not in files
        assert {"evidence/large.bin", "network.json", "secret.key", "nyx4r4.db"} <= files.keys()
        for name, digest in files.items():
            assert hashlib.sha256(zf.read(name)).hexdigest() == digest


def test_tenant_admin_cannot_manage_shared_server(api, admin):
    from conftest import login_user, make_user
    client = admin["client"]
    user = make_user(api, email="team-admin@example.test", role="security_admin")
    session = login_user(client, user["email"], user["temp"])
    headers = {"X-CSRF-Token": session["csrf"]}
    assert client.get("/api/backups").status_code == 403
    assert client.post("/api/response-safety",json={"operation":"clear"},headers=headers).status_code == 403
    assert client.get("/api/backups/nyx4r4-backup-20261218T120000Z.zip").status_code == 403
    for route in ("backups", "maintenance/run"):
        assert client.post("/api/" + route, json={}, headers=headers).status_code == 403
    assert client.patch("/api/network", json={"lan_enabled": True}, headers=headers).status_code == 403
