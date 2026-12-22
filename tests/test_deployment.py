"""Local acceptance checks for installer, agent trust and detection policy."""
import base64
import hashlib
import re
import subprocess

import pytest

from conftest import ROOT, ingest, make_key
from nyx4r4.config import settings
from nyx4r4.db import get_db, unj
from test_ai_automation import _high_alert_event


@pytest.mark.parametrize("deployment", ["managed-soc", "hybrid", "in-house", "cloud", "training"])
def test_reachability_preflight(deployment):
    args = ["--training"] if deployment == "training" else ["--deployment", deployment]
    result = subprocess.run(["bash", str(ROOT / "install.sh"), "--check", *args, "--modules", "core"],
                            capture_output=True, text=True, check=True)
    assert ("127.0.0.1:9999" if deployment == "training" else "0.0.0.0:9999") in result.stdout
    assert "skipped" in result.stdout and "Password:" not in result.stdout


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_installer_signature_and_scope(api, tmp_path, platform):
    data = {"platform": platform, "collection": "minimal", "tags": ["lab"], "hostname": "qa"}
    bundle = api.post("/agents/install", data).json()
    pub = tmp_path / "public.pem"
    sig = tmp_path / "signature"
    pub.write_text(bundle["public_key"])
    assert hashlib.sha256(pub.read_bytes()).hexdigest() == bundle["signing_key_sha256"]
    sig.write_bytes(base64.b64decode(bundle["signature"], validate=True))
    for extra in ("", "changed"):
        result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig)],
                                input=(bundle["script"] + extra).encode(), capture_output=True)
        assert (result.returncode == 0) == (not extra)
    token = re.search(r"(?:ENROLL_TOKEN=|\$EnrollToken\s*=\s*)['\"]?([a-zA-Z0-9_-]+)", bundle["script"])[1]
    enrolled = api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "qa"})
    assert enrolled.json()["collection"] == "minimal"
    assert api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "qa"}).status_code == 401
    assert "lab" in unj(get_db().one("SELECT tags_json FROM assets WHERE hostname='qa'")["tags_json"], [])
    assert get_db().one("SELECT id FROM audit_events WHERE action='agent.install_bundle'")


def test_agent_bundle_requires_session(ctx):
    client, _ = ctx
    assert client.post("/api/agents/install", json={"platform": "linux"}).status_code in (401, 403)
    assert client.post("/api/agent/install-script", json={}).status_code in (404, 405)


def test_profile_restrictions(api, monkeypatch):
    monkeypatch.setattr(settings, "modules", ("core",))
    monkeypatch.setattr(settings, "offline", True)
    assert api.raw().get("/honeypot/test").status_code == 404
    assert api.raw().post("/api/integrations/stripe/events", json={}).status_code == 403
    assert api.post("/threat-intel/providers/urlhaus/sync", {}).status_code == 409


def test_suggest_only_override(api, monkeypatch):
    monkeypatch.setattr(settings, "deployment", "hybrid")
    assert api.get("/ai/automation").json()["config"]["mode"] == "protect"
    assert api.patch("/ai/automation", {"suggest_only_rules": "bad"}).status_code == 422
    assert api.patch("/ai/automation", {"suggest_only_rules": ["nyx-1003"]}).status_code == 200
    ingest(api, make_key(api), [_high_alert_event()])
    assert api.get("/ai/automation/decisions").json()["decisions"][0]["mode"] == "detect"
    assert not api.get("/incidents").json()["incidents"]


def test_connected_case_threshold(api, monkeypatch):
    from nyx4r4 import ai_automation
    monkeypatch.setattr(settings, "deployment", "cloud")
    original = ai_automation._load_alert

    def weaker_signal(*args, **kwargs):
        return dict(original(*args, **kwargs), confidence=0.79)

    monkeypatch.setattr(ai_automation, "_load_alert", weaker_signal)
    ingest(api, make_key(api), [_high_alert_event()])
    assert api.get("/ai/automation/decisions").json()["decisions"][0]["mode"] == "detect"
    assert not api.get("/incidents").json()["incidents"]


def test_portable_installers_enroll_over_http(api, tmp_path):
    import os
    import shutil
    import socket
    import threading
    import time
    import uvicorn
    from nyx4r4.app import create_app

    pwsh = shutil.which("pwsh")
    if not pwsh and os.getenv("CI"):
        pytest.fail("PowerShell is required for enrollment CI")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(create_app(), lifespan="off", log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            for platform in (("windows",) if os.name == "nt" else ("linux", "windows")):
                if platform == "windows" and not pwsh:
                    pytest.skip("Install pwsh to run the Windows enrollment test")
                data = {"platform": platform, "server_url": origin, "collection": "minimal"}
                if os.name == "nt":
                    # Production signing runs on Linux. Exercise the same generator on Windows.
                    from nyx4r4.routes_v1 import build_installer
                    token = api.post("/agents/enroll-token", {}).json()["token"]
                    bundle = build_installer(platform, origin, token, "", "dynamic")
                else:
                    bundle = api.post("/agents/install", data).json()
                script = tmp_path / bundle["filename"]
                script.write_text(bundle["script"])
                env = {**os.environ, "HOME": str(tmp_path), "COMPUTERNAME": os.environ.get("COMPUTERNAME", "WIN-LAB-042")}
                if platform == "windows":
                    command = [pwsh, "-NoProfile", "-File", str(script), "-EnrollOnly"]
                    host = env["COMPUTERNAME"]
                else:
                    command = ["bash", str(script), "--enroll-only"]
                    host = socket.gethostname()
                result = subprocess.run(command, env=env, cwd=tmp_path, capture_output=True, timeout=45)
                assert result.returncode == 0, f"{platform} enrollment failed"
                if os.name == "nt":
                    host = os.environ["COMPUTERNAME"]
                assert get_db().one("SELECT id FROM agents WHERE hostname=?", (host,))
            for field in ("token", "hostname"):
                bad = {"token": "unused", "hostname": "lab", field: None}
                response = api.raw().post("/api/agents/enroll", json=bad)
                assert response.status_code == 422 and field in response.json()["detail"]
        finally:
            server.should_exit = True
            thread.join(10)
