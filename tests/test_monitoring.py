"""Synthetic monitoring policy, agent and tenant checks."""
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import runpy
import subprocess

import pytest

from conftest import ROOT
from nyx4r4 import routes_v1
from nyx4r4.config import settings
from nyx4r4.pipeline import ingest_event
from nyx4r4.watch import check_silence


def test_source_policy_and_combined_filters(api):
    tenant = api.user["tenant_id"]
    assert api.patch("/monitoring", {"services": ["db"], "frameworks": ["NIST CSF 2.0"]}).status_code == 200
    assert api.get("/monitoring").json()["config"]["frameworks"] == ["NIST CSF 2.0"]
    assert api.patch("/monitoring", {"frameworks": ["unlisted"]}).status_code == 422
    for kind in ("service_stop", "service_start"):
        for service in ("other", "db"):
            event = {"event_type": kind, "data": {"hostname": "db-1", "service_name": service}}
            result = ingest_event(tenant, "fixture", event)
            assert bool(result["alerts"]) == (service == "db")
    event = {"event_type": "process_start", "data": {"hostname": "work-1", "process": "mimikatz.exe",
             "command": "mimikatz.exe", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2"}}
    ingest_event(tenant, "fixture", event)
    asset = next(row for row in api.get("/monitoring").json()["assets"] if row["hostname"] == "work-1")
    query = "?host=work-1&asset=" + asset["id"] + "&rule=nyx-1003&src_ip=192.0.2.1&event_type=process_start&since=2020-01-01"
    for name in ("rules", "alerts"):
        path = "/" + name + query
        assert api.get(path+"&dst_ip=192.0.2.2").json()[name]
        assert not api.get(path+"&dst_ip=192.0.2.9").json()[name]
        assert not api.get(path+"&until=2021-01-01").json()[name]
        assert api.get(path+"&until=bad").status_code == 422


def test_host_watch_and_heartbeat(api, tmp_path, monkeypatch):
    tenant = api.user["tenant_id"]
    token = api.post("/agents/enroll-token", {}).json()["token"]
    agent = api.raw().post("/api/agents/enroll", json={"hostname": "critical", "token": token}).json()
    model = runpy.run_path(str(ROOT / "agent/nyx4r4_agent.py"))
    worker = model["Agent"]("http://localhost:9999", state_dir=tmp_path/"state")
    path = tmp_path / "review.txt"
    path.write_text("synthetic@example.invalid")
    monkeypatch.setenv("NYX4R4_DLP_FILES", json.dumps([str(path)]))
    headers = {"X-API-Key": agent["token"]}
    def beat():
        return api.raw().post("/api/agents/heartbeat", json={"available_paths": worker.offered_files()},
                              headers=headers).json()["policy"]
    assert not beat()["watch_paths"]
    assert api.patch("/monitoring", {"agent": agent["agent_id"], "paths": ["/not-offered"]}).status_code == 422
    assert api.patch("/monitoring", {"agent": agent["agent_id"], "paths": [str(path)]}).status_code == 200
    worker.seen["watch_paths"] = beat()["watch_paths"]
    event = worker.collect_watched()[0]
    assert event["data"]["findings"] == ["email"] and path.read_text() not in json.dumps(event)
    assert not worker.collect_watched()
    assert ingest_event(tenant, "agent", event)["alerts"]
    assert api.patch("/monitoring", {"critical_hosts": ["critical"], "offline_minutes": 5}).status_code == 200
    for _ in range(2):
        check_silence(tenant, datetime.now(timezone.utc) + timedelta(minutes=10))
    assert api.get("/alerts?rule=watch-agent_silent").json()["alerts"][0]["count"] == 1


@pytest.mark.parametrize("profile", ["managed-soc", "in-house", "cloud", "hybrid", "air-gapped"])
def test_deployment_excludes_simulation(api, profile, monkeypatch):
    monkeypatch.setattr(settings, "deployment", profile)
    monkeypatch.setattr(settings, "demo_mode", True)
    assert not api.get("/honeypot").json()["simulate"]
    assert api.post("/honeypot/simulate", {}).status_code == 403
    assert api.post("/demo/seed", {}).status_code == 403


@pytest.mark.parametrize(("provider", "body"), [
    ("emerging", b"192.0.2.24"), ("feodo", b"# test\n192.0.2.50"), ("openphish", b"https://example.invalid/login")
])
def test_fixture_feeds(api, provider, body, monkeypatch):
    monkeypatch.setattr(routes_v1, "_resolve_public_host", lambda host: None)
    class Fixture:
        def open(self, *args, **kwargs):
            return BytesIO(body)
    monkeypatch.setattr(routes_v1.urllib.request, "build_opener", lambda *args: Fixture())
    path = "/threat-intel/providers"
    assert api.patch(path, {"airgap_mode": False, "providers": {provider: {"enabled": True}}}).status_code == 200
    assert api.post(path+"/"+provider+"/sync", {}).json()["imported"] == 1
    monkeypatch.setattr(settings, "offline", True)
    assert api.post(path+"/"+provider+"/sync", {}).status_code == 409


@pytest.mark.parametrize("tier", ["low", "medium", "high"])
def test_model_tiers(tier):
    check = subprocess.run(["bash", str(ROOT/"install.sh"), "--check", "--ai-tier", tier],
                           capture_output=True, text=True, check=True)
    assert "tier " + tier in check.stdout
