from types import SimpleNamespace

import pytest


def test_capacity(ctx,monkeypatch):
    from nyx4r4 import app
    client = ctx[0]
    monkeypatch.setattr(app.shutil, "disk_usage", lambda _: SimpleNamespace(free=2**30))
    assert client.get("/readyz").json() == {"ready": True}
    assert "nyx4r4_disk_free_bytes 1073741824" in client.get("/api/metrics").text
    monkeypatch.setattr(app.shutil, "disk_usage", lambda _: SimpleNamespace(free=1))
    assert client.get("/readyz").status_code == 503
    assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize("name", ["travel", "cloud", "exfiltration", "credential", "ransomware", "mcp", "shadow-ai"])
def test_triage_preview(api,name):
    r = api.post("/playbooks/pb-" + name + "/run", {"dry_run": True})
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["dry_run"] and len(result["steps"]) >= 2
