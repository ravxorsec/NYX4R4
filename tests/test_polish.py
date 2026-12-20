"""Inert fixtures only. No public provider is contacted."""

from pathlib import Path
import json
import subprocess
import os
import pytest
from nyx4r4 import behavior, defense
from nyx4r4.pipeline import ingest_event, fuse_alert
from nyx4r4.db import get_db
from conftest import make_key, ingest

ROOT = Path(__file__).resolve().parents[1]


def test_inert_evaluation():
    assert behavior.evaluate() == dict(tp=13, tn=13, fp=0, fn=0, precision=1, recall=1)
    assert (
        behavior.signals(
            "session_observation", {"intervals_ms": [False] * 10, "failed_accounts": 10}
        )
        == []
    )
    assert (
        behavior.signals(
            "binary_observation", {"byte_counts": [0] * 256, "packed": True}
        )
        == []
    )
    for kind, row, expected in behavior.CASES:
        assert bool(behavior.signals(kind, row)) == expected


def test_behavior_queue(api):
    tenant = api.user["tenant_id"]
    key = make_key(api)
    ingest(
        api,
        key,
        [
            dict(
                event_type="script_observation",
                data=dict(
                    hostname="lab",
                    decode_layers=2,
                    dynamic_execution=True,
                    sha256=c * 64,
                ),
            )
            for c in "ab"
        ],
    )
    rows = get_db().query(
        "SELECT * FROM alerts WHERE tenant_id=? AND rule_key LIKE 'behavior-%'",
        (tenant,),
    )
    (row,) = rows
    assert row["count"] == 2 and row["status"] == "new"
    assert "decoding" in row["explanation"]
    assert ingest_event(
        tenant,
        "test",
        {"event_type": "session_observation", "data": {"novel_behavior": True}},
    )["alerts"]
    assert not ingest_event(
        tenant,
        "test",
        {"event_type": "session_observation", "data": {"headless": True}},
    )["alerts"]


def test_grouped_evidence(api):
    t = api.user["tenant_id"]
    match = dict(
        rule_key="fixture",
        name="fixture",
        entity={},
        level="high",
        confidence=0.95,
        description="প্রমাণ",
        dedup_key="quality",
    )
    for index, level in enumerate(["high", "low", "critical"]):
        event = ingest_event(t, "qa", {"data": {"message": "lab"}})
        fuse_alert(
            t,
            {
                **match,
                "level": level,
                "confidence": 0.1 if index == 1 else 0.95,
                "description": "weak" if index == 1 else "প্রমাণ",
            },
            {},
            event["row_id"],
        )
        row = get_db().required(
            "SELECT * FROM alerts WHERE tenant_id=? AND dedup_key=?", (t, "quality")
        )
        assert row["risk_score"] == json.loads(row["risk_breakdown_json"])["score"]
        assert row["confidence"] == 0.95 and "প্রমাণ" in row["explanation"]
    assert row["severity"] == "critical"


def test_provider_scope(api, monkeypatch):
    t = api.user["tenant_id"]
    calls = []
    monkeypatch.setattr(
        defense, "_hibp_lookup", lambda key, account: calls.append(account) or {}
    )
    get_db().execute(
        "INSERT OR REPLACE INTO settings VALUES(?,?,?,?)",
        (
            t,
            "integrations_config",
            json.dumps(dict(hibp=dict(enabled=True, api_key="fixture"))),
            "2026-01-01",
        ),
    )
    url = "/defense/osint/darkweb/check"
    req = {"email": "lab@example.invalid"}
    assert api.post(url, req).status_code == 200 and not calls
    req.update(online=True, authorization="ticket-123")
    assert api.post(url, req).status_code == 422 and not calls
    monkeypatch.setenv("NYX4R4_OSINT_SCOPE", json.dumps({t: ["example.invalid"]}))
    assert api.post(url, req).status_code == 200 and calls == ["lab@example.invalid"]
    assert api.post(url, dict(req, email="x@other.invalid")).status_code == 422
    assert len(calls) == 1


def test_console_osint_routes(api):
    import re

    text = (ROOT / "frontend/views5.js").read_text()
    from nyx4r4.routes_defense import router

    routes = {r.path for r in router.routes if hasattr(r, "path")}
    paths = re.findall(r"api\('([^']*osint[^']*)'", text)
    assert len(paths) >= 7
    assert all("/api" + path in routes for path in paths)


def test_ai_panel(api, monkeypatch):
    from nyx4r4.config import settings

    monkeypatch.setattr(settings, "ai_disabled", True)
    assert api.post("/ai/assist", dict(task="ask", question="প্রশ্ন")).status_code == 200
    info = api.get("/ai/runtime").json()
    assert info["disabled"] and info["assistant"]["withheld"] == 1
    assert info["synthetic"] == behavior.evaluate()


def test_case_atomic_and_review_only(api, monkeypatch):
    from nyx4r4 import ai_automation
    from concurrent.futures import ThreadPoolExecutor

    t = api.user["tenant_id"]
    result = ingest_event(
        t,
        "lab",
        {
            "event_type": "email_observation",
            "data": {
                "lookalike_domain": True,
                "payment_change": True,
                "urgent": True,
                "reply_to_mismatch": True,
            },
        },
    )
    db = get_db()
    alert = db.required(
        "SELECT * FROM alerts WHERE tenant_id=? AND rule_key='behavior-email_observation'",
        (t,),
    )
    original = ai_automation.audit

    def fail(*args, **kwargs):
        raise RuntimeError("test rollback")

    monkeypatch.setattr(ai_automation, "audit", fail)
    with pytest.raises(RuntimeError):
        ai_automation._open_case(t, alert, [], "lab")
    assert not db.one("SELECT id FROM incidents WHERE tenant_id=?", (t,))
    monkeypatch.setattr(ai_automation, "audit", original)
    with ThreadPoolExecutor(4) as pool:
        ids = {
            x["incident_id"]
            for x in pool.map(
                lambda _: ai_automation._open_case(t, alert, [], "lab"), range(8)
            )
        }
    assert len(ids) == 1
    detail = api.get("/incidents/" + ids.pop()).json()
    assert [r["id"] for r in detail["observations"]] == [result["row_id"]]
    assert not db.one("SELECT id FROM indicators WHERE tenant_id=?", (t,))


def test_installer_output_and_agent_digest():
    import hashlib
    from nyx4r4.routes_v1 import build_installer

    cmd = ["bash", str(ROOT / "install.sh"), "--check", "--no-ai"]
    result = subprocess.run(
        cmd,
        env={**os.environ, "NO_COLOR": "1"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert "NYXARA by Eftekhar Alam Pranto" in result.stdout
    assert "[1/9]" in result.stdout and "\x1b" not in result.stdout + result.stderr
    assert not subprocess.run(cmd + ["--quiet"], capture_output=True, check=True).stdout
    digest = hashlib.sha256((ROOT / "agent/nyx4r4_agent.py").read_bytes()).hexdigest()
    for platform in ["linux", "macos", "windows"]:
        script = build_installer(
            platform, "https://localhost:9999", "x" * 32, "lab", "dynamic"
        )["script"]
        assert digest in script
        if platform != "windows":
            subprocess.run(["bash", "-n"], input=script, text=True, check=True)


def test_private_checkout_install_permissions(tmp_path):
    import grp
    import stat

    script = (Path(__file__).parents[1] / "install.sh").read_text()
    block = script[script.index("install_code() {"):script.index("\ninstall_code\n")]
    src = tmp_path / "src"
    app = tmp_path / "app"
    (src / "agent").mkdir(parents=True)
    (src / "agent/nyx4r4_mcp_stdio.py").touch(mode=0o600)
    (src / "backend").mkdir(mode=0o700)
    (src / "backend/module.py").touch(mode=0o600)
    subprocess.run(["bash", "-ec", "umask 077\n" + block + "\ninstall_code"],
                   env={**os.environ, "SERVICE_USER": grp.getgrgid(os.getgid()).gr_name,
                        "SRC_DIR": str(src), "APP_DIR": str(app)}, check=True)
    for path, mode in [(app, 0o750), (app / "backend", 0o750),
                       (app / "backend/module.py", 0o640),
                       (app / "agent/nyx4r4_mcp_stdio.py", 0o750),
                       (src / "backend/module.py", 0o600)]:
        assert stat.S_IMODE(path.stat().st_mode) == mode
