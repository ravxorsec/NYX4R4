"""Shared fixtures: each test gets a fresh database, tenant, and admin session."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from nyx4r4 import config  # noqa: E402

NEW_ADMIN_PASSWORD = "Correct-Horse-Battery-9"


def read_initial_password(data_dir: Path) -> str:
    text = (data_dir / "initial-admin.txt").read_text()
    for line in text.splitlines():
        if line.startswith("Password:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError("initial password not found")


def login_raw(client: TestClient, password: str) -> dict:
    return client.post("/api/auth/login", json={"email": "admin@nyx4r4.local", "password": password}).json()


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(config.settings, "deployment", "training")
    # Exercise legacy optional-MFA workflows. Strict policy has dedicated first-run tests.
    monkeypatch.setattr(config.settings, "require_mfa", False)
    monkeypatch.setattr(config.settings, "data_dir", tmp_path)
    monkeypatch.setattr(config.settings, "tls_cert", "")
    monkeypatch.setattr(config.settings, "red_enabled", False)
    config.settings.ensure_dirs()
    from nyx4r4 import db, detection, pipeline, security
    db.reset_db(tmp_path / "nyx4r4.db")
    detection.reset_engines()
    pipeline.metrics.__init__()
    security.login_limiter._hits.clear()
    monkeypatch.setenv("NYX4R4_DETECTIONS_DIR", str(ROOT / "detections"))
    monkeypatch.setenv("NYX4R4_PLAYBOOKS_DIR", str(ROOT / "playbooks"))
    from nyx4r4.app import create_app
    app = create_app()
    with TestClient(app) as client:
        yield client, tmp_path


@pytest.fixture()
def admin(ctx):
    """Logged-in super admin with the password changed. Returns (client, headers, csrf, data_dir)."""
    client, data_dir = ctx
    password = read_initial_password(data_dir)
    r = login_raw(client, password)
    assert r["must_change_password"] is True, r
    csrf = r["csrf"]
    resp = client.post("/api/auth/password",
                       json={"current_password": password, "new_password": NEW_ADMIN_PASSWORD},
                       headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200, resp.text
    me = client.get("/api/auth/me").json()
    headers = {"X-CSRF-Token": me["csrf"]}
    return {"client": client, "headers": headers, "csrf": me["csrf"], "data_dir": data_dir,
            "user": me["user"], "password": NEW_ADMIN_PASSWORD}


@pytest.fixture()
def api(admin):
    """Convenience: authenticated JSON methods bound to one admin."""
    client = admin["client"]

    class Api:
        csrf = admin["csrf"]
        user = admin["user"]
        password = admin["password"]

        def get(self, path):
            return client.get("/api" + path)

        def post(self, path, body=None, headers=None):
            return client.post("/api" + path, json=body if body is not None else {},
                               headers={"X-CSRF-Token": self.csrf, **(headers or {})})

        def patch(self, path, body=None):
            return client.patch("/api" + path, json=body or {}, headers={"X-CSRF-Token": self.csrf})

        def put(self, path, body=None):
            return client.put("/api" + path, json=body or {}, headers={"X-CSRF-Token": self.csrf})

        def delete(self, path):
            return client.delete("/api" + path, headers={"X-CSRF-Token": self.csrf})

        def raw(self):
            return client

    return Api()


def make_key(api) -> str:
    r = api.post("/api-keys", {"name": "test-ingest"})
    assert r.status_code == 200, r.text
    return r.json()["key"]


def ingest(api, key: str, events: list[dict], source: str = "test"):
    r = api.raw().post("/api/ingest", json={"source": source, "events": events}, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    return r.json()


def make_user(api, *, email: str, role: str = "analyst", password: str | None = None) -> dict:
    r = api.post("/users", {"email": email, "username": email.split("@")[0], "role": role})
    assert r.status_code == 200, r.text
    temp = r.json()["temporary_password"]
    return {"id": r.json()["id"], "email": email, "temp": temp, "password": password or NEW_ADMIN_PASSWORD}


def login_user(client: TestClient, email: str, temp_password: str, new_password: str = NEW_ADMIN_PASSWORD) -> dict:
    r = client.post("/api/auth/login", json={"email": email, "password": temp_password})
    assert r.status_code == 200, r.text
    data = r.json()
    if data.get("mfa_required"):
        raise AssertionError("unexpected MFA challenge")
    csrf = data["csrf"]
    if data.get("must_change_password"):
        resp = client.post("/api/auth/password", json={"current_password": temp_password, "new_password": new_password},
                           headers={"X-CSRF-Token": csrf})
        assert resp.status_code == 200, resp.text
    me = client.get("/api/auth/me").json()
    return {"csrf": me["csrf"], "user": me["user"], "password": new_password}
