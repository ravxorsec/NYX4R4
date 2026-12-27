"""SQLite metadata store and schema migrations.

SQLite is the implemented store. See docs/VERIFICATION.md for scale-out limits.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from .config import settings

SCHEMA_VERSION = 9

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS api_usage (
  tenant_id TEXT PRIMARY KEY, minute TEXT NOT NULL, used INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fingerprint_history (
 tenant_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL,
 first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,hits INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,kind,value,host,ip)
);
CREATE INDEX IF NOT EXISTS idx_fingerprint_host ON fingerprint_history(tenant_id,host);
CREATE INDEX IF NOT EXISTS idx_retro_history ON fingerprint_history(tenant_id,value);
CREATE TABLE IF NOT EXISTS canary_placement (
 id TEXT PRIMARY KEY REFERENCES canaries(id) ON DELETE CASCADE, host TEXT NOT NULL, location TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canaries (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE, hits INTEGER NOT NULL DEFAULT 0, last_hit TEXT,
  created_at TEXT NOT NULL, created_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_canaries_tenant ON canaries(tenant_id, created_at);
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active', settings_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL, created_by TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email TEXT NOT NULL, username TEXT NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
  mfa_secret TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0, pending_mfa_secret TEXT,
  recovery_codes_json TEXT NOT NULL DEFAULT '[]', must_change_password INTEGER NOT NULL DEFAULT 1,
  failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_login TEXT,
  UNIQUE (tenant_id, email)
);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL, ip TEXT, user_agent TEXT, created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL, last_seen TEXT, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, hostname TEXT, ip TEXT, os TEXT, site TEXT,
  criticality TEXT NOT NULL DEFAULT 'medium', agent_id TEXT, tags_json TEXT NOT NULL DEFAULT '[]',
  asset_type TEXT NOT NULL DEFAULT 'workstation',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant_id);
CREATE INDEX IF NOT EXISTS idx_assets_host ON assets(tenant_id,hostname);
CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(tenant_id,ip);

CREATE TABLE IF NOT EXISTS identities (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, username TEXT NOT NULL, display_name TEXT,
  email TEXT, privilege TEXT NOT NULL DEFAULT 'standard', department TEXT,
  status TEXT NOT NULL DEFAULT 'active', source TEXT NOT NULL DEFAULT 'manual',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, username)
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, hostname TEXT NOT NULL, site TEXT,
  version TEXT, status TEXT NOT NULL DEFAULT 'pending', token_hash TEXT,
  last_seen TEXT, policy_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agents(tenant_id);
CREATE VIEW IF NOT EXISTS agent_health AS
SELECT id, tenant_id, hostname, site, version, status, last_seen, policy_json, created_at,
       CASE WHEN status='revoked' THEN 'revoked'
            WHEN last_seen IS NULL THEN 'never_seen'
            WHEN age_seconds IS NULL OR age_seconds < 0 THEN 'unknown'
            WHEN status='online' AND age_seconds <= 900 THEN 'online'
            ELSE 'offline' END AS health,
       CASE WHEN age_seconds >= 0 THEN round(age_seconds / 60.0, 1) END AS offline_minutes
FROM (SELECT *, strftime('%s','now') - strftime('%s',last_seen) AS age_seconds FROM agents);


CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, site TEXT,
  expires_at TEXT NOT NULL, used_at TEXT, created_by TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, event_id TEXT NOT NULL,
  ts TEXT NOT NULL, ingest_at TEXT NOT NULL, source TEXT NOT NULL, event_type TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'unknown', severity INTEGER NOT NULL DEFAULT 0,
  raw_json TEXT NOT NULL, normalized_json TEXT NOT NULL, asset_id TEXT, identity_id TEXT,
  processed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_watch_evidence ON events(tenant_id,asset_id,ingest_at);
CREATE INDEX IF NOT EXISTS idx_events_arrival ON events(tenant_id,id DESC);
CREATE INDEX IF NOT EXISTS idx_events_tenant_ts ON events(tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_user_auth ON events(tenant_id,json_extract(normalized_json,'$.user.name'),id)
  WHERE event_type='auth_success' AND json_valid(normalized_json);
CREATE INDEX IF NOT EXISTS idx_events_tenant_type ON events(tenant_id, event_type);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(tenant_id,lower(cast(event_type AS TEXT)),ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_asset ON events(tenant_id, asset_id);

CREATE TABLE IF NOT EXISTS author_drafts (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, content_key TEXT NOT NULL,
  source TEXT NOT NULL, author TEXT NOT NULL, yaml TEXT NOT NULL, samples TEXT NOT NULL,
  status TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_author_queue ON author_drafts(tenant_id,kind,status,created_at);

CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, rule_key TEXT NOT NULL, name TEXT NOT NULL,
  level TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', yaml TEXT NOT NULL,
  attack_json TEXT NOT NULL DEFAULT '[]', tests_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, rule_key)
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, rule_key TEXT NOT NULL, title TEXT NOT NULL,
  severity TEXT NOT NULL, confidence REAL NOT NULL DEFAULT 0.5, risk_score REAL NOT NULL DEFAULT 0,
  risk_breakdown_json TEXT NOT NULL DEFAULT '{}', explanation TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new', assignee TEXT, dedup_key TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 1, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  entity_json TEXT NOT NULL DEFAULT '{}', attack_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_tenant ON alerts(tenant_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_queue ON alerts(tenant_id, risk_score DESC, last_seen DESC, id);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(tenant_id, dedup_key);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_recent ON events(tenant_id,id DESC);
CREATE TABLE IF NOT EXISTS fusion_teams (tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, team TEXT NOT NULL, PRIMARY KEY(tenant_id,user_id));
CREATE TABLE IF NOT EXISTS archive_policy (tenant_id TEXT PRIMARY KEY, volume TEXT NOT NULL, days INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alert_events (
  alert_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY (alert_id, event_id)
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_no TEXT NOT NULL, title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'open', assignee TEXT,
  sla_due TEXT, summary TEXT, close_reason TEXT, lessons TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, closed_at TEXT,
  UNIQUE (tenant_id, case_no)
);

CREATE TABLE IF NOT EXISTS incident_alerts (
  incident_id TEXT NOT NULL, alert_id TEXT NOT NULL, PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_id TEXT NOT NULL, title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', assignee TEXT, due_at TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_id TEXT NOT NULL, kind TEXT NOT NULL,
  name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, ref TEXT,
  chain_json TEXT NOT NULL DEFAULT '[]', created_by TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS comments (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_id TEXT NOT NULL, author TEXT NOT NULL,
  body TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_id TEXT NOT NULL, kind TEXT NOT NULL,
  message TEXT NOT NULL, actor TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbooks (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, playbook_key TEXT NOT NULL, name TEXT NOT NULL,
  yaml TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, playbook_key)
);

CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, playbook_key TEXT NOT NULL, status TEXT NOT NULL,
  dry_run INTEGER NOT NULL DEFAULT 1, trigger TEXT, alert_id TEXT, incident_id TEXT,
  requested_by TEXT, approved_by TEXT, params_json TEXT NOT NULL DEFAULT '{}',
  steps_json TEXT NOT NULL DEFAULT '[]', started_at TEXT NOT NULL, ended_at TEXT, error TEXT
);

CREATE TABLE IF NOT EXISTS indicators (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, ioc_type TEXT NOT NULL, value TEXT NOT NULL,
  confidence REAL NOT NULL DEFAULT 0.5, source TEXT NOT NULL, tags_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT, created_at TEXT NOT NULL, UNIQUE (tenant_id, ioc_type, value)
);

CREATE TABLE IF NOT EXISTS suppressions (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, rule_key TEXT NOT NULL, match_json TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL, expires_at TEXT, created_by TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_assets (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  provider TEXT, model TEXT, version TEXT, owner TEXT, data_class TEXT NOT NULL DEFAULT 'internal',
  tools_json TEXT NOT NULL DEFAULT '[]', destinations_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'approved', source TEXT NOT NULL DEFAULT 'manual',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, endpoint TEXT,
  manifest_json TEXT NOT NULL DEFAULT '{}', tool_perms_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active', allowed INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_calls (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_name TEXT NOT NULL, model TEXT,
  tool TEXT, mcp_server TEXT, decision TEXT, prompt_hash TEXT, output_summary TEXT,
  risk REAL NOT NULL DEFAULT 0, flagged INTEGER NOT NULL DEFAULT 0,
  verdict TEXT, reasons_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, policy_key TEXT NOT NULL, name TEXT NOT NULL,
  kind TEXT NOT NULL, yaml TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL, UNIQUE (tenant_id, policy_key)
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, ts TEXT NOT NULL,
  actor TEXT, action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL DEFAULT 'success',
  detail_json TEXT NOT NULL DEFAULT '{}', prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ioc_value ON indicators(tenant_id,value,expires_at);
CREATE INDEX IF NOT EXISTS idx_ioc_folded ON indicators(tenant_id,ioc_type,lower(rtrim(value,'.')),expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_events(tenant_id,target,id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(tenant_id,actor,action,id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_events(tenant_id, id DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  config_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
  fmt TEXT NOT NULL, path TEXT NOT NULL, created_by TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS red_authorizations (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, scope TEXT NOT NULL, operator TEXT NOT NULL,
  reference TEXT NOT NULL, exclusions TEXT, starts_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mode_state (
  tenant_id TEXT PRIMARY KEY, mode TEXT NOT NULL DEFAULT 'blue', changed_at TEXT NOT NULL, changed_by TEXT
);

CREATE TABLE IF NOT EXISTS indicator_replay (
 id TEXT PRIMARY KEY REFERENCES indicators(id) ON DELETE CASCADE,tenant_id TEXT NOT NULL, before_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replay_tenant ON indicator_replay(tenant_id);
CREATE TRIGGER IF NOT EXISTS queue_indicator AFTER INSERT ON indicators BEGIN
 INSERT OR IGNORE INTO indicator_replay(id,tenant_id,before_id)
 SELECT NEW.id,NEW.tenant_id,max(id)+1 FROM events WHERE tenant_id=NEW.tenant_id HAVING max(id) IS NOT NULL;
END;
CREATE INDEX IF NOT EXISTS idx_alert_event_reference ON alert_events(event_id);
CREATE TABLE IF NOT EXISTS automatic_changes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, rule_key TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, ts TEXT NOT NULL, prior TEXT, applied TEXT, undone TEXT
);
CREATE INDEX IF NOT EXISTS automatic_window ON automatic_changes(ts);
CREATE INDEX IF NOT EXISTS automatic_rule ON automatic_changes(tenant_id,rule_key,ts);
CREATE TABLE IF NOT EXISTS settings (
  tenant_id TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL, PRIMARY KEY (tenant_id, key)
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
  scopes_json TEXT NOT NULL DEFAULT '[]', created_by TEXT, created_at TEXT NOT NULL,
  last_used TEXT, revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS login_challenges (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0
);

CREATE TRIGGER IF NOT EXISTS invalidate_login_challenges
AFTER UPDATE OF password_hash, mfa_secret, status ON users
BEGIN
  DELETE FROM login_challenges WHERE user_id=NEW.id;
END;

CREATE TABLE IF NOT EXISTS counters (
  name TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS defense_actions (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL,
  source TEXT, target TEXT, action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'done',
  auto INTEGER NOT NULL DEFAULT 1, reason TEXT, detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_defense_actions_tenant ON defense_actions(tenant_id, ts DESC);

CREATE TABLE IF NOT EXISTS social_accounts (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, employee TEXT NOT NULL, email TEXT,
  platform TEXT NOT NULL, handle TEXT NOT NULL, profile_url TEXT,
  visibility TEXT NOT NULL DEFAULT 'unknown', exposure_json TEXT NOT NULL DEFAULT '[]',
  last_checked TEXT, status TEXT NOT NULL DEFAULT 'monitored', created_by TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, platform, handle)
);
CREATE INDEX IF NOT EXISTS idx_social_accounts_tenant ON social_accounts(tenant_id, employee);

CREATE TABLE IF NOT EXISTS exposure_reports (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0, findings_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exposure_reports_tenant ON exposure_reports(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_decisions (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, ts TEXT NOT NULL, alert_id TEXT,
  mode TEXT NOT NULL DEFAULT 'detect', decision TEXT NOT NULL, risk_score REAL NOT NULL DEFAULT 0,
  model TEXT, assessment TEXT, summary TEXT, indicators_json TEXT NOT NULL DEFAULT '{}',
  actions_json TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'done',
  actor TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_decisions_tenant ON ai_decisions(tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_ai_decisions_alert ON ai_decisions(tenant_id, alert_id);
"""


class Database:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = str(path or settings.db_path)
        self._lock = threading.RLock()
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self.migrate()

    def migrate(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)
            # Version 5: keep the run parameters so an approved run resumes with the same values.
            columns = {r["name"] for r in self._conn.execute("PRAGMA table_info(runs)").fetchall()}
            if "params_json" not in columns:
                self._conn.execute("ALTER TABLE runs ADD COLUMN params_json TEXT NOT NULL DEFAULT '{}'")
            # Version 6: per-host, single-use enrollment with static/dynamic client modes.
            token_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(enrollment_tokens)").fetchall()}
            for col, ddl in (("mode", "TEXT NOT NULL DEFAULT 'dynamic'"),
                             ("hostname", "TEXT"), ("bound_ip", "TEXT"), ("options_json", "TEXT")):
                if col not in token_cols:
                    self._conn.execute(f"ALTER TABLE enrollment_tokens ADD COLUMN {col} {ddl}")
            # Version 7: asset type for network devices, IoT, mobile, payment and ERP assets.
            asset_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(assets)").fetchall()}
            if "asset_type" not in asset_cols:
                self._conn.execute("ALTER TABLE assets ADD COLUMN asset_type TEXT NOT NULL DEFAULT 'workstation'")
            ai_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(ai_decisions)").fetchall()}
            if "assessment" not in ai_cols:
                self._conn.execute("ALTER TABLE ai_decisions ADD COLUMN assessment TEXT")
            row = self._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            current = row["v"] or 0
            if current < 9:
                legacy = self._conn.execute("SELECT tenant_id, value_json FROM settings WHERE key='honeytokens'")
                for record in legacy.fetchall():
                    tokens = unj(record["value_json"], [])
                    if not isinstance(tokens, list):
                        continue
                    for item in tokens:
                        if not isinstance(item, dict) or not item.get("token") or not item.get("id"):
                            continue
                        self._conn.execute(
                            "INSERT OR IGNORE INTO canaries(id,tenant_id,kind,label,token,hits,created_at,created_by)"
                            " VALUES (?,?,?,?,?,?,?,?)",
                            (item["id"], record["tenant_id"], item.get("kind", "canary_url"),
                             item.get("label", "canary"), item["token"], item.get("hits", 0),
                             item.get("created_at", ""), item.get("created_by", "migration")))
                self._conn.execute("DELETE FROM settings WHERE key='honeytokens'")
            if current < SCHEMA_VERSION:
                self._conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (?, datetime('now'))",
                    (SCHEMA_VERSION,),
                )
            self._conn.commit()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            self._conn.executemany(sql, [tuple(r) for r in rows])
            self._conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def single_active_tenant(self) -> str | None:
        """Unscoped sources are safe only on a node with one tenant, including suspended rows."""
        rows = self.query("SELECT id, status FROM tenants LIMIT 2")
        if len(rows) != 1 or rows[0]["status"] != "active":
            return None
        return rows[0]["id"]

    def required(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any]:
        row = self.one(sql, params)
        if row is None:
            raise LookupError("expected a database row")
        return row

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


_db: Database | None = None


def get_db() -> Database:
    global _db
    if _db is None:
        _db = Database()
    return _db


def reset_db(path: Path | str) -> Database:
    """Test helper: point the process at a fresh database."""
    global _db
    if _db is not None:
        _db.close()
    _db = Database(path)
    return _db


def j(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True)


def unj(value: str | None, default: Any = None) -> Any:
    if value in (None, ""):
        return default if default is not None else {}
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default if default is not None else {}
