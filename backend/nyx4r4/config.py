"""Runtime configuration.

All values come from environment variables so the same image can run in a
single-node deployment, an air-gapped bundle, or a tenant-scoped MSSP pod.
No secret is ever written to a log line; see redact().
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

TRUE = {"1", "true", "yes", "on"}


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name) or default)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    return default if raw == "" else raw.lower() in TRUE


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(_env("NYX4R4_DATA", "./data")).expanduser())
    host: str = field(default_factory=lambda: _env("NYX4R4_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("NYX4R4_PORT", 9999))
    profile: str = field(default_factory=lambda: _env("NYX4R4_PROFILE", "minimal"))
    tls_cert: str = field(default_factory=lambda: _env("NYX4R4_TLS_CERT"))
    tls_key: str = field(default_factory=lambda: _env("NYX4R4_TLS_KEY"))
    secret_key: str = field(default_factory=lambda: _env("NYX4R4_SECRET_KEY"))
    session_hours: int = field(default_factory=lambda: _env_int("NYX4R4_SESSION_HOURS", 12))
    require_mfa: bool = field(default_factory=lambda: _env("NYX4R4_REQUIRE_MFA", "1") != "0")
    deployment: str = field(default_factory=lambda: _env("NYX4R4_DEPLOYMENT", "in-house"))
    offline: bool = field(default_factory=lambda: _env_bool("NYX4R4_OFFLINE", False))
    modules: tuple[str, ...] = field(default_factory=lambda: tuple(
        _env("NYX4R4_MODULES", "ai,business,honeypot").split(",")))
    demo_mode: bool = field(default_factory=lambda: _env_bool("NYX4R4_DEMO_MODE", False))
    allow_public_bind: bool = field(default_factory=lambda: _env_bool("NYX4R4_ALLOW_PUBLIC_BIND", False))
    syslog_enabled: bool = field(default_factory=lambda: _env_bool("NYX4R4_SYSLOG_ENABLED", False))
    syslog_host: str = field(default_factory=lambda: _env("NYX4R4_SYSLOG_HOST", "127.0.0.1"))
    syslog_port: int = field(default_factory=lambda: int(_env("NYX4R4_SYSLOG_PORT", "5514")))
    syslog_sources: str = field(default_factory=lambda: _env("NYX4R4_SYSLOG_SOURCES", "{}"))
    syslog_queue_limit: int = field(default_factory=lambda: int(_env("NYX4R4_SYSLOG_QUEUE_LIMIT", "1024")))
    ingest_queue_limit: int = field(default_factory=lambda: _env_int("NYX4R4_INGEST_QUEUE_LIMIT", 10000))
    rate_limit_login: int = field(default_factory=lambda: _env_int("NYX4R4_LOGIN_RATE_LIMIT", 10))
    retention_days: int = field(default_factory=lambda: _env_int("NYX4R4_RETENTION_DAYS", 90))
    red_enabled: bool = False  # No signed capability pack is distributed or loaded.
    ai_disabled: bool = field(default_factory=lambda: _env_bool("NYX4R4_AI_DISABLED", False))
    ai_disabled_tasks: tuple[str, ...] = field(default_factory=lambda: tuple(t.strip() for t in os.getenv("NYX4R4_AI_DISABLED_TASKS", "").split(",") if t.strip()))
    ollama_url: str = field(default_factory=lambda: _env("NYX4R4_OLLAMA_URL", "http://127.0.0.1:11434"))
    llm_model: str = field(default_factory=lambda: _env("NYX4R4_LLM_MODEL", ""))
    check_updates: bool = field(default_factory=lambda: _env_bool("NYX4R4_CHECK_UPDATES", True))
    scheduler_enabled: bool = field(default_factory=lambda: _env_bool("NYX4R4_SCHEDULER", False))
    maintenance_interval: int = field(default_factory=lambda: _env_int("NYX4R4_MAINTENANCE_INTERVAL", 300))
    backup_dir_override: str = field(default_factory=lambda: _env("NYX4R4_BACKUP_DIR"))
    backup_keep: int = field(default_factory=lambda: _env_int("NYX4R4_BACKUP_KEEP", 14))
    build: str = "1.5.1"

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser().resolve()
        if not self.secret_key:
            key_file = self.data_dir / "secret.key"
            if key_file.exists():
                self.secret_key = key_file.read_text().strip()
            else:
                self.secret_key = secrets.token_urlsafe(48)

    def ensure_dirs(self) -> None:
        for sub in ("", "reports", "evidence", "logs", "certs", "backups", "import"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        key_file = self.data_dir / "secret.key"
        if not key_file.exists():
            try:
                fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(self.secret_key)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "nyx4r4.db"

    @property
    def backup_dir(self) -> Path:
        return Path(self.backup_dir_override).expanduser() if self.backup_dir_override else self.data_dir / "backups"

    @property
    def import_dir(self) -> Path:
        return self.data_dir / "import"


settings = Settings()


def validate_tenant_setting(key: str, value: object) -> object:
    """Validate and normalize one tenant setting value. Raises ValueError on bad input."""
    if key in ("ueba_enabled", "ai_proactive_hunting"):
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be true or false")
        return value
    if key == "api_events_per_minute":
        if type(value) is not int or not 1 <= value <= 1000000:
            raise ValueError("api_events_per_minute must be an integer from 1 to 1000000")
        return value
    if key == "notifications":
        if not isinstance(value, dict):
            raise ValueError("notifications must be an object")
        if len(value) > 100:
            raise ValueError("notifications object is too large")
        return value
    if key == "retention_days":
        if not isinstance(value, (int, str)) or isinstance(value, bool):
            raise ValueError("retention_days must be a number between 1 and 3650")
        try:
            days = int(value)
            if not 1 <= days <= 3650:
                raise ValueError
            return days
        except (TypeError, ValueError):
            raise ValueError("retention_days must be a number between 1 and 3650")
    if key == "cold_backup_dir":
        if value is None or value == "":
            return ""
        if not isinstance(value, str):
            raise ValueError("cold_backup_dir must be an absolute path")
        path = value.strip()
        if len(path) > 300 or any(ord(ch) < 32 for ch in path) or not path.startswith("/"):
            raise ValueError("cold_backup_dir must be an absolute path without control characters")
        if ".." in path.split("/"):
            raise ValueError("cold_backup_dir must not contain '..' path segments")
        return path
    if key == "backup_schedule":
        if value is None:
            return ""
        text = str(value).strip()[:300]
        if any(ord(ch) < 32 for ch in text):
            raise ValueError("backup_schedule contains control characters")
        return text
    if key == "llm_model":
        text = str(value or "").strip()[:100]
        if any(ord(ch) < 32 for ch in text):
            raise ValueError("llm_model contains control characters")
        return text
    return value
