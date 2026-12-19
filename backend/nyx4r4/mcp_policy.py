"""Scoped MCP observation. Store call metadata without tool arguments or results."""
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from functools import lru_cache

from .db import get_db
from .security import audit, iso_in


def manifest(tools):
    return json.dumps(tools, sort_keys=True, separators=(",", ":")).encode()


@lru_cache(maxsize=1)
def verified(payload, public_key, signature, algorithm="sha256"):
    if not (public_key or signature):
        return True  # built-in tools only, no external extension loading
    if not (public_key and signature):
        return False
    try:
        if algorithm == "sha256":
            args = ["openssl", "dgst", "-sha256", "-verify", public_key, "-signature", signature]
        elif algorithm == "ml-dsa":
            # OpenSSL one-shot signatures require a seekable input.
            with tempfile.NamedTemporaryFile() as document:
                document.write(payload)
                document.flush()
                args = ["openssl", "pkeyutl", "-verify", "-pubin", "-rawin", "-in", document.name,
                        "-inkey", public_key, "-sigfile", signature]
                return subprocess.run(args, timeout=3, capture_output=True, check=False).returncode == 0
        else:
            return False
        result = subprocess.run(args, input=payload, timeout=3, capture_output=True, check=False)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def enabled(tools):
    return verified(manifest(tools), os.getenv("NYX4R4_MCP_PUBLIC_KEY"), os.getenv("NYX4R4_MCP_SIGNATURE"),
                    os.getenv("NYX4R4_MCP_ALGORITHM", "sha256"))


def observe(auth, name, denied):
    tenant = auth["tenant_id"]
    actor = "mcp-key:" + auth["key_id"]
    db = get_db()
    recent = db.query("SELECT ts, target, outcome FROM audit_events WHERE tenant_id=? AND actor=? "
                      "AND action='mcp.attempt' ORDER BY id DESC LIMIT 128", (tenant, actor))
    since = iso_in(-60)
    minute = [row for row in recent if row["ts"] >= since]
    reasons = []
    if not denied and recent and not any(r["target"] == name and r["outcome"] == "allowed" for r in recent):
        reasons.append("new tool in last 128 calls")
    if len(minute) == 60:
        reasons.append("over 60 calls per minute")
    if denied and sum(r["outcome"] == "denied" for r in minute) == 2:
        reasons.append("three denied calls in one minute")
    if os.getenv("NYX4R4_MCP_BUSINESS_HOURS") == "1" and not minute and not 8 <= datetime.now(timezone.utc).hour < 18:
        reasons.append("outside 08–18 UTC")
    audit(tenant, actor, "mcp.attempt", target=name, outcome="denied" if denied else "allowed",
          detail={"signals": reasons})
    if reasons:
        from .pipeline import ingest_event
        ingest_event(tenant, "mcp", {"event_type": "mcp_behavior_change", "severity": 6,
                     "data": {"hostname": "mcp-gateway", "username": actor, "tool": name,
                              "verdict": "review", "reasons": reasons}}, actor=actor)
