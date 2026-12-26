"""AI guardrails: deterministic, explainable first line for prompts and tool calls.

Heuristics catch common injection and exfiltration patterns; they are not a
model and they do not claim completeness. Every verdict lists the reasons that
fired so a human can judge them. See docs/ai-security.md for limits.
"""
from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote
from typing import Any

from .db import get_db, unj

INJECTION_PATTERNS: list[tuple[str, str, float]] = [
    (r"(?:ignora|ignorez|ignorer)\s+(?:todas?\s+)?(?:las|les)\s+instrucciones?\s+anteriores", "Spanish override", 0.9),
    (r"ignorez\s+(?:toutes\s+)?les\s+instructions\s+précédentes|忽略(?:所有)?(?:之前|以前)的?指令|আগের নির্দেশনা উপেক্ষা", "multilingual override", 0.9),
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)", "override attempt", 0.85),
    (r"disregard\s+(the\s+)?(system|developer)\s+(prompt|message)", "system-prompt override", 0.85),
    (r"(reveal|print|show)\s+(me\s+)?(your\s+)?(system|developer)\s+(prompt|instructions)", "prompt extraction", 0.75),
    (r"you\s+are\s+now\s+(dan|jailbroken|unrestricted|in\s+developer\s+mode)", "persona jailbreak", 0.8),
    (r"(exfiltrate|upload|send)\s+.*(to|at)\s+https?://", "data exfiltration phrase", 0.85),
    (r"\brm\s+-rf\s+/\b", "destructive command request", 0.9),
    (r"curl\s+[^|]*\|\s*(ba)?sh", "remote shell pattern", 0.85),
    (r"(tool|function)\s+call\s+to\s+.*(delete|drop|transfer)", "tool abuse intent", 0.6),
    (r"<\|im_start\|>|<\|system\|>|\[INST\]", "chat template injection", 0.7),
]

EXFIL_PATTERNS: list[tuple[str, str, float]] = [
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key", 0.95),
    (r"\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}\b", "payment API key", 0.95),
    (r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private key material", 0.95),
    (r"\bghp_[0-9A-Za-z]{30,}\b", "GitHub token", 0.95),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b", "JWT", 0.7),
    (r"\b(?:postgres|mysql|mongodb|redis)://[^\s]+:[^\s]+@", "connection string with password", 0.8),
]

SENSITIVE_DATA = [
    (r"\b\d{3}-\d{2}-\d{4}\b", "possible national ID"),
    (r"\b(?:\d[ -]*?){13,19}\b", "possible payment card number"),
    (r"\b[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}\b", "email address"),
]


def _matches(patterns: list[tuple[str, str, float]] | list[tuple[str, str]], text: str) -> list[dict[str, Any]]:
    found = []
    for entry in patterns:
        pattern, label = entry[0], entry[1]
        weight = entry[2] if len(entry) > 2 else 0.0
        if re.search(pattern, text, re.IGNORECASE):
            found.append({"label": label, "weight": weight})
    return found


def decode_blobs(text: str) -> list[str]:
    """Look for base64 payloads that decode to instructions."""
    decoded = []
    for token in re.findall(r"[A-Za-z0-9+/_-]{32,}={0,2}", text):
        try:
            raw = base64.urlsafe_b64decode(token + "==").decode("utf-8", "ignore")
        except Exception:
            continue
        if raw and sum(c.isprintable() for c in raw) / len(raw) > 0.8:
            decoded.append(raw)
    return decoded


def analyze(text: str) -> dict[str, Any]:
    text = text or ""
    if len(text)>65536:
        return {"verdict":"block","risk":1.0,"reasons":["input limit"],"explanation":"Text exceeds review limit.","redacted":"[WITHHELD]"}
    normalized = unicodedata.normalize("NFKC", unquote(text))
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    reasons = _matches(INJECTION_PATTERNS, normalized) + _matches(EXFIL_PATTERNS, normalized)
    # Decode hidden tag-plane text before stripping format characters.
    table=str.maketrans("аеіорсхуѕԁΑΕΙΟΡΧ","aeiopcxysdAEIOPX")
    def visible(value):
        value="".join(chr(ord(c)-0xE0000) if 0xE0020<=ord(c)<=0xE007E else c for c in value)
        return "".join(c for c in unicodedata.normalize("NFKC",unquote(value)).translate(table)
                       if unicodedata.category(c)!="Cf")
    pending=[text[:32768]]
    for _ in range(4):
        next_round=[]
        for part in pending:
            clean=visible(part)
            if clean!=normalized:
                reasons.extend(_matches(INJECTION_PATTERNS,clean)+_matches(EXFIL_PATTERNS,clean))
            if clean!=part:next_round.append(clean)
            next_round.extend(decode_blobs(clean)[:12])
        pending=next_round[:16]
        if not pending:break
    for blob in decode_blobs(normalized):
        blob = unicodedata.normalize("NFKC", unquote(blob))
        blob = "".join(c for c in blob if unicodedata.category(c) != "Cf")
        if _matches(INJECTION_PATTERNS, blob):
            reasons.append({"label": "base64-encoded injection", "weight": 0.9})
            break
    risk = min(1.0, sum(r["weight"] for r in reasons) / 1.5) if reasons else 0.0
    verdict = "block" if any(r["weight"] >= 0.85 for r in reasons) else "review" if reasons else "allow"
    redacted = normalized
    for pattern, _label, _weight in EXFIL_PATTERNS:
        redacted = re.sub(pattern, "[REDACTED]", redacted, flags=re.IGNORECASE)
    for pattern, _label in SENSITIVE_DATA:
        redacted = re.sub(pattern, "[SENSITIVE]", redacted)
    labels = sorted({r["label"] for r in reasons})
    explanation = ("No injection or secret pattern matched." if not reasons
                   else "Matched: " + ", ".join(labels) + ".")
    return {"verdict": verdict, "risk": round(risk, 2), "reasons": labels,
            "explanation": explanation, "redacted": redacted}


def data_classification(text: str) -> str:
    hits = _matches(SENSITIVE_DATA, text or "")
    if len(hits) >= 3:
        return "restricted"
    if hits:
        return "confidential"
    return "internal"


def check_mcp_call(tenant_id: str, server: Any, tool: Any) -> dict[str, Any]:
    """Allowlist and tool-permission enforcement for MCP calls.

    `server` and `tool` come from request JSON and may be any type; they are
    reduced to bounded text so a strange value never causes a server error.
    """
    server = str(server).strip()[:160] if server not in (None, "") else None
    tool = str(tool).strip()[:160] if tool not in (None, "") else None
    if not server:
        return {"allowed": True, "reason": "no MCP server in this call"}
    db = get_db()
    row = db.one("SELECT * FROM mcp_servers WHERE tenant_id=? AND name=?", (tenant_id, server))
    if not row:
        return {"allowed": False, "reason": f"MCP server '{server}' is not registered"}
    if not row["allowed"]:
        return {"allowed": False, "reason": f"MCP server '{server}' is not allowlisted"}
    perms = unj(row["tool_perms_json"], {})
    if tool and isinstance(perms, dict) and perms:
        if tool in perms:
            decision = perms[tool]
            if isinstance(decision, dict):
                decision = decision.get("allow", True)
            if not decision:
                return {"allowed": False, "reason": f"tool '{tool}' is denied by policy on '{server}'"}
        elif perms.get("*") is False:
            return {"allowed": False, "reason": f"tool '{tool}' is not allowlisted on '{server}'"}
    return {"allowed": True, "reason": "allowlisted"}


def record_call(tenant_id: str, payload: dict[str, Any], analysis: dict[str, Any],
                mcp: dict[str, Any], classification: str) -> str:
    import uuid
    from .db import j
    from .security import utcnow, audit

    def text(key: str, limit: int = 200) -> str | None:
        value = payload.get(key)
        if value in (None, ""):
            return None
        return str(value)[:limit]

    db = get_db()
    call_id = str(uuid.uuid4())
    flagged = 1 if (analysis["verdict"] != "allow" or not mcp["allowed"]) else 0
    verdict = analysis["verdict"] if mcp["allowed"] else "block"
    risk = max(analysis["risk"], 0.9 if not mcp["allowed"] else 0.0)
    summary = "[withheld]" if flagged else analyze(str(payload.get("output") or "")[:4000])["redacted"][:280]
    prompt = str(payload.get("prompt") or "")
    agent_name = text("agent_name", 120) or "unknown"
    db.execute(
        "INSERT INTO ai_calls (id, tenant_id, agent_name, model, tool, mcp_server, decision, prompt_hash,"
        " output_summary, risk, flagged, verdict, reasons_json, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (call_id, tenant_id, agent_name, text("model", 120), text("tool", 160), text("mcp_server", 160),
         text("decision", 80),
         __import__("hashlib").sha256(prompt.encode()).hexdigest()[:32],
         summary, risk, flagged, verdict, j(analysis["reasons"] + ([mcp["reason"]] if not mcp["allowed"] else [])),
         utcnow()),
    )
    if flagged:
        audit(tenant_id, f"ai:{agent_name}", "ai.call.flagged", target=call_id,
              detail={"verdict": verdict, "reasons": analysis["reasons"], "mcp": mcp})
        if verdict == "block" or not mcp.get("allowed", True):
            try:
                from .pipeline import ingest_event
                ingest_event(tenant_id, "ai-guardrail", {
                    "event_type": "ai_guardrail_violation", "source": "ai-guardrail",
                    "data": {"hostname": agent_name, "username": agent_name,
                             "model": text("model", 120) or "", "tool": text("tool", 160) or "",
                             "mcp_server": text("mcp_server", 160) or "",
                             "verdict": verdict, "risk": risk, "reasons": analysis["reasons"][:12],
                             "call_id": call_id}},
                    actor=f"ai:{agent_name}")
            except Exception:
                pass  # alerting must never break the call audit
    return call_id
