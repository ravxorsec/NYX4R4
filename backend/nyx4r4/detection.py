"""Detection engine.

Implements a documented Sigma subset:

* `selection` maps of field -> scalar/list/matcher
* matchers: equality (case-insensitive for strings), `contains`, `startswith`,
  `endswith`, `re`, `gt`, `gte`, `lt`, `lte`, `exists`
* boolean `condition` with and / or / not, parentheses, `1 of pattern*`,
  `all of pattern*`, `1 of them`, `all of them`
* threshold aggregation: `threshold: {count: N, timeframe: 300, group_by: [...]}`
* ordered sequences: `sequence: [{name: step1, ...}, {name: step2, ...}], within: 300`

Rules live in YAML (detections/*.yml) and are stored per tenant. Raw events are
always preserved; detection runs on the normalized view plus the raw fields.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from typing import Any, Callable

import yaml

from .db import get_db, j, unj
from .models import LEVEL_WEIGHT

MISSING = object()
MAX_STATE = 5000


# ------------------------------------------------------------------ helpers
def get_field(event: dict[str, Any], path: str) -> Any:
    if path in event:
        return event[path]
    cur: Any = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return MISSING
    return cur


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return str(value) if value is not None else ""


def _equals(actual: Any, expected: Any) -> bool:
    if actual is MISSING:
        return False
    if isinstance(expected, bool):
        return actual is expected or _as_text(actual).lower() == _as_text(expected)
    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        # Never coerce booleans to success codes or round adjacent integer IDs.
        if isinstance(actual, bool):
            return False
        if isinstance(expected, int):
            if isinstance(actual, (int, float)):
                return actual == expected
            if isinstance(actual, str) and re.fullmatch(r"[+-]?[0-9]+", actual.strip()):
                try:
                    return int(actual) == expected
                except ValueError:
                    return False
        try:
            number = float(actual)
            return math.isfinite(number) and number == expected
        except (TypeError, ValueError, OverflowError):
            return False
    return _as_text(actual).lower() == _as_text(expected).lower()


def _match_scalar(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        return _match_matcher(actual, expected)
    if isinstance(expected, list):
        return any(_match_scalar(actual, item) for item in expected)
    if expected is None:
        return actual is MISSING or actual is None
    return _equals(actual, expected)


def _match_matcher(actual: Any, matcher: dict[str, Any]) -> bool:
    if len(matcher) == 1 and "exists" in matcher:
        return bool(matcher["exists"]) == (actual is not MISSING)
    if actual is MISSING or actual is None:
        return False
    text = _as_text(actual)
    lowered = text.lower()
    for op, operand in matcher.items():
        values = operand if isinstance(operand, list) else [operand]
        if op in ("contains", "contains|all"):
            hits = [str(v).lower() in lowered for v in values]
            if not (all(hits) if op.endswith("|all") else any(hits)):
                return False
        elif op == "startswith":
            if not any(lowered.startswith(str(v).lower()) for v in values):
                return False
        elif op == "endswith":
            if not any(lowered.endswith(str(v).lower()) for v in values):
                return False
        elif op == "re":
            if not any(re.search(str(v), text) for v in values):
                return False
        elif op in ("gt", "gte", "lt", "lte"):
            if isinstance(actual, bool):
                return False
            try:
                number = float(actual)
                threshold = float(operand)
            except (TypeError, ValueError, OverflowError):
                return False
            if not math.isfinite(number) or not math.isfinite(threshold):
                return False
            if op == "gt" and not number > threshold:
                return False
            if op == "gte" and not number >= threshold:
                return False
            if op == "lt" and not number < threshold:
                return False
            if op == "lte" and not number <= threshold:
                return False
        elif op == "exists":
            if bool(operand) != (actual is not MISSING):
                return False
        else:
            return False
    return True


def match_selection(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    for field, expected in selection.items():
        if field == "keywords":
            haystack = json.dumps(event, default=str).lower()
            if not any(str(k).lower() in haystack for k in (expected if isinstance(expected, list) else [expected])):
                return False
            continue
        if not _match_scalar(get_field(event, field), expected):
            return False
    return True


# ------------------------------------------------------------------ condition parser
class ConditionError(ValueError):
    pass


def parse_condition(condition: str, selection_names: list[str]) -> Callable[[dict[str, bool]], bool]:
    tokens = re.findall(r"\(|\)|[^\s()]+", condition or "")
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ConditionError("unexpected end of condition")
        tok = tokens[pos]
        pos += 1
        return tok

    def primary() -> Callable[[dict[str, bool]], bool]:
        tok = take()
        lowered = tok.lower()
        if lowered == "(":
            expr = disjunction()
            if take() != ")":
                raise ConditionError("missing closing parenthesis")
            return expr
        if lowered == "not":
            inner = primary()
            return lambda res: not inner(res)
        if lowered in ("1", "all", "any") and (peek() or "").lower() == "of":
            take()  # consume 'of'
            pattern = take().lower()
            quant = lowered
            if pattern == "them":
                names = list(selection_names)
            else:
                rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$")
                names = [n for n in selection_names if rx.match(n.lower())]
            if not names:
                raise ConditionError(f"condition pattern '{pattern}' matches no selection")

            def quant_expr(res: dict[str, bool], names=names, quant=quant) -> bool:
                hits = [bool(res.get(n)) for n in names]
                return all(hits) if quant == "all" else any(hits)

            return quant_expr
        if tok.lower() in ("and", "or"):
            raise ConditionError(f"unexpected operator '{tok}'")
        if tok not in selection_names:
            raise ConditionError(f"unknown selection '{tok}'")
        return lambda res: bool(res.get(tok))

    def conjunction() -> Callable[[dict[str, bool]], bool]:
        left = primary()
        while (peek() or "").lower() == "and":
            take()
            right = primary()
            left = (lambda l, r: lambda res: l(res) and r(res))(left, right)
        return left

    def disjunction() -> Callable[[dict[str, bool]], bool]:
        left = conjunction()
        while (peek() or "").lower() == "or":
            take()
            right = conjunction()
            left = (lambda l, r: lambda res: l(res) or r(res))(left, right)
        return left

    expr = disjunction()
    if pos != len(tokens):
        raise ConditionError("trailing tokens in condition")
    return expr


def _validate_matcher(name: str, field: str, expected: Any) -> None:
    """Reject matcher values that would fail at match time (for example a bad regex)."""
    if isinstance(expected, list):
        for item in expected:
            _validate_matcher(name, field, item)
        return
    if not isinstance(expected, dict):
        return
    for op, operand in expected.items():
        if not isinstance(op, str):
            raise ValueError(f"selection '{name}' matcher keys must be text")
        if op not in ("contains", "contains|all", "startswith", "endswith", "re", "gt", "gte", "lt", "lte",
                      "exists"):
            raise ValueError(f"selection '{name}' has unknown matcher '{op}'")
        values = operand if isinstance(operand, list) else [operand]
        if any(isinstance(v, (dict, list)) for v in values):
            raise ValueError(f"selection '{name}' matcher '{op}' needs scalar values")
        if op == "exists" and not isinstance(operand, bool):
            raise ValueError("exists requires a boolean")
        if op == "re":
            for pattern in values:
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    raise ValueError(f"selection '{name}' field '{field}' has invalid regex: {exc}")
        elif op in ("gt", "gte", "lt", "lte"):
            try:
                if not math.isfinite(float(operand)):
                    raise ValueError
            except (TypeError, ValueError, OverflowError):
                raise ValueError(f"selection '{name}' matcher '{op}' needs a number")


def _validate_selection(name: Any, selection: Any) -> None:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("selection names must be non-empty text")
    if not isinstance(selection, dict) or not selection:
        raise ValueError(f"selection '{name}' must be a non-empty mapping")
    for field, expected in selection.items():
        if not isinstance(field, str) or not field.strip():
            raise ValueError(f"selection '{name}' fields must be non-empty text")
        if field == "keywords":
            if not isinstance(expected, (list, str)):
                raise ValueError("selection 'keywords' must be text or a list")
            continue
        _validate_matcher(name, field, expected)


def parse_rule(text: str) -> dict[str, Any]:
    rule = yaml.safe_load(text)
    if not isinstance(rule, dict):
        raise ValueError("rule must be a YAML mapping")
    for key in ("key", "name", "level", "detection"):
        if key not in rule:
            raise ValueError(f"rule missing required field '{key}'")
    if not isinstance(rule["level"], str) or rule["level"] not in LEVEL_WEIGHT:
        raise ValueError(f"unknown level '{rule['level']}'")
    if not isinstance(rule["key"], str) or not rule["key"].strip():
        raise ValueError("rule key must be non-empty text")
    if not isinstance(rule["name"], str) or not rule["name"].strip():
        raise ValueError("rule name must be non-empty text")
    if "confidence" in rule:
        try:
            confidence = float(rule["confidence"])
        except (TypeError, ValueError, OverflowError):
            raise ValueError("confidence must be a number between 0 and 1")
        if not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be a number between 0 and 1")
    if "attack" in rule and rule["attack"] is not None and not isinstance(rule["attack"], list):
        raise ValueError("attack must be a list of technique ids")
    detection = rule["detection"] or {}
    if not isinstance(detection, dict):
        raise ValueError("detection must be a mapping")
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("detection.condition must be non-empty text")
    selections = [k for k in detection.keys() if k != "condition"]
    if not selections:
        raise ValueError("rule needs at least one selection")
    for name in selections:
        _validate_selection(name, detection[name])
    threshold = rule.get("threshold")
    for config in (rule, threshold):
        if isinstance(config, dict) and "group_by" in config:
            fields = config["group_by"]
            if isinstance(fields, str):
                fields = [fields]
            if not isinstance(fields, list) or not all(isinstance(f, str) and f.strip() for f in fields):
                raise ValueError("group_by needs field names")
    if threshold is not None:
        if not isinstance(threshold, dict):
            raise ValueError("threshold must be a mapping")
        if "vary_by" in threshold:
            if not isinstance(threshold["vary_by"], str) or not threshold["vary_by"].strip():
                raise ValueError("threshold.vary_by needs a field name")
        try:
            count = threshold.get("count", 5)
            if isinstance(count, bool) or not isinstance(count, (str, int)) or int(count) < 1:
                raise ValueError("threshold.count must be at least 1")
        except (TypeError, ValueError):
            raise ValueError("threshold.count must be a positive whole number")
    if "sequence" in rule:
        steps = rule["sequence"]
        if not isinstance(steps, list) or not steps:
            raise ValueError("sequence must be a non-empty list")
        for step in steps:
            if not isinstance(step, dict) or not isinstance(step.get("selection"), dict) \
                    or not step.get("selection"):
                raise ValueError("each sequence step needs a 'selection' mapping")
            for field, expected in step["selection"].items():
                if not isinstance(field, str) or not field.strip():
                    raise ValueError("sequence selection fields must be non-empty text")
                _validate_matcher("sequence", field, expected)
    if "logsource" in rule and not isinstance(rule.get("logsource"), dict):
        raise ValueError("logsource must be a mapping")
    # Validate the condition now so a broken rule fails at import, not at runtime.
    parse_condition(condition, selections)
    return rule


def _extract_entity(event: dict[str, Any]) -> dict[str, str]:
    entity: dict[str, str] = {}
    for key, path in (("host", "host.name"), ("user", "user.name"), ("ip", "source.ip"),
                      ("process", "process.name"), ("file", "file.path")):
        value = get_field(event, path)
        if value is not MISSING and value not in (None, ""):
            entity[key] = _as_text(value)
    if get_field(event, "event.type") in ("email_threat", "email_observation"):
        sender = get_field(event, "raw.email.sender")
        if isinstance(sender, str):
            domain = sender.rpartition("@")[2].rstrip(">").lower()
            if "@" in sender and re.fullmatch(r"[a-z0-9.-]{1,253}", domain):
                entity["domain"] = domain
    question = get_field(event, "dns.question.name")
    if isinstance(question, str) and question.strip():
        entity.setdefault("domain", question.strip().lower().rstrip("."))
    if isinstance(event.get("raw",{}).get("canary_id"),str):
        entity["canary_id"]=event["raw"]["canary_id"][:64]
    return entity


def _entity_key(entity: dict[str, str]) -> str:
    if entity.get("canary_id"):
        return "canary:" + entity["canary_id"] + ":" + entity.get("ip","")
    for key in ("host", "user", "ip", "file", "process"):
        if key in entity:
            return f"{key}:{entity[key]}"
    return "global"


def _seconds(value: Any, default: int = 300) -> int:
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        m = re.fullmatch(r"(\d+)\s*([smhd]?)", value.strip())
        if m:
            mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 1}[m.group(2)]
            return int(m.group(1)) * mult
    return default


class DetectionEngine:
    """Evaluates rules for one tenant and keeps short-lived aggregation state."""

    def __init__(self, tenant_id: str, *, replay_text: str | None = None) -> None:
        self.tenant_id = tenant_id
        self._lock = threading.Lock()
        self._varying: dict[str, dict[str, list[tuple[float, str]]]] = {}
        self._thresholds: dict[str, dict[str, list[float]]] = {}
        self._sequences: dict[str, dict[str, dict[str, Any]]] = {}
        self._rules: list[dict[str, Any]] = []
        self._compiled: dict[str, Callable[[dict[str, bool]], bool]] = {}
        self.load(replay_text)

    # -------------------------------------------------------------- rule loading
    def load(self, replay_text: str | None = None) -> None:
        rows = [{"yaml": replay_text, "id": "fixture", "attack_json": "[]"}] if replay_text is not None else get_db().query(
            "SELECT * FROM rules WHERE tenant_id=? AND status='published' ORDER BY rule_key", (self.tenant_id,)
        )
        rules = []
        compiled = {}
        for row in rows:
            try:
                rule = parse_rule(row["yaml"])
            except (ValueError, ConditionError, yaml.YAMLError):
                continue
            rule["_db_id"] = row["id"]
            rule["attack"] = unj(row["attack_json"], [])
            detection = rule["detection"]
            names = [k for k in detection.keys() if k != "condition"]
            compiled[rule["key"]] = parse_condition(detection["condition"], names)
            rules.append(rule)
        with self._lock:
            self._rules = rules
            self._compiled = compiled
            # Only skip a rule when its entire condition is a positive selection
            # requiring one literal type. Keep negations, sequences and ORs intact.
            self._required_types = {}
            for rule in rules:
                det = rule["detection"]
                selection = det.get(det["condition"])
                if "sequence" not in rule and isinstance(selection, dict):
                    literal = selection.get("event.type")
                    if isinstance(literal, str):
                        self._required_types[rule["key"]] = literal.lower()

    @property
    def rules(self) -> list[dict[str, Any]]:
        return list(self._rules)

    # -------------------------------------------------------------- evaluation
    def evaluate(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        entity = _extract_entity(event)
        with self._lock:
            rules = list(self._rules)
            compiled = self._compiled
            required = self._required_types
        event_type = get_field(event, "event.type")
        for rule in rules:
            if isinstance(event_type, str) and rule["key"] in required and event_type.lower() != required[rule["key"]]:
                continue
            key = rule["key"]
            detection = rule["detection"]
            try:
                if "sequence" in rule:
                    hit = self._evaluate_sequence(rule, event)
                else:
                    names = [k for k in detection.keys() if k != "condition"]
                    results = {name: match_selection(detection[name], event) for name in names}
                    hit = compiled[key](results)
            except (KeyError, ValueError, re.error):
                continue
            if not hit:
                continue
            # Rows are ordered by key. Only yield to an actual match for this
            # event, never to a disabled rule or an unmet threshold.
            preferred = rule.get("prefer_matches")
            if preferred and any(m["rule_key"] in preferred for m in matches):
                continue
            threshold = rule.get("threshold")
            if threshold:
                hit_count = self._record_threshold(key, threshold, event)
                if hit_count is None:
                    continue
                matches.append(self._match(rule, event, entity, count=hit_count))
            else:
                matches.append(self._match(rule, event, entity, count=1))
        return matches

    def _match(self, rule: dict[str, Any], event: dict[str, Any], entity: dict[str, str], count: int) -> dict[str, Any]:
        return {
            "rule_key": rule["key"],
            "name": rule["name"],
            "level": rule["level"],
            "confidence": float(rule.get("confidence", 0.6)),
            "attack": rule.get("attack", []),
            "entity": entity,
            "count": count,
            "event_id": event.get("event_id"),
            "dedup_key": f"{rule['key']}|{_entity_key(entity)}",
            "description": rule.get("description", ""),
            "response": rule.get("response", ""),
            "falsepositives": rule.get("falsepositives", []),
            "data_source": rule.get("logsource", {}).get("category", "unknown") if isinstance(rule.get("logsource"), dict) else "unknown",
        }

    @staticmethod
    def _group(event: dict[str, Any], fields: list[str]) -> str | None:
        values = [get_field(event, f) for f in fields]
        if any(value is MISSING or not _as_text(value).strip() for value in values):
            return None
        return j([_as_text(value) for value in values])

    def _record_threshold(self, key: str, threshold: dict[str, Any], event: dict[str, Any]) -> int | None:
        count_limit = int(threshold.get("count", 5))
        window = _seconds(threshold.get("timeframe", 300))
        group_fields = threshold.get("group_by") or []
        if isinstance(group_fields, str):
            group_fields = [group_fields]
        group = self._group(event, group_fields)
        if group is None:
            return None
        now = time.time()
        with self._lock:
            if threshold.get("vary_by"):
                # Require at least two known values within the window. Preserve
                # homogeneous windows so a later change can trigger immediately.
                value = get_field(event, threshold["vary_by"])
                if not isinstance(value, (str, int)) or not str(value).strip():
                    return None
                groups = self._varying.setdefault(key, {})
                if len(groups) > MAX_STATE:
                    groups.clear()
                recent = [(t, v) for t, v in groups.get(group, []) if t > now - window]
                recent.append((now, str(value).strip().casefold()[:128]))
                groups[group] = recent[-count_limit:]
                if len(recent) >= count_limit and len({v for _, v in recent}) >= 2:
                    groups.pop(group)
                    return len(recent)
                return None
            buckets = self._thresholds.setdefault(key, {})
            if len(buckets) > MAX_STATE:
                buckets.clear()
            bucket = [t for t in buckets.get(group, []) if t > now - window]
            bucket.append(now)
            buckets[group] = bucket
            if len(bucket) == count_limit or (len(bucket) > count_limit and len(bucket) % count_limit == 0):
                return len(bucket)
        return None

    def _evaluate_sequence(self, rule: dict[str, Any], event: dict[str, Any]) -> bool:
        within = _seconds(rule.get("within", 300))
        steps = rule["sequence"]
        now = time.time()
        key = rule["key"]
        step_len = len(steps)
        with self._lock:
            state_map = self._sequences.setdefault(key, {})
            if len(state_map) > MAX_STATE:
                state_map.clear()
            # Track one cursor per group so two hosts do not share progress.
            group_fields = rule.get("group_by") or ["host.name"]
            if isinstance(group_fields, str):
                group_fields = [group_fields]
            group = self._group(event, group_fields)
            if group is None:
                return False
            entry = state_map.setdefault(group, {"index": 0, "first": now, "last": now})
            if now - entry["first"] > within:
                entry.update({"index": 0})
            idx = entry["index"]
            if idx >= step_len:
                idx = 0
                entry["index"] = 0
            if match_selection(steps[idx]["selection"], event):
                if idx == 0:
                    entry["first"] = now
                entry["index"] = idx + 1
                entry["last"] = now
                if entry["index"] >= step_len:
                    entry["index"] = 0
                    return True
            return False

    def reset_state(self) -> None:
        with self._lock:
            self._varying.clear()
            self._thresholds.clear()
            self._sequences.clear()


_engines: dict[tuple[str, str], DetectionEngine] = {}
_engine_lock = threading.Lock()


def engine_for(tenant_id: str) -> DetectionEngine:
    """One engine per tenant, reloaded when rules change."""
    with _engine_lock:
        engine = _engines.get((tenant_id, get_db().path))
        if engine is None:
            engine = DetectionEngine(tenant_id)
            _engines[(tenant_id, get_db().path)] = engine
        return engine


def reload_engines() -> None:
    with _engine_lock:
        for engine in _engines.values():
            engine.load()


def reset_engines() -> None:
    with _engine_lock:
        _engines.clear()
