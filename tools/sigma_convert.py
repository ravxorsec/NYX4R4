"""Offline Sigma subset audit. Draft output is explicit and never activated."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from nyx4r4.detection import parse_rule  # noqa: E402

SOURCES = {
    "process_creation": "process_start",
    "network_connection": "network_connection",
    "dns_query": "dns_query",
    "file_event": "file_change",
    "process_termination": "process_end",
    "image_load": "image_load",
    "file_delete": "file_delete",
    "registry_set": "registry_set",
}
FIELDS = {
    **{key: "raw." + key for key in (
        "EventID", "TargetUserName", "SubjectUserName", "LogonType", "Status",
        "SubStatus", "ServiceName", "ImagePath", "TaskName", "IpAddress",
        "TargetDomainName", "ObjectName", "AccessMask", "TargetSid", "ImageLoaded",
        "OriginalFileName", "ParentCommandLine", "Description", "Company", "Product",
        "Signed", "SignatureStatus", "IntegrityLevel", "Details", "Protocol",
    )},
    "Image": "process.name",
    "CommandLine": "process.command_line",
    "User": "user.name",
    "ParentImage": "process.parent.name",
    "ProcessId": "process.pid",
    "Computer": "host.name",
    "DestinationIp": "destination.ip",
    "SourceIp": "source.ip",
    "DestinationPort": "destination.port",
    "SourcePort": "source.port",
    "TargetFilename": "file.path",
    "QueryName": "dns.question.name",
    "TargetObject": "registry.path",
}


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node: Any, deep: bool = False) -> dict:
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise ValueError("duplicate mapping")
        return mapping


def convert(text: str) -> dict:
    if len(text.encode()) > 131072:
        raise ValueError("size limit")
    if any(
        isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
        for token in yaml.scan(text)
    ):
        raise ValueError("YAML aliases")
    raw = yaml.load(text, Loader=StrictLoader)
    if not isinstance(raw, dict) or not isinstance(raw.get("title"), str):
        raise ValueError("missing title")
    if any(k in raw for k in ("correlation", "action", "scope", "filters", "taxonomy")):
        raise ValueError("special rule type")
    source = raw.get("logsource")
    if not isinstance(source, dict) or set(source) - {
        "product",
        "category",
        "definition",
        "service",
    }:
        raise ValueError("unsupported source keys")
    category = source.get("category")
    product = source.get("product")
    service = source.get("service")
    if "service" in source:
        if (product != "windows" or "category" in source
                or service not in ("security", "system", "sysmon", "powershell", "application")):
            raise ValueError("unsupported service scope")
        scope = {"event.type": "windows_event", "raw.channel": service}
    elif category not in SOURCES or product not in (None, "windows", "linux", "macos"):
        raise ValueError("unmapped log source")
    else:
        scope = {"event.type": SOURCES[category]}
    detection = raw.get("detection")
    if not isinstance(detection, dict) or not isinstance(
        detection.get("condition"), str
    ):
        raise ValueError("unsupported condition")
    condition = detection["condition"]
    if len(condition) > 512 or re.search(r"\bof\b|[|*]", condition, re.I):
        raise ValueError("condition expansion")
    if product:
        scope["host.os"] = product
    output: dict[str, Any] = {
        "nyx_scope": scope,
        "condition": f"nyx_scope and ({condition})",
    }
    for name, selection in detection.items():
        if name == "condition":
            continue
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[a-zA-Z_]\w*", name)
            or name == "nyx_scope"
        ):
            raise ValueError("selection name")
        if not isinstance(selection, dict) or not selection:
            raise ValueError("non-mapping selection")
        converted: dict[str, Any] = {}
        for key, value in selection.items():
            field, _, modifier = str(key).partition("|")
            if field not in FIELDS:
                raise ValueError("unmapped field")
            target = FIELDS[field]
            if target in converted or modifier not in (
                "",
                "contains",
                "contains|all",
                "startswith",
                "endswith",
            ):
                raise ValueError("unsupported modifier or duplicate field")
            values = value if isinstance(value, list) else [value]
            if not values or any(
                type(v) not in (str, int)
                or not str(v).strip()
                or re.search(r"[*?%]", str(v))
                for v in values
            ):
                raise ValueError("wildcard, placeholder or unsupported value")
            converted[target] = {modifier: value} if modifier else value
        output[name] = converted
    if re.search(r"\bnyx_scope\b", condition, re.I) or len(output) < 3:
        raise ValueError("reserved selection")
    tags = raw.get("tags") or []
    if not isinstance(tags, list):
        raise ValueError("invalid tags")
    attack = sorted(
        {
            str(t)[7:].upper()
            for t in tags
            if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", str(t), re.I)
        }
    )
    status = raw.get("status", "experimental")
    if status not in ("stable", "test", "experimental") or not attack:
        raise ValueError("missing technique or unsupported status")
    digest = hashlib.sha256(text.encode()).hexdigest()
    result = {
        "key": "sigma-" + digest[:24],
        "name": raw["title"],
        "level": raw.get("level"),
        "status": "draft",
        "quality": "translated-unverified",
        "attack": attack,
        "origin": {"sha256": digest, "id": str(raw.get("id", "")), "status": status},
        "logsource": source,
        "detection": output,
    }
    parse_rule(yaml.safe_dump(result))
    return result


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument(
        "--drafts", type=Path, help="new directory outside all content loaders"
    )
    args = cli.parse_args()
    if not args.directory.is_dir():
        cli.error("expected a directory")
    if args.drafts:
        args.drafts.mkdir(mode=0o700, exist_ok=False)
    reasons: Counter[str] = Counter()
    total = 0
    for path in sorted(args.directory.rglob("*")):
        if (
            path.is_symlink()
            or not path.is_file()
            or path.suffix not in (".yml", ".yaml")
        ):
            continue
        total += 1
        try:
            if path.stat().st_size > 131072:
                raise ValueError("size limit")
            result = convert(path.read_text(encoding="utf-8"))
        except (
            yaml.YAMLError,
            ValueError,
            TypeError,
            RecursionError,
            OverflowError,
        ) as exc:
            reason = str(exc)[:120] if type(exc) is ValueError else type(exc).__name__
            reasons[reason] += 1
            print(
                json.dumps(
                    {
                        "file": str(path.relative_to(args.directory)),
                        "unsupported": reason,
                    }
                )
            )
            continue
        if args.drafts:
            (args.drafts / (result["key"] + ".draft")).write_text(
                yaml.safe_dump(result), encoding="utf-8"
            )
    print(
        json.dumps(
            {
                "total": total,
                "translated": total - sum(reasons.values()),
                "unsupported": dict(reasons),
            }
        )
    )


if __name__ == "__main__":
    main()
