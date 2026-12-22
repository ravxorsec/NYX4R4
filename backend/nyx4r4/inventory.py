"""Portable inventories and local, exact-version advisory correlation."""

import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from .security import utcnow


def canonical(name):
    return re.sub("[-_.]+", "-", name.lower())


def project():
    path = Path(__file__).resolve().parents[2] / "requirements.txt"
    if not path.exists():
        raise ValueError("Pinned requirements unavailable")
    return [{"name": n, "version": v} for n, v in re.findall(r"^([\w.-]+)==([^\s]+)", path.read_text(), re.M)]


def validate(packages):
    if not isinstance(packages, list) or len(packages) > 2000:
        raise ValueError("Supply up to 2000 package records")
    for p in packages:
        if not isinstance(p, dict) or any(
            not isinstance(p.get(k), str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:+~-]{0,119}", p[k])
            for k in ("name", "version")
        ):
            raise ValueError("Invalid package name or version")
    return [{"name": p["name"], "version": p["version"]} for p in packages]


def advisories(rows):
    validate(rows)
    for item in rows:
        if "cve" in item and (
            not isinstance(item["cve"], str) or not re.fullmatch("CVE-[0-9]{4}-[0-9]{4,10}", item["cve"])
        ):
            raise ValueError("Invalid CVE")
        if (
            not re.fullmatch("CVE-[0-9]{4}-[0-9]{4,10}", str(item.get("cve", "")))
            and item.get("malicious") is not True
        ):
            raise ValueError("Expected CVE or malicious package flag")
        if any(type(item.get(k, False)) is not bool for k in ("malicious", "kev")):
            raise ValueError("Use boolean KEV and malicious flags")
        if "epss" in item and (type(item["epss"]) not in (float, int) or not 0 <= item["epss"] <= 1):
            raise ValueError("EPSS must be between 0 and 1")
        if "published" in item:
            datetime.strptime(item["published"], "%Y-%m-%d")
        if set(item) - {"name", "version", "kev", "malicious", "cve", "epss", "published"}:
            raise ValueError("Unexpected advisory field")
    return rows


def similar(a, b):
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) < len(b):
        a, b = b, a
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), len(b))
    return (
        a[i + 1 :] == b[i:]
        if len(a) > len(b)
        else a[i + 1 :] == b[i + 1 :] or a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :]
    )


def export(packages, feed, internal):
    if not packages:
        raise ValueError("No software reported")
    index = {}
    for item in feed:
        index.setdefault((canonical(item["name"]), item["version"]), []).append(item)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    uid = str(uuid.uuid4())
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + uid,
        "version": 1,
        "components": [],
    }
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "NYXARA inventory",
        "documentNamespace": "https://ravxorsec.github.io/NYX4R4/sbom/" + uid,
        "creationInfo": {"created": now, "creators": ["Tool: NYXARA"]},
        "packages": [],
        "documentDescribes": [],
    }
    findings = []
    seen = set()
    for i, p in enumerate(validate(packages)):
        pair = (canonical(p["name"]), p["version"])
        if pair in seen:
            continue
        seen.add(pair)
        name, version = p["name"], p["version"]
        key = canonical(name)
        ref = f"SPDXRef-Package-{i}"
        matches = index.get((key, version), [])
        collisions = [x for x in internal if similar(canonical(x), key)]
        metadata = {"matches": matches, "name_review": collisions}
        if matches or collisions:
            findings.append({**p, **metadata})
        from .db import j

        cdx["components"].append(
            {
                "type": "library",
                "bom-ref": ref,
                **p,
                "properties": [{"name": "nyxara:review", "value": j(metadata)}],
            }
        )
        spdx["documentDescribes"].append(ref)
        spdx["packages"].append(
            {
                "SPDXID": ref,
                "name": name,
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "comment": j(metadata),
            }
        )
    return {"cyclonedx": cdx, "spdx": spdx, "findings": findings, "generated": utcnow()}
