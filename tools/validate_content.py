#!/usr/bin/env python3
"""Validate bundled rules, playbooks, and internal documentation links.

Exit code 0 when all checks pass.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from nyx4r4.detection import parse_rule  # noqa: E402
from nyx4r4.soar import parse_playbook  # noqa: E402


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    rules = sorted((ROOT / "detections").glob("*.yml"))
    for path in rules:
        try:
            rule = parse_rule(path.read_text())
            for field in ("description", "attack", "falsepositives", "response"):
                if not rule.get(field):
                    warnings.append(f"{path.name}: missing recommended field '{field}'")
        except Exception as exc:
            errors.append(f"rule {path.name}: {exc}")
    print(f"Rules checked: {len(rules)}")

    playbooks = sorted((ROOT / "playbooks").glob("*.yml"))
    for path in playbooks:
        try:
            parse_playbook(path.read_text())
        except Exception as exc:
            errors.append(f"playbook {path.name}: {exc}")
    print(f"Playbooks checked: {len(playbooks)}")

    # Internal markdown links (relative paths only).
    md_files = [ROOT / "README.md", ROOT / "SECURITY.md", ROOT / "CONTRIBUTING.md",
                ROOT / "CHANGELOG.md", ROOT / "ROADMAP.md", ROOT / "CODE_OF_CONDUCT.md"] + sorted((ROOT / "docs").rglob("*.md"))
    link_rx = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    checked = 0
    for md in md_files:
        if not md.exists():
            continue
        for target in link_rx.findall(md.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            clean = target.split("#")[0].split("?")[0]
            if not clean:
                continue
            candidate = (md.parent / clean).resolve()
            checked += 1
            if not candidate.exists():
                errors.append(f"broken link in {md.relative_to(ROOT)}: {target}")

    # Pages links to repository documents via absolute GitHub URLs.
    site = (ROOT / "docs/index.html").read_text(encoding="utf-8")
    prefix = "https://github.com/ravxorsec/NYX4R4/blob/main/"
    ids = re.findall(r'\bid="([^"]+)"', site)
    if len(ids) != len(set(ids)):
        errors.append("duplicate HTML id in docs/index.html")
    for target in re.findall(r'(?:href|src)="([^"]+)"', site):
        if target.startswith("#"):
            valid = target[1:] in ids
        elif target.startswith(prefix):
            valid = (ROOT / target[len(prefix):].split("#")[0]).is_file()
        elif target.startswith("https://"):
            continue
        else:
            valid = (ROOT / "docs" / target).is_file()
        checked += 1
        if not valid:
            errors.append(f"broken site link: {target}")
    styles = re.findall(r"<style>(.*?)</style>", site, re.S)
    if not styles:
        errors.append("missing site stylesheet")
    for style in styles:
        digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        if f"'sha256-{digest}'" not in site:
            errors.append(f"refresh the site style-src hash to 'sha256-{digest}'")
    for script in re.findall(r"<script>(.*?)</script>", site, re.S):
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        if "sha256-" + digest not in site:
            errors.append("refresh the site script-src hash")
    print(f"Links checked: {checked}")

    # Required documents from the manual specification.
    required = ["README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "ROADMAP.md",
                "docs/architecture.md", "docs/threat-model.md", "docs/installation.md",
                "docs/administration.md", "docs/user-manual.md", "docs/detection-guide.md",
                "docs/soar-guide.md",                 "docs/ai-security.md", "docs/detection-validation.md", "docs/api.md",
                "docs/SETUP-GUIDE.md", "docs/mcp.md", "docs/tool-integrations.md",
                "docs/troubleshooting.md", "docs/VERIFICATION.md",
                "docs/runbooks/backup-restore.md", "docs/runbooks/upgrade.md",
                "docs/runbooks/incident-response.md", "docs/runbooks/hardening.md",
                "docs/runbooks/restore-access.md", "install.sh", "docker-compose.yml", "Makefile"]
    for rel in required:
        if not (ROOT / rel).exists():
            errors.append(f"missing required file: {rel}")
    print(f"Required files checked: {len(required)}")

    for warning in warnings:
        print(f"WARN  {warning}")
    for error in errors:
        print(f"ERROR {error}")
    print(f"Result: {'PASS' if not errors else 'FAIL'} ({len(errors)} errors, {len(warnings)} warnings)")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
