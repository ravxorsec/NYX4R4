"""Recompute response families, replay fingerprints and dependency inventory offline."""

from pathlib import Path
import json
from importlib.metadata import metadata, version
import re
import sys
import hashlib
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def workflows():
    families = set()
    for path in (ROOT / "playbooks").glob("*.yml"):
        steps = yaml.safe_load(path.read_text())["steps"]
        families.add(
            tuple(
                sorted(
                    (
                        s["action"],
                        s.get("params", {}).get("kind", ""),
                        s.get("params", {}).get("type", ""),
                        bool(s.get("approval")),
                    )
                    for s in steps
                )
            )
        )
    return len(families)


def validation():
    from nyx4r4.replay import examples, bundled, DetectionEngine

    samples = examples()
    results = bundled()
    signatures = {}
    for path in sorted((ROOT / "detections").glob("*.yml")):
        text = path.read_text()
        key = yaml.safe_load(text)["key"]
        if results[key]["precision"] != 1 or results[key]["recall"] != 1:
            raise ValueError(key)
        engine = DetectionEngine("synthetic", replay_text=text)
        hits = []
        for n, pair in samples.items():
            for side, stream in enumerate(pair):
                engine.reset_state()
                for i, event in enumerate(stream):
                    if engine.evaluate(event):
                        hits.append((n, side, i))
        signatures.setdefault(tuple(hits), []).append(key)
    print(
        len(results),
        "rules",
        len(signatures),
        "distinct firing patterns",
        [x for x in signatures.values() if len(x) > 1],
    )
    # Different event layouts can encode one semantic condition.
    aliases = {"nyx-1193": "nyx-1068", "nyx-1243": "nyx-1197"}
    families = {aliases.get(key, key) for key in results}
    if len(signatures) != len(results) or not set(aliases.values()) <= results.keys():
        raise ValueError("Review duplicated rule signatures or retired aliases")
    print(len(families), "reviewed detection families")
    print(workflows(), "workflow families")
    html = (ROOT / "docs/index.html").read_text()
    if (
        f"<b>{len(families)}</b> detection families" not in html
        or f"<b>{workflows()}</b> response workflows" not in html
    ):
        raise ValueError("Review website counts")


def inventory():
    components = []
    for name, v in re.findall(
        r"^([\w.-]+)==([^\s]+)", (ROOT / "requirements.txt").read_text(), re.M
    ):
        m = metadata(name)
        lic = m.get("License-Expression") or m.get("License")
        if version(name) != v or lic not in (
            "MIT",
            "MIT-0",
            "BSD-3-Clause",
            "Apache-2.0",
            "PSF-2.0",
            "PSFL",
        ):
            raise ValueError((name, lic, v))
        components.append(
            dict(
                type="library",
                name=name,
                version=v,
                purl=f"pkg:pypi/{name}@{v}",
                licenses=[{"license": {"id": "PSF-2.0" if lic == "PSFL" else lic}}],
            )
        )
    if not components:
        raise ValueError("empty dependency inventory")
    return dict(
        bomFormat="CycloneDX", specVersion="1.5", version=1, components=components
    )


def similarity():
    # Exact windows after whitespace normalization. Optional local reference hashes.
    known = (
        set((ROOT / "tools/restricted.sha256").read_text().split())
        if (ROOT / "tools/restricted.sha256").exists()
        else set()
    )
    seen = {}
    overlaps = set()
    for folder in (
        "agent",
        "backend",
        "frontend",
        "tools",
        "tests",
        "deploy",
        "docs",
        ".",
    ):
        paths = ROOT.glob("*") if folder == "." else (ROOT / folder).rglob("*")
        for p in sorted(paths):
            if (
                p.suffix
                not in (".py", ".js", ".go", ".sh", ".css", ".ps1", ".html", ".tf")
                or not p.is_file()
            ):
                continue
            text = p.read_text()
            for value in re.findall(r"SPDX-License-Identifier:\s*([\w.-]+)", text):
                if value not in (
                    "Apache-2.0",
                    "MIT",
                    "BSD-2-Clause",
                    "BSD-3-Clause",
                    "ISC",
                ):
                    raise ValueError((p, value))
            words = text.split()
            for i in range(len(words) - 119):
                digest = hashlib.sha256(
                    " ".join(words[i : i + 120]).encode()
                ).hexdigest()
                if digest in known:
                    raise ValueError(p)
                prev = seen.setdefault(digest, p)
                if prev != p:
                    overlaps.add(
                        (str(prev.relative_to(ROOT)), str(p.relative_to(ROOT)))
                    )
    print("Shared 120-word windows for review", sorted(overlaps))


if __name__ == "__main__":
    if sys.argv[1:] == ["--sbom"]:
        print(json.dumps(inventory(), indent=2))
    else:
        if inventory() != json.loads((ROOT / "docs/runtime.cdx.json").read_text()):
            raise ValueError("Regenerate runtime SBOM")
        similarity()
        validation()
