# Capability and presentation report

## Presentation

Open [the overview](https://ravxorsec.github.io/NYX4R4/#tour) for a guided talk. Use the topic links for a short briefing or follow Next topic for the full walkthrough. The separate [Demo](https://ravxorsec.github.io/NYX4R4/demo.html) retains its four-step click-through. All images in the capability walkthrough are real captures of the console with synthetic records. The site sends no telemetry to an analytics service.

The local browser rehearsal checked 11 topic anchors and the Demo by keyboard at 1366 and 390 pixels, screenshot decoding, the capacity planner, light theme persistence and three accents. Width checks included 320, 390, 768 and 1440 pixels. An initial stale style hash blocked CSS and a planner shortcut was missing. Both were corrected before publication. These checks are not a WCAG certification.

## Capability evidence and limits

| Area | Exercised behavior | Boundary |
|---|---|---|
| TLS and replay | Decoded vectors, local hashes, graph links, cross-IP history, immediate and queued backfill | Bounded online evidence, no packet capture or identity attribution |
| Provenance | Unicode tags, invisible characters, selected lookalikes, nested encodings, spoofed trust, AI decision and SOAR review gates | Heuristics and explicit application boundaries, no universal taint tracker |
| Baselines | Fit, JSON export, local scoring, cohort separation, review drift alert | Proxy normal samples, numeric perturbations and analyst labels. No estimate of live precision or true false-positive rate |
| Decoys | Synthetic key callback, placement metadata, observed peer and alert | Requires an observed callback. No automatic filesystem or database instrumentation |
| Privacy | Entropy detection, offline suffix fixture, redacted SARIF | No live breach lookup or external disclosure |
| Supply chain | Project pins, host inventory, exact CVE and EPSS joins, KEV counts, name collisions and malicious fixtures | Operator snapshots, no registry lookups or automatic advisory updates. No external schema certification |
| Endpoint | Passive Linux metadata and change reporting | Best-effort procfs and sysfs visibility. No kernel instrumentation or rootkit verdict |
| DNS | Default off, exact-name deny and override precedence, RPZ record export | No live resolver configuration changes |
| Fusion Center | Local feed panel, fingerprint drill-down and browser downloads of both 20-package inventories | Demo records do not represent live threat prevalence |

[Signal tests](../tests/test_signals.py), [provenance tests](../tests/test_provenance.py), [automation tests](../tests/test_ai_automation.py) and the [operator guide](defensive-signals.md) provide the reproduction inputs. The original automation fixture contained a flagged shell instruction. The stricter gate remains in place. A separate regression tests that it cannot enter protect mode. Ordinary approval tests use another critical fixture.

## Verification record

Baseline before the change was 355 passes and one local PowerShell skip. Capability-specific tests were run during integration. Full platform and security checks were grouped across changes rather than repeated independently after each of the eleven items. CI runs the dedicated provenance gate and the complete suite. Run the following from an installed test checkout.

```bash
python -m pytest -q tests
python tools/validate_content.py
bash tools/security_gate.sh
```

Semgrep flagged the agent's existing owner-only 0700 directory and SHA-1 compatibility for offline breach suffixes. The first excludes group and world access. The second uses the range protocol digest only when a range is supplied. It never stores passwords or signs data. JA3 also uses a legacy digest solely for identifier compatibility. No new runtime dependencies were added. See [design boundaries](adr/defensive-signals.md).

The authoritative build is the tested main branch. Verify the exact revision with [CI](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) and [Pages deployments](https://github.com/ravxorsec/NYX4R4/deployments). Existing installations and tagged downloads are separate from the website.
