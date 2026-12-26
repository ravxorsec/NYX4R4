# Contributing to RAVXOR NYXARA

NYXARA by Eftekhar Alam Pranto

Project maintainers · [@ravxorsec](https://github.com/ravxorsec) · [@Pranto-Sec](https://github.com/Pranto-Sec)

Both maintainers welcome contributions through pull requests. See [repository permissions](docs/adr/0007-maintainers.md) for the distinction between review responsibility and administrator access.

## Ground rules

- Be respectful. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Never include credentials, customer data, or personal data in issues, commits, or test fixtures.
- Do not claim a security property that a test does not demonstrate.
- Keep validation local and passive. Submit inert events or parser fixtures. Exclude exploit execution and attempts to identify people behind a proxy.

## Development setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest httpx
export PYTHONPATH=backend NYX4R4_DATA="$PWD/data"
.venv/bin/python -m nyx4r4 init
.venv/bin/python -m nyx4r4 serve --host 127.0.0.1 --port 9999
```

Open a second terminal at the repository root. Install PowerShell 7 (pwsh) to exercise the generated Windows enrollment script alongside Bash.

```bash
.venv/bin/python -m pytest tests -q
```

Validate content and the audit chain:

```bash
cd backend && NYX4R4_DATA=../data ../.venv/bin/python -m nyx4r4 verify
```

## Pull requests

1. One change per pull request. Say what it changes and why.
2. Add or update a test for behaviour changes.
3. Update docs when you change a rule format, playbook step, API route, or default.
4. Run `pytest tests -q`; all tests must pass.
5. Keep the code style consistent with the existing modules (type hints, small functions, no new dependency without a note in the pull request).

## Adding a detection

Create `detections/nyx-<number>-<slug>.yml`. Follow `docs/detection-guide.md`. Add positive and negative tests. Map to ATT&CK. State false positives and response guidance.

## Adding a playbook

Create `playbooks/pb-<slug>.yml`. Use only actions from the typed catalog. Mark high-impact steps with `approval: required`. Add a dry-run example to `docs/soar-guide.md`.

## Reporting security issues

Follow [SECURITY.md](SECURITY.md). Do not use public issues.

## AI attribution

If you use AI assistance, review every line yourself and say so in the pull request description.

## Public issue triage

Choose Bug report or Feature request. Replace customer details with a small synthetic example. Report vulnerabilities privately through [SECURITY.md](SECURITY.md). Maintainers aim to triage within five business days on a best-effort basis. This is a review goal, with no guaranteed resolution time.

Review the needs-triage queue, reproduce against the reported version, and identify impact. Ask for missing evidence with the question label. Link duplicates. Once classified, remove needs-triage and record the owner or the reason for deferral. Require a regression test and an independent reviewer for changes to permissions, automation and data retention. Close with a link to the fix or an explanation of the disposition.
