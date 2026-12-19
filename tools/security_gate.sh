#!/usr/bin/env bash
# Linux x86_64 CI runner. Keep tools isolated from the runtime environment.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -fsSL --retry 3 https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz -o "$work/gitleaks.tar.gz"
echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  $work/gitleaks.tar.gz" | sha256sum -c -
tar -xzf "$work/gitleaks.tar.gz" -C "$work" gitleaks
"$work/gitleaks" git --redact=100 --log-opts=--all .
curl -fsSL --retry 3 https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64 -o "$work/hadolint"
echo "f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3  $work/hadolint" | sha256sum -c -
chmod 700 "$work/hadolint"
"$work/hadolint" Dockerfile
shellcheck -S warning install.sh uninstall.sh deploy/*.sh tools/security_gate.sh
python -m venv "$work/scanners"
"$work/scanners/bin/pip" install -q bandit==1.9.4 pip-audit==2.10.0
"$work/scanners/bin/bandit" -q -r backend agent tools -lll
"$work/scanners/bin/pip-audit" -r requirements.txt --progress-spinner off
