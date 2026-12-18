.PHONY: install init serve seed test verify content-check doctor backup mcp-token import offline-bundle clean

PY := .venv/bin/python
PIP := .venv/bin/pip
ENV := PYTHONPATH=backend NYX4R4_DATA=data

install: .venv
.venv:
	python3 -m venv .venv
	$(PIP) install --quiet -r requirements.txt
	$(PIP) install --quiet pytest httpx

init: install
	$(ENV) $(PY) -m nyx4r4 init

serve: install
	$(ENV) $(PY) -m nyx4r4 serve

seed: install
	$(ENV) NYX4R4_DEMO_MODE=1 $(PY) -m nyx4r4 seed-demo

test: install
	$(PY) -m pytest tests -q

verify: install
	$(ENV) $(PY) -m nyx4r4 verify

doctor: install
	$(ENV) $(PY) tools/doctor.py

backup: install
	$(ENV) $(PY) -m nyx4r4 backup

mcp-token: install
	$(ENV) $(PY) -m nyx4r4 mcp-token --name dev-agent --write

# Usage: make import FILE=scan.xml [TOOL=auto]
import: install
	$(ENV) $(PY) -m nyx4r4 import-artifact --file "$(FILE)" --tool "$(or $(TOOL),auto)"

content-check: install
	$(PY) tools/validate_content.py

offline-bundle: install
	bash deploy/make_offline_bundle.sh

clean:
	rm -rf .pytest_cache backend/nyx4r4/__pycache__ tests/__pycache__ tools/__pycache__ dist
