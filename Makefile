# RLSentry - common tasks. `make help` lists them.
PY ?= $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
RLS = $(PY) -m rlsentry.cli
EXCLUDE = realtime,storage-api,imgproxy,mailpit,studio,edge-runtime,logflare,vector,supavisor,postgres-meta
LAB_ARGS = --api-url http://127.0.0.1:54321 --env-file lab/lab.env --policy lab/expected_policy.yaml

.PHONY: help install lab lab-stop demo-serve scan-audit scan-dev scan-ci baseline bench templates test lint cover

help:            ## list tasks
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

# first interpreter >= 3.10 on PATH (macOS ships 3.9 as python3)
BOOT_PY ?= $(shell for p in python3.13 python3.12 python3.11 python3.10 python3; do \
	command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null \
	&& { echo $$p; break; }; done)

install:         ## create .venv and install rlsentry + dev tools (needs Python >= 3.10)
	@test -n "$(BOOT_PY)" || { echo "Python >= 3.10 not found. macOS: brew install python@3.12"; exit 1; }
	$(BOOT_PY) -m venv .venv && .venv/bin/pip install -q --upgrade pip && .venv/bin/pip install -q -e ".[dev]"

lab:             ## start local Supabase, load the 14 scenarios, write lab/lab.env, build demo apps
	cd lab && supabase start -x $(EXCLUDE)
	cd lab && supabase db reset
	cp lab/lab.env.example lab/lab.env
	cd lab && supabase status -o env | grep -E '^(ANON_KEY|DB_URL|API_URL)=' \
	  | sed -e 's/^ANON_KEY=/RLSENTRY_ANON_KEY=/' -e 's/^DB_URL=/RLSENTRY_DB_URL=/' -e 's/^API_URL=/RLSENTRY_API_URL=/' >> lab.env
	$(PY) lab/lab_users.py
	$(PY) lab/demo-app/build.py

lab-stop:        ## stop the local Supabase
	cd lab && supabase stop

demo-serve:      ## serve the vulnerable demo app on :5173 (safe one on :5174)
	$(PY) -m http.server 5173 --bind 127.0.0.1 -d lab/demo-app/dist-vuln & \
	$(PY) -m http.server 5174 --bind 127.0.0.1 -d lab/demo-app/dist-safe

scan-audit:      ## read-only external scan of the demo app (needs demo-serve)
	$(RLS) scan http://127.0.0.1:5173/ --profile audit --env-file lab/lab.env --policy lab/expected_policy.yaml --out out/audit

scan-dev:        ## full local scan with write probes and splinter
	$(RLS) scan --profile dev $(LAB_ARGS) --out out/dev

scan-ci:         ## CI gate: fail only on findings not in the baseline
	$(RLS) scan --profile ci $(LAB_ARGS) --out out/ci --fail-on medium --baseline .rlsentry-baseline.json

baseline:        ## accept the current findings as the CI baseline
	$(RLS) scan --profile dev $(LAB_ARGS) --out out/baseline -q --format json
	cp out/baseline/findings.json .rlsentry-baseline.json

bench:           ## benchmark on a freshly reset lab -> bench/results/RESULTS.md
	$(PY) bench/run.py --reset

templates:       ## external validation on Supabase's official example apps
	$(PY) bench/templates.py

test:            ## unit tests (+ `pytest -m lab` for end-to-end)
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check .

cover:           ## all tests (needs the lab) with a coverage report
	$(PY) -m pytest -q -m "lab or not lab" --cov=rlsentry --cov-report=term-missing
