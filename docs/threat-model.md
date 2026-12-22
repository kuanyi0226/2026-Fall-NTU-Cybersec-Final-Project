# Threat model: RLSentry itself

A security tool that is careless with its targets or its users is a liability.
This page lists what could go wrong **because of RLSentry**, and the control
for each. Every control has a test or a benchmark measurement behind it.

## Assets

| Asset | Where it lives |
| --- | --- |
| Data in the scanned database | the target |
| anon key, test-user passwords | environment / `--env-file` (never argv) |
| DB URL | environment / `--env-file` (recommended); `--db-url` exists for local databases |
| Leaked privileged keys RLSentry discovers | in memory, masked in all output |
| The person viewing the report | their browser |
| CI pipelines that run RLSentry | GitHub Actions runner |

## Threats and controls (STRIDE)

| # | Threat | Category | Control | Verified by |
| --- | --- | --- | --- | --- |
| T1 | Audit scan modifies production data | Tampering | `SafeClient` blocks every method but GET/HEAD/OPTIONS before sending (sole exception: POST `/auth/v1/token` to sign in the test users); audit never opens a DB connection | `tests/test_safety.py`; benchmark: 0 data-write requests, Postgres counters 0/0/0, 0 tables changed |
| T2 | Dev scan leaves junk or destroys real rows | Tampering | writes only hit canary rows RLSentry inserted itself; PK collisions with real rows → probe skipped; every test row is registered for cleanup before it is sent; cleanup in `finally`; protected-column (the test user's own row) and user_metadata probes restore the original value in `finally` | `tests/test_probe_unit.py`; e2e `test_dev_leaves_no_trace...`; benchmark: checksum of every public table before = after |
| T3 | Function probe has lasting side effects | Tampering | function calls run as `anon` inside a transaction that is always rolled back, with `statement_timeout` 3 s and `lock_timeout` 1 s; trigger / variadic / extension functions are not called | e2e test: wallet checksum unchanged after `v19_grant_credits` was called |
| T4 | Scanning a host the user is not authorised to test | Elevation / legal | host gate for HTTP and for the Postgres connection: only localhost unless `--allow-host` names it; rate limit (10 req/s remote) | `tests/test_safety.py` |
| T5 | Secrets leak through the report, logs or CI | Information disclosure | keys and passwords only from env; `mask_text` on every output file and console note; repro `curl` uses `$SUPABASE_ANON_KEY` / `$USER_A_TOKEN`; table reads use `HEAD` + `count=exact`, so no rows are downloaded (exceptions: the test user's own tenant ids, and an emptiness check on scalar function results, neither of which stores the value); values copied from existing rows to build a canary are redacted from the evidence | `tests/test_cli.py::test_every_output_file_is_masked`, `test_secrets_are_never_taken_from_the_command_line` |
| T6 | A malicious target injects script into the HTML report (stored XSS against the auditor) | Tampering / elevation | Jinja2 autoescape; CSP `default-src 'none'` (no script can run even if escaping failed); no external resources | `tests/test_report.py` |
| T7 | A malicious target injects SQL into the suggested fix, or shell into the repro command | Tampering | identifiers go through `qi()` (double-quote escaping; control characters become `U&"\+00000a"` escapes, so a name cannot break out of a `--` comment); curl arguments through `shlex.quote`; DB calls use `psycopg.sql.Identifier` and bound parameters | `tests/test_findings.py` |
| T8 | Markdown/PR-comment injection via object names | Tampering | `|`, `` ` ``, `<`, `>`, newlines escaped in `summary.md` | `tests/test_markdown.py` |
| T9 | Script injection in the GitHub Action through inputs | Elevation | inputs are passed to the shell as environment variables, never interpolated into `run:` | review of `action.yml` |
| T10 | Secrets committed to this repo | Information disclosure | lab keys are generated at build time from `supabase status`; `lab.env`, `out/`, `dist-*` git-ignored; gitleaks in CI | `.github/workflows/ci.yml` |
| T11 | The vendored splinter SQL changes the DB | Tampering | run in a transaction that is rolled back; read-only catalog queries | `rlsentry/whitebox.py` |
| T12 | Denial of service against the target | Denial of service | rate limiter; HEAD-only reads; one request per check | `--rate`, request counts in every report |

## Out of scope / residual risk

- A function that reaches **outside** Postgres (for example `dblink` or an HTTP
  extension that sends immediately) is not undone by the rollback. RLSentry
  only calls functions in `dev`/`ci`, which are meant for local or staging
  databases; do not point `RLSENTRY_DB_URL` at production.
- Sequences advanced by a rolled-back call stay advanced (harmless gaps in IDs).
- RLSentry trusts the expected-policy file. A wrong policy hides real holes.
