"""Command line interface.

    rlsentry scan --profile audit https://my-app.example
    rlsentry scan --profile dev --api-url http://127.0.0.1:54321 --env-file .env
    rlsentry scan --profile ci  ... --fail-on high --baseline .rlsentry-baseline.json

Keys and passwords are read from the environment (or --env-file), never from
flags: RLSENTRY_ANON_KEY, RLSENTRY_USER_{A,B}_{EMAIL,PASSWORD}. The database URL
is best given the same way (RLSENTRY_DB_URL); --db-url is for local databases.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .models import Severity
from .report import render_html, render_markdown, render_sarif
from .safety import SafetyError, mask_text
from .scan import PROFILES, Credentials, ScanConfig, ScanError, run_scan

SEV_ORDER = [s.value for s in sorted(Severity, key=lambda s: -s.rank)]


def load_env_file(path: str) -> None:
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _creds(prefix: str) -> Credentials | None:
    email, pw = os.environ.get(f"{prefix}_EMAIL"), os.environ.get(f"{prefix}_PASSWORD")
    return Credentials(email, pw) if email and pw else None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rlsentry", description="Dynamic authorization testing for Supabase RLS.")
    p.add_argument("--version", action="version", version=f"rlsentry {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a Supabase app or API")
    s.add_argument("app_url", nargs="?", help="deployed front-end URL (enables bundle recon)")
    s.add_argument("--profile", choices=PROFILES, default="audit",
                   help="audit: read-only external check; dev: full local test; ci: dev + exit code")
    s.add_argument("--api-url", help="Supabase API URL (found from the bundle if omitted)")
    s.add_argument("--policy", help="expected policy YAML (default: conservative built-in)")
    s.add_argument("--db-url", help="Postgres URL for dev/ci (or env RLSENTRY_DB_URL)")
    s.add_argument("--env-file", help="read RLSENTRY_* variables from this file")
    s.add_argument("--allow-host", action="append", default=[],
                   help="confirm you are authorized to test this non-local host, API or database (repeatable)")
    s.add_argument("--include", help="only objects matching this regex")
    s.add_argument("--exclude", help="skip objects matching this regex")
    s.add_argument("--rate", type=float, help="max requests per second")
    s.add_argument("--out", default="rlsentry-out", help="output directory")
    s.add_argument("--format", default="html,json,sarif,md", help="comma list of html,json,sarif,md")
    s.add_argument("--fail-on", choices=SEV_ORDER, help="exit 1 if a finding is at least this severe "
                   "(default for ci: high)")
    s.add_argument("--baseline", help="ci: ignore findings already present in this findings.json")
    s.add_argument("--no-splinter", action="store_true", help="skip the whitebox splinter stage")
    s.add_argument("-q", "--quiet", action="store_true")
    return p


def print_summary(res, out_files: list[str]) -> None:
    s = res.summary()
    print(f"\nRLSentry · profile={res.profile} · {res.duration_s:.1f}s · {s['checks_run']} checks "
          f"on {s['objects_tested']} objects")
    sev = s["by_severity"]
    cmp = (f"probe-only {s['probe_only']} · confirmed {s['confirmed']} · lint-only {s['lint_only']}"
           if res.stats.get("whitebox") == "splinter" else "splinter comparison: not run (no database access)")
    print(f"findings: {s['findings']}  (critical {sev['critical']}, high {sev['high']}, "
          f"medium {sev['medium']})  {cmp}")
    for f in res.findings:
        print(f"  [{f.severity.value:8}] {f.rule_id:22} {f.object:28} {f.source}")
    http = res.stats.get("http", {})
    print(f"http requests: {http.get('requests', 0)} · data write requests: {http.get('data_write_requests', 0)}")
    for n in res.notes:
        print(f"note: {mask_text(n)}")
    for f in out_files:
        print(f"wrote {f}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.env_file:
        load_env_file(args.env_file)
    cfg = ScanConfig(
        profile=args.profile, app_url=args.app_url, api_url=args.api_url,
        anon_key=os.environ.get("RLSENTRY_ANON_KEY"), policy_file=args.policy,
        db_url=args.db_url or os.environ.get("RLSENTRY_DB_URL"),
        user_a=_creds("RLSENTRY_USER_A"), user_b=_creds("RLSENTRY_USER_B"),
        allowed_hosts={h.lower() for h in args.allow_host}, include=args.include, exclude=args.exclude,
        rate_per_sec=args.rate, splinter=not args.no_splinter)
    if cfg.profile == "audit":
        cfg.db_url = None  # audit never touches the database, even if a URL is configured
    try:
        res = run_scan(cfg)
    except (ScanError, SafetyError) as e:
        print(f"rlsentry: {mask_text(str(e))}", file=sys.stderr)
        return 2

    fail_on = args.fail_on or ("high" if cfg.profile == "ci" else None)
    known: set[str] | None = None
    if args.baseline:
        bp = Path(args.baseline)
        if bp.exists():
            known = {f["cell"] for f in json.loads(bp.read_text(encoding="utf-8"))["findings"]}
        else:
            print(f"rlsentry: baseline {bp} not found - every finding counts as new", file=sys.stderr)
            known = set()
    new_cells = {f.cell for f in res.findings if known is None or f.cell not in known}

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    formats = {f.strip() for f in args.format.split(",") if f.strip()}
    data = res.to_dict()
    renderers = {
        "json": ("findings.json", lambda: json.dumps(data, indent=2, ensure_ascii=False, default=str)),
        "sarif": ("rlsentry.sarif", lambda: json.dumps(render_sarif(res), indent=2, ensure_ascii=False)),
        "html": ("report.html", lambda: render_html(res)),
        "md": ("summary.md", lambda: render_markdown(res, new_cells if known is not None else None)),
    }
    for fmt, (fname, render) in renderers.items():
        if fmt in formats:
            (out / fname).write_text(mask_text(render()), encoding="utf-8")
            written.append(str(out / fname))
    if not args.quiet:
        print_summary(res, written)

    if fail_on:
        threshold = Severity(fail_on).rank
        failing = [f for f in res.findings if f.severity.rank >= threshold and f.cell in new_cells]
        if failing:
            print(f"\n✗ {len(failing)} finding(s) at or above '{fail_on}'"
                  f"{' not in baseline' if known is not None else ''}: failing.", file=sys.stderr)
            for f in failing:
                print(f"    {f.rule_id} @ {mask_text(f.object)}", file=sys.stderr)
            return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
