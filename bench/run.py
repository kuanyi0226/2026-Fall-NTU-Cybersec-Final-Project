"""Benchmark RLSentry on the local lab and write bench/results/RESULTS.md.

    make lab          # once: start Supabase, load scenarios, build demo apps
    make bench        # this script

Measures, against lab/ground_truth.yaml:
  * recall and false-positive rate, per profile (audit / dev)
  * per-scenario detection vs. splinter (Supabase Security Advisor)
  * audit mode never writes: Postgres write counters AND a checksum of every
    table before/after the scan
  * dev mode leaves no trace: same checksum after canary clean-up
  * time to scan 50 tables
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rlsentry.cli import load_env_file  # noqa: E402
from rlsentry.recon import run_recon  # noqa: E402
from rlsentry.safety import SafeClient, SafetyPolicy  # noqa: E402
from rlsentry.scan import Credentials, ScanConfig, run_scan  # noqa: E402

LAB = ROOT / "lab"
OUT = ROOT / "bench" / "results"
AUDIT_CHECKS = {"anon.select", "auth.select_others", "auth.select", "auth.select_cross_tenant",
                "rpc.anon", "rpc.auth_others", "recon.secret_key"}
VULN_PORT, SAFE_PORT = 5173, 5174


# ---------------------------------------------------------------- helpers
def env_config(profile: str, **kw) -> ScanConfig:
    e = os.environ
    return ScanConfig(
        profile=profile, api_url=e["RLSENTRY_API_URL"].strip('"'), anon_key=e["RLSENTRY_ANON_KEY"],
        policy_file=str(LAB / "expected_policy.yaml"),
        db_url=e["RLSENTRY_DB_URL"] if profile != "audit" else None,
        user_a=Credentials(e["RLSENTRY_USER_A_EMAIL"], e["RLSENTRY_USER_A_PASSWORD"]),
        user_b=Credentials(e["RLSENTRY_USER_B_EMAIL"], e["RLSENTRY_USER_B_PASSWORD"]), **kw)


def db_state(db_url: str) -> dict:
    """Write counters plus a content checksum of every public table."""
    with psycopg.connect(db_url, autocommit=True) as c:
        time.sleep(1.2)  # let backends flush their pending table statistics
        c.execute("select pg_stat_clear_snapshot()")
        ins, upd, dele = c.execute(
            "select coalesce(sum(n_tup_ins),0), coalesce(sum(n_tup_upd),0), coalesce(sum(n_tup_del),0) "
            "from pg_stat_user_tables where schemaname='public'").fetchone()
        tables = [r[0] for r in c.execute(
            "select tablename from pg_tables where schemaname='public' order by 1").fetchall()]
        sums = {}
        for t in tables:
            q = f'select count(*), md5(coalesce(string_agg(x::text, \'|\' order by x::text), \'\')) from public."{t}" x'
            n, h = c.execute(q).fetchone()
            sums[t] = (n, h)
        auth_users = c.execute("select md5(string_agg(raw_user_meta_data::text, '|' order by id)) "
                               "from auth.users").fetchone()[0]
    return {"writes": {"insert": int(ins), "update": int(upd), "delete": int(dele)},
            "tables": sums, "user_metadata": auth_users}


def diff_state(a: dict, b: dict) -> dict:
    changed = [t for t in a["tables"] if a["tables"][t] != b["tables"].get(t)]
    return {
        "insert": b["writes"]["insert"] - a["writes"]["insert"],
        "update": b["writes"]["update"] - a["writes"]["update"],
        "delete": b["writes"]["delete"] - a["writes"]["delete"],
        "tables_changed": changed,
        "user_metadata_changed": a["user_metadata"] != b["user_metadata"],
    }


@contextlib.contextmanager
def static_servers():
    procs = [subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1",
                               "-d", str(LAB / "demo-app" / f"dist-{name}")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for name, port in (("vuln", VULN_PORT), ("safe", SAFE_PORT))]
    time.sleep(1.0)
    try:
        yield
    finally:
        for p in procs:
            p.terminate()


def score(result, gt_cells: set[str], profile: str, extra_controls: dict[str, bool]) -> dict:
    observable = {c for c in gt_cells if c.split(":", 1)[1] in AUDIT_CHECKS} if profile == "audit" else set(gt_cells)
    tested = {o.cell for o in result.observations if o.outcome.value not in ("skipped", "error")}
    flagged = {o.cell for o in result.observations if o.violation}
    for cell, violated in extra_controls.items():
        tested.add(cell)
        if violated:
            flagged.add(cell)
    tp = observable & flagged
    fn = observable - flagged
    fp = flagged - gt_cells
    controls = tested - gt_cells
    return {
        "ground_truth_cells": len(observable), "detected": len(tp), "missed": sorted(fn),
        "false_positives": sorted(fp), "control_cells_tested": len(controls),
        "recall": round(len(tp) / len(observable), 4) if observable else None,
        "fpr": round(len(fp) / len(controls), 4) if controls else None,
        "skipped_or_error": sorted({o.cell for o in result.observations
                                    if o.outcome.value in ("skipped", "error")}),
    }


# ---------------------------------------------------------------- perf
PERF_SQL = """
do $$
declare i int; t text;
begin
  for i in 1..50 loop
    t := format('perf_%s', lpad(i::text, 3, '0'));
    execute format('create table public.%I (id uuid primary key default gen_random_uuid(),
      user_id uuid not null references auth.users(id) on delete cascade, title text not null default '''')', t);
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy own_all on public.%I for all to authenticated
      using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id)', t);
    execute format('insert into public.%I (user_id, title) select id, ''row'' from auth.users', t);
  end loop;
end $$;
notify pgrst, 'reload schema';
"""
PERF_DROP = """
do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname='public' and tablename like 'perf\\_%' loop
    execute format('drop table public.%I', r.tablename);
  end loop; end $$;
notify pgrst, 'reload schema';
"""


def perf(db_url: str) -> dict:
    with psycopg.connect(db_url, autocommit=True) as c:
        c.execute(PERF_DROP)
        c.execute(PERF_SQL)
    time.sleep(3)
    out = {}
    try:
        for profile in ("audit", "dev"):
            cfg = env_config(profile, include=r"^perf_", splinter=False)
            t0 = time.monotonic()
            r = run_scan(cfg)
            out[profile] = {"seconds": round(time.monotonic() - t0, 2), "tables": len({o.object for o in r.observations}),
                            "requests": r.stats["http"]["requests"], "findings": len(r.findings)}
    finally:
        with psycopg.connect(db_url, autocommit=True) as c:
            c.execute(PERF_DROP)
        time.sleep(2)
    return out


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env-file", default=str(LAB / "lab.env"))
    ap.add_argument("--reset", action="store_true", help="supabase db reset before measuring")
    ap.add_argument("--no-perf", action="store_true")
    args = ap.parse_args()
    load_env_file(args.env_file)
    db_url = os.environ["RLSENTRY_DB_URL"]
    if args.reset:
        subprocess.run(["supabase", "db", "reset"], cwd=LAB, check=True, capture_output=True)
        subprocess.run([sys.executable, str(LAB / "lab_users.py")], check=True, capture_output=True)
        time.sleep(3)

    gt = yaml.safe_load((LAB / "ground_truth.yaml").read_text(encoding="utf-8"))
    gt_cells = {c for s in gt["scenarios"] for c in s["cells"]}
    OUT.mkdir(parents=True, exist_ok=True)
    report: dict = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "profiles": {}}

    with static_servers():
        # control: the safe bundle must not be reported
        rc = SafeClient(SafetyPolicy(read_only=True))
        safe_recon = run_recon(rc, f"http://127.0.0.1:{SAFE_PORT}/")
        rc.close()
        extra = {"bundle_safe:recon.secret_key": bool(safe_recon.secret_keys)}

        results = {}
        for profile in ("audit", "dev"):
            before = db_state(db_url)
            cfg = env_config(profile)
            cfg.app_url = f"http://127.0.0.1:{VULN_PORT}/"
            res = run_scan(cfg)
            after = db_state(db_url)
            results[profile] = res
            (OUT / f"findings-{profile}.json").write_text(
                json.dumps(res.to_dict(), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            report["profiles"][profile] = {
                "score": score(res, gt_cells, profile, extra),
                "duration_s": round(res.duration_s, 2),
                "http": res.stats["http"],
                "db_diff": diff_state(before, after),
                "summary": res.summary(),
            }

    # per-scenario view, from the dev run (it has splinter)
    dev = results["dev"]
    flagged = {o.cell for o in dev.observations if o.violation}
    lint_objs: dict[str, list[str]] = {}
    for li in dev.lints:
        lint_objs.setdefault(li.object, []).append(li.name)
    audit_flagged = {o.cell for o in results["audit"].observations if o.violation}
    rows = []
    for s in gt["scenarios"]:
        cells = set(s["cells"])
        vuln_objs = [o for o in s["vulnerable"] if not o.startswith("bundle")]
        sp = sorted({n for o in vuln_objs for n in lint_objs.get(o, [])})
        rows.append({"id": s["id"], "title": s["title"], "rlsentry_dev": bool(cells & flagged),
                     "rlsentry_audit": bool(cells & audit_flagged),
                     "audit_observable": any(c.split(":", 1)[1] in AUDIT_CHECKS for c in cells),
                     "splinter": sp, "probe_only": bool(cells & flagged) and not sp})
    controls = []
    all_controls = [(s["id"] + "-safe", "安全對照組：" + s["title"], s["control"]) for s in gt["scenarios"]] + \
                   [(c["id"], c["title"], c["objects"]) for c in gt["controls_only"]]
    for cid, title, objs in all_controls:
        rl = sorted({o.cell for o in dev.observations if o.violation and o.object in objs})
        sp = sorted({n for o in objs for n in lint_objs.get(o, [])})
        controls.append({"id": cid, "title": title, "objects": objs, "rlsentry_flags": rl, "splinter": sp})
    report["scenarios"] = rows
    report["controls"] = controls
    if not args.no_perf:
        report["perf_50_tables"] = perf(db_url)

    (OUT / "results.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (OUT / "RESULTS.md").write_text(render_md(report), encoding="utf-8")
    print(render_md(report))
    return 0


def pct(x) -> str:
    return "—" if x is None else f"{x * 100:.1f}%"


def render_md(r: dict) -> str:
    L = [f"# RLSentry benchmark results\n\nGenerated {r['generated_at']} on the local lab "
         "(`lab/`, 13 vulnerable scenarios + 18 control objects).\n",
         "## Detection\n",
         "| Profile | Ground-truth cells | Detected | Recall | Control cells | False positives | FPR | Time |",
         "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for p, d in r["profiles"].items():
        s = d["score"]
        L.append(f"| {p} | {s['ground_truth_cells']} | {s['detected']} | {pct(s['recall'])} | "
                 f"{s['control_cells_tested']} | {len(s['false_positives'])} | {pct(s['fpr'])} | {d['duration_s']} s |")
    for p, d in r["profiles"].items():
        if d["score"]["missed"]:
            L.append(f"\nMissed in {p}: " + ", ".join(f"`{c}`" for c in d["score"]["missed"]))
        if d["score"]["false_positives"]:
            L.append(f"\nFalse positives in {p}: " + ", ".join(f"`{c}`" for c in d["score"]["false_positives"]))
    L += ["\n## Scenario by scenario: RLSentry vs splinter (Supabase Security Advisor)\n",
          "| # | Scenario | RLSentry dev | RLSentry audit | splinter | Category |", "| --- | --- | --- | --- | --- | --- |"]
    for s in r["scenarios"]:
        audit = ("✓" if s["rlsentry_audit"] else "✗") if s["audit_observable"] else "n/a (needs writes)"
        cat = "probe-only" if s["probe_only"] else ("confirmed" if s["rlsentry_dev"] else "missed")
        L.append(f"| {s['id']} | {s['title']} | {'✓' if s['rlsentry_dev'] else '✗'} | {audit} | "
                 f"{', '.join(s['splinter']) or '—'} | {cat} |")
    L += ["\n## Controls (must stay silent)\n", "| # | Control | RLSentry | splinter |", "| --- | --- | --- | --- |"]
    for c in r["controls"]:
        L.append(f"| {c['id']} | {c['title']} | {', '.join(c['rlsentry_flags']) or 'silent ✓'} | "
                 f"{', '.join(c['splinter']) or '—'} |")
    L += ["\n## Safety\n", "| Profile | HTTP requests | Data write requests | Postgres rows ins/upd/del | "
          "Tables whose content changed | user_metadata changed |", "| --- | --- | --- | --- | --- | --- |"]
    for p, d in r["profiles"].items():
        dd = d["db_diff"]
        L.append(f"| {p} | {d['http']['requests']} | {d['http']['data_write_requests']} | "
                 f"{dd['insert']}/{dd['update']}/{dd['delete']} | {len(dd['tables_changed'])} | "
                 f"{'yes' if dd['user_metadata_changed'] else 'no'} |")
    L.append("\nAudit must show 0 everywhere. Dev deliberately writes canary rows and then removes them, "
             "so its row counters move but no table's content may change.")
    if "perf_50_tables" in r:
        L += ["\n## Speed: 50 tables\n", "| Profile | Seconds | HTTP requests |", "| --- | --- | --- |"]
        for p, d in r["perf_50_tables"].items():
            L.append(f"| {p} | {d['seconds']} | {d['requests']} |")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
