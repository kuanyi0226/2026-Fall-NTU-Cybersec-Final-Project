"""External validation: scan Supabase's own example apps.

The lab in lab/ was written by us, so a perfect score there proves little on
its own. This script deploys three official example schemas from
github.com/supabase/supabase (pinned commit) into the local lab, one at a
time, and scans them with NO expected-policy file - the way an outside
auditor would meet a project. Findings are then judged by hand in
bench/results/TEMPLATES.md.

    make lab && python bench/templates.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psycopg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from rlsentry.cli import load_env_file  # noqa: E402
from rlsentry.scan import Credentials, ScanConfig, run_scan  # noqa: E402

COMMIT = "ac671e0049f7c58830ea71379733cf64b151bf9c"
RAW = f"https://raw.githubusercontent.com/supabase/supabase/{COMMIT}/examples"
LAB = ROOT / "lab"
OUT = ROOT / "bench" / "results"
A, B, C = ("a1111111-1111-4111-8111-111111111111", "b2222222-2222-4222-8222-222222222222",
           "c3333333-3333-4333-8333-333333333333")

TEMPLATES = {
    "todo-list": {
        "files": ["todo-list/nextjs-todo-list/supabase/migrations/20230712094349_init.sql"],
        "data": f"""insert into public.todos (user_id, task) values
            ('{A}','alice task 1'),('{A}','alice task 2'),('{B}','bob task 1'),('{B}','bob task 2'),('{C}','carol task');""",
        "include": r"^(todos)$",
    },
    "user-management": {
        "files": ["user-management/nextjs-user-management/supabase/migrations/20221017024722_init.sql"],
        "strip_from": "-- Set up Storage!",  # storage service is not started in the lab
        "data": f"""insert into public.profiles (id, username, full_name) values
            ('{A}','alice','Alice A'),('{B}','bobby','Bob B'),('{C}','carol','Carol C');""",
        "include": r"^(profiles|handle_new_user)$",
    },
    "slack-clone": {
        "files": ["slack-clone/nextjs-slack-clone/supabase/migrations/20240214102356_init.sql",
                  "slack-clone/nextjs-slack-clone/supabase/migrations/20240214114147_auth-hook.sql",
                  "slack-clone/nextjs-slack-clone/supabase/seed.sql"],
        "data": f"""insert into public.users (id, username) values ('{A}','alice'),('{B}','bob'),('{C}','carol');
            insert into public.messages (message, user_id, channel_id) values
              ('hi from alice','{A}',1),('hi from bob','{B}',1),('bob again','{B}',2);
            insert into public.user_roles (user_id, role) values ('{B}','moderator');""",
        "include": r"^(users|channels|messages|user_roles|role_permissions|authorize|create_user|handle_new_user|"
                   r"custom_access_token_hook)$",
    },
}


def fetch(path: str) -> str:
    r = httpx.get(f"{RAW}/{path}", timeout=30, follow_redirects=True)
    r.raise_for_status()
    return r.text


def reset_lab() -> None:
    subprocess.run(["supabase", "db", "reset"], cwd=LAB, check=True, capture_output=True)
    subprocess.run([sys.executable, str(LAB / "lab_users.py")], check=True, capture_output=True)
    time.sleep(3)


def deploy(db_url: str, spec: dict) -> None:
    with psycopg.connect(db_url, autocommit=True) as c:
        for f in spec["files"]:
            sql = fetch(f)
            if spec.get("strip_from") and spec["strip_from"] in sql:
                sql = sql[: sql.index(spec["strip_from"])]
            c.execute(sql)
        c.execute(spec["data"])
        c.execute("notify pgrst, 'reload schema'")
    time.sleep(3)


def cfg(profile: str, include: str) -> ScanConfig:
    e = os.environ
    return ScanConfig(profile=profile, api_url=e["RLSENTRY_API_URL"].strip('"'), anon_key=e["RLSENTRY_ANON_KEY"],
                      policy_file=None, db_url=e["RLSENTRY_DB_URL"] if profile != "audit" else None,
                      user_a=Credentials(e["RLSENTRY_USER_A_EMAIL"], e["RLSENTRY_USER_A_PASSWORD"]),
                      user_b=Credentials(e["RLSENTRY_USER_B_EMAIL"], e["RLSENTRY_USER_B_PASSWORD"]),
                      include=include)


def main() -> int:
    load_env_file(str(LAB / "lab.env"))
    db_url = os.environ["RLSENTRY_DB_URL"]
    OUT.mkdir(parents=True, exist_ok=True)
    summary = {"commit": COMMIT, "templates": {}}
    try:
        for name, spec in TEMPLATES.items():
            reset_lab()
            deploy(db_url, spec)
            entry = {}
            for profile in ("audit", "dev"):
                r = run_scan(cfg(profile, spec["include"]))
                entry[profile] = {
                    "findings": [{"rule": f.rule_id, "object": f.object, "check": f.check,
                                  "severity": f.severity.value, "source": f.source, "actual": f.actual}
                                 for f in r.findings],
                    "lint_only": [{"object": x.object, "lint": x.name} for x in r.lint_only],
                    "lints": [{"object": x.object, "lint": x.name} for x in r.lints],
                    "http": r.stats["http"], "duration_s": round(r.duration_s, 2), "notes": r.notes,
                }
                (OUT / f"template-{name}-{profile}.json").write_text(
                    json.dumps(r.to_dict(), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            summary["templates"][name] = entry
            print(f"== {name}")
            for p in ("audit", "dev"):
                print(f"  {p}: " + ", ".join(f"{f['rule']}@{f['object']}" for f in entry[p]["findings"]) or "none")
                print("     lint-only: " + ", ".join(f"{x['lint']}@{x['object']}" for x in entry[p]["lint_only"]))
    finally:
        reset_lab()  # always put the benchmark lab back
    (OUT / "templates.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if not re.fullmatch(r"[0-9a-f]{40}", COMMIT):
        raise SystemExit("pin COMMIT to a full SHA")
    raise SystemExit(main())
