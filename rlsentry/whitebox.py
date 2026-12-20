"""M4 Whitebox: run splinter (the linter behind Supabase Security Advisor)
and cross-reference it with what the probes proved.

Each finding is labelled
* confirmed   - splinter warned about this object AND a probe proved access;
* probe-only  - only the dynamic probe found it (splinter is silent);
and splinter security lints with no proven exposure are kept as lint-only.
"""

from __future__ import annotations

from importlib import resources

import psycopg
from psycopg.rows import dict_row

from .models import LintItem

SECURITY_CATEGORY = "SECURITY"
# Lints that fire for every table a role can see, whatever its policies say.
# They are not a warning about this object's access rules, so they neither
# confirm a finding nor count as a separate lint-only warning.
GENERIC_LINTS = {"pg_graphql_anon_table_exposed", "pg_graphql_authenticated_table_exposed"}


def splinter_sql() -> str:
    return resources.files("rlsentry.data").joinpath("splinter.sql").read_text(encoding="utf-8")


def run_splinter(db_url: str, schema: str = "public") -> list[LintItem]:
    out: list[LintItem] = []
    with psycopg.connect(db_url, row_factory=dict_row) as conn, conn.cursor() as cur:
        cur.execute(splinter_sql())
        rows = []
        while True:
            if cur.description and any(c.name == "cache_key" for c in cur.description):
                rows = cur.fetchall()
            if not cur.nextset():
                break
        conn.rollback()
    for r in rows:
        meta = r.get("metadata") or {}
        if SECURITY_CATEGORY not in (r.get("categories") or []) or r["name"] in GENERIC_LINTS:
            continue
        if meta.get("schema") not in (schema, None):
            continue
        name = meta.get("name") or ""
        is_fn = meta.get("type") == "function" or "arguments" in meta or "function" in r["name"]
        obj = f"rpc/{name}" if is_fn else name
        out.append(LintItem(name=r["name"], level=r["level"], object=obj, title=r["title"], detail=r["detail"]))
    return out
