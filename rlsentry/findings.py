"""Turn violating observations into findings: rule, severity, repro, fix."""

from __future__ import annotations

import shlex
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlencode

from .models import Finding, LintItem, Observation, Severity
from .policy import ObjectPolicy


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    title: str
    title_zh: str
    why: str


RULES: dict[str, Rule] = {
    "anon.select": Rule("RLS-ANON-READ", Severity.HIGH, "Anonymous users can read rows",
                        "未登入就能讀取資料",
                        "Anyone holding the public anon key (it ships in every front-end) can read this data."),
    "anon.insert": Rule("RLS-ANON-INSERT", Severity.CRITICAL, "Anonymous users can insert rows",
                        "未登入就能新增資料", "Anyone on the internet can write into this table."),
    "anon.update": Rule("RLS-ANON-UPDATE", Severity.CRITICAL, "Anonymous users can modify rows",
                        "未登入就能修改資料", "Anyone on the internet can tamper with existing rows."),
    "anon.delete": Rule("RLS-ANON-DELETE", Severity.CRITICAL, "Anonymous users can delete rows",
                        "未登入就能刪除資料", "Anyone on the internet can wipe this table."),
    "auth.select_others": Rule("RLS-BOLA-READ", Severity.HIGH, "Users can read other users' rows (BOLA)",
                               "可以讀到別人的資料（BOLA）",
                               "Any signed-in user can read rows that belong to someone else "
                               "(OWASP API1:2023 Broken Object Level Authorization)."),
    "auth.select": Rule("RLS-AUTH-READ", Severity.MEDIUM, "Signed-in users can read rows they should not",
                        "登入者可讀取不該讀的資料", "The expected policy grants no read access here."),
    "auth.select_cross_tenant": Rule("RLS-TENANT-READ", Severity.HIGH, "Users can read another tenant's rows",
                                     "可以讀到其他組織的資料", "Tenant isolation is broken."),
    "auth.insert_spoof": Rule("RLS-INSERT-SPOOF", Severity.HIGH, "Users can insert rows owned by someone else",
                              "可以冒用別人身分新增資料",
                              "The INSERT policy does not bind the owner column to auth.uid()."),
    "auth.insert": Rule("RLS-AUTH-INSERT", Severity.HIGH, "Signed-in users can insert where they should not",
                        "登入者可在不該新增的地方新增資料",
                        "The expected policy grants no insert here; for membership tables this lets "
                        "users add themselves to any tenant."),
    "auth.update_others": Rule("RLS-BOLA-UPDATE", Severity.HIGH, "Users can modify other users' rows",
                               "可以修改別人的資料", "The UPDATE policy's USING clause is not owner-scoped."),
    "auth.update_owner_change": Rule("RLS-OWNER-TRANSFER", Severity.MEDIUM,
                                     "Users can reassign their rows to other users",
                                     "可以把資料轉移到別人名下",
                                     "The UPDATE policy's WITH CHECK clause does not keep the owner column "
                                     "bound to auth.uid(), so rows can be planted in other accounts."),
    "auth.delete_others": Rule("RLS-BOLA-DELETE", Severity.HIGH, "Users can delete other users' rows",
                               "可以刪除別人的資料", "The DELETE policy is not owner-scoped."),
    "auth.update": Rule("RLS-AUTH-UPDATE", Severity.MEDIUM, "Signed-in users can modify shared rows",
                        "登入者可修改共用資料", "The expected policy grants no update here."),
    "auth.delete": Rule("RLS-AUTH-DELETE", Severity.MEDIUM, "Signed-in users can delete shared rows",
                        "登入者可刪除共用資料", "The expected policy grants no delete here."),
    "auth.update_protected": Rule("RLS-PRIVESC-COLUMN", Severity.CRITICAL,
                                  "Users can change a protected column on their own row",
                                  "使用者可以自己修改權限欄位（提權）",
                                  "RLS is row-level: it cannot stop a user from changing a sensitive column "
                                  "(such as is_admin) on a row they own. Column privileges are needed."),
    "auth.metadata_escalation": Rule("RLS-PRIVESC-METADATA", Severity.CRITICAL,
                                     "Editing your own user_metadata unlocks other users' data",
                                     "改自己的 user_metadata 就能提權",
                                     "The policy trusts auth.jwt()->'user_metadata', which every user can set "
                                     "for themselves with supabase.auth.updateUser()."),
    "auth.tenant_escape": Rule("RLS-TENANT-ESCAPE", Severity.CRITICAL,
                               "Users can join a foreign tenant and read its data",
                               "可以自己加入別的組織並讀取其資料",
                               "Membership rows can be self-inserted, and tenant policies trust membership."),
    "rpc.anon": Rule("RPC-ANON-DATA", Severity.HIGH, "A database function returns data to anonymous users",
                     "未登入就能透過函式拿到資料",
                     "A SECURITY DEFINER function runs as its owner and ignores RLS."),
    "rpc.auth_others": Rule("RPC-BOLA", Severity.HIGH, "A database function returns other users' rows",
                            "函式會回傳別人的資料", "A SECURITY DEFINER function runs as its owner and ignores RLS."),
    "rpc.anon_side_effect": Rule("RPC-ANON-WRITE", Severity.CRITICAL,
                                 "Anonymous users can make a database function write data",
                                 "未登入就能呼叫函式改動資料庫",
                                 "The function is executable by anon and changed rows when called with "
                                 "harmless arguments (the call was rolled back)."),
    "recon.secret_key": Rule("KEY-SECRET-IN-BUNDLE", Severity.CRITICAL,
                             "A service_role / secret key is shipped to the browser",
                             "service_role 萬能金鑰被打包進前端",
                             "This key bypasses Row-Level Security entirely. Anyone who opens DevTools owns "
                             "the database."),
}


def qi(name: str) -> str:
    """Quote a SQL identifier taken from the target (never trust object names).

    The result never spans lines: the suggested fixes also put names inside
    `--` comments, where a line break in a name would end the comment and turn
    the rest of it into live SQL. Such names use Postgres' U&"..." escapes."""
    quoted = name.replace('"', '""')
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in name):
        quoted = "".join(f"\\+{ord(c):06x}" if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c
                         for c in quoted.replace("\\", "\\\\"))
        return f'U&"{quoted}"'
    return f'"{quoted}"'


def fix_sql(check: str, obj: str, pol: ObjectPolicy | None) -> str:
    t = f"public.{qi(obj)}"
    owner = qi(pol.owner_column) if pol and pol.owner_column else '"user_id"'
    own = f"(select auth.uid()) = {owner}"
    base = obj.replace('"', "")
    if check.startswith("anon."):
        return (f"alter table {t} enable row level security;\n"
                f"-- remove every policy that grants this to anon / public, e.g.\n"
                f"-- drop policy \"<name>\" on {t};\n"
                f"revoke {check.split('.')[1]} on {t} from anon;")
    if check == "auth.select_others":
        return (f"-- replace the permissive SELECT policy with an owner check\n"
                f"create policy {qi(base + '_select_own')} on {t}\n  for select to authenticated using ({own});")
    if check in ("auth.select", "auth.select_cross_tenant"):
        return f"-- restrict the SELECT policy on {t} to the rows this user is entitled to"
    if check == "auth.insert_spoof":
        return (f"create policy {qi(base + '_insert_own')} on {t}\n"
                f"  for insert to authenticated with check ({own});")
    if check in ("auth.update_others", "auth.update_owner_change"):
        return (f"create policy {qi(base + '_update_own')} on {t}\n"
                f"  for update to authenticated using ({own}) with check ({own});")
    if check == "auth.delete_others":
        return f"create policy {qi(base + '_delete_own')} on {t}\n  for delete to authenticated using ({own});"
    if check == "auth.insert":
        return (f"-- users must not insert here directly; drop the INSERT policy and grant\n"
                f"-- membership through a SECURITY DEFINER invite function that checks the inviter\n"
                f"drop policy \"<insert policy name>\" on {t};")
    if check in ("auth.update", "auth.delete"):
        return f"revoke {check.split('.')[1]} on {t} from authenticated;"
    if check == "auth.update_protected":
        cols = [c for c in (pol.protected_columns if pol else [])]
        col_list = ", ".join(qi(c) for c in cols) or '"is_admin"'
        return (f"-- RLS cannot protect single columns: use column privileges\n"
                f"revoke update on {t} from anon, authenticated;\n"
                f"grant update (<every column except {col_list}>) on {t} to authenticated;")
    if check == "auth.metadata_escalation":
        return ("-- user_metadata is writable by the user. Store roles in app_metadata\n"
                "-- (only the service role can change it) and check that instead:\n"
                "--   (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'")
    if check == "auth.tenant_escape":
        return "-- fix the membership table's INSERT policy (see RLS-AUTH-INSERT); tenant policies trust it"
    if check.startswith("rpc."):
        fn = f"public.{qi(obj.split('/', 1)[1])}"
        if check == "rpc.anon_side_effect":
            return (f"-- anonymous callers must not reach this function at all\n"
                    f"revoke execute on function {fn} from anon, public;\n"
                    f"-- and inside it, check who is calling before writing anything, e.g.\n"
                    f"--   if (select auth.uid()) is null then raise exception 'not allowed'; end if;")
        return (f"alter function {fn} security invoker;\n"
                f"-- or, if it must stay SECURITY DEFINER:\n"
                f"revoke execute on function {fn} from anon, authenticated, public;")
    if check == "recon.secret_key":
        return ("-- not a SQL problem: rotate the leaked key NOW (Dashboard > Settings > API keys),\n"
                "-- then make sure only the anon / publishable key is used in front-end code.")
    return ""


def repro_curl(api_url: str, ev: dict) -> str:
    method = ev.get("method", "GET")
    path = ev.get("path", "")
    if not path:
        return ""
    url = f"{api_url}{path}"
    if ev.get("query"):
        url += "?" + urlencode(ev["query"], safe=",().")
    who = ev.get("as", "anon")
    token = {"anon": "$SUPABASE_ANON_KEY", "user_a": "$USER_A_TOKEN", "user_b": "$USER_B_TOKEN"}.get(who, "$TOKEN")
    parts = ["curl", "-sS"]
    parts += ["-I"] if method == "HEAD" else ["-X", method]
    cmd = " ".join(parts) + " " + shlex.quote(url)
    cmd += ' \\\n  -H "apikey: $SUPABASE_ANON_KEY" -H "Authorization: Bearer ' + token + '"'
    if method == "HEAD":
        cmd += " -H 'Prefer: count=exact'"
    if ev.get("body") is not None:
        import json
        cmd += " \\\n  -H 'Content-Type: application/json' -d " + shlex.quote(json.dumps(ev["body"]))
    return cmd


def build_findings(api_url: str, observations: list[Observation], policies: dict[str, ObjectPolicy],
                   lints: list[LintItem], whitebox_ran: bool = True) -> tuple[list[Finding], list[LintItem]]:
    lints_by_obj: dict[str, list[LintItem]] = {}
    for li in lints:
        lints_by_obj.setdefault(li.object, []).append(li)
    findings: list[Finding] = []
    for o in observations:
        if not o.violation:
            continue
        rule = RULES.get(o.check)
        if not rule:
            continue
        pol = policies.get(o.object)
        obj_lints = lints_by_obj.get(o.object, [])
        if o.check == "recon.secret_key":
            source = "recon"
        elif not whitebox_ran:
            source = "probe"  # splinter did not run (audit has no DB access): no comparison possible
        else:
            source = "confirmed" if obj_lints else "probe-only"
        n = o.evidence.get("count")
        actual = f"{n} rows visible" if isinstance(n, int) else o.outcome.value
        expected = ""
        if pol is not None:
            role = "anon" if o.check.startswith("anon.") else "authenticated"
            op = o.check.split(".")[1].split("_")[0]
            if op in ("select", "insert", "update", "delete"):
                expected = f"{role} {op}: {pol.describe(role, op)}"
        findings.append(Finding(
            rule_id=rule.rule_id, title=rule.title, object=o.object, check=o.check, severity=rule.severity,
            source=source, description=f"{rule.why} {o.detail}".strip(), evidence=o.evidence,
            repro_curl=repro_curl(api_url, o.evidence), fix_sql=fix_sql(o.check, o.object, pol),
            expected=expected, actual=actual, lints=[li.name for li in obj_lints]))
    findings.sort(key=lambda f: (-f.severity.rank, f.object, f.check))
    proven = {f.object for f in findings}
    lint_only = [li for li in lints if li.object not in proven]
    return findings, lint_only


def rule_zh(check: str) -> str:
    r = RULES.get(check)
    return r.title_zh if r else check
