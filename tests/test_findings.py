import shlex

from rlsentry.findings import RULES, build_findings, fix_sql, qi, repro_curl
from rlsentry.models import LintItem, Observation, Outcome
from rlsentry.policy import ExpectedPolicy


def test_identifier_quoting_blocks_sql_injection():
    assert qi('x"; drop table users; --') == '"x""; drop table users; --"'
    pol = ExpectedPolicy().for_object('t"; drop', ["user_id"])
    assert 'drop table' not in fix_sql("auth.select_others", 'x"; drop table users; --', pol).split('"')[0]


def test_curl_is_shell_safe_and_has_no_secrets():
    ev = {"method": "POST", "path": "/rest/v1/notes", "as": "user_a",
          "body": {"title": "$(rm -rf ~)'; echo pwned"}}
    cmd = repro_curl("http://127.0.0.1:54321", ev)
    assert "$USER_A_TOKEN" in cmd and "eyJ" not in cmd
    body = cmd.split("-d ", 1)[1]
    assert shlex.split(body)[0] == '{"title": "$(rm -rf ~)\'; echo pwned"}'


def test_probe_only_vs_confirmed():
    obs = [Observation("a", "anon.select", Outcome.ALLOWED, True, evidence={"count": 3}),
           Observation("b", "anon.select", Outcome.ALLOWED, True, evidence={"count": 1}),
           Observation("c", "anon.select", Outcome.DENIED, False)]
    lints = [LintItem("rls_disabled_in_public", "ERROR", "b", "t", "d"),
             LintItem("rls_enabled_no_policy", "INFO", "z", "t", "d")]
    findings, lint_only = build_findings("http://x", obs, {}, lints)
    by = {f.object: f.source for f in findings}
    assert by == {"a": "probe-only", "b": "confirmed"}
    assert [x.object for x in lint_only] == ["z"]


def test_line_break_in_a_name_cannot_escape_the_sql_comment():
    evil = 'x"\ndrop table users; --\r\u2028\\'
    pol = ExpectedPolicy().for_object(evil, ["user_id"])
    benign = ExpectedPolicy().for_object("x", ["user_id"])
    for check in RULES:
        obj, ok = (f"rpc/{evil}", "rpc/x") if check.startswith("rpc.") else (evil, "x")
        got, want = fix_sql(check, obj, pol), fix_sql(check, ok, benign)
        assert len(got.splitlines()) == len(want.splitlines()), check
        assert not any(ln.lstrip().startswith("drop table") for ln in got.splitlines()), check
    assert qi("a\nb\\c") == 'U&"a\\+00000ab\\\\c"'
