import re

from rlsentry.findings import build_findings
from rlsentry.models import Observation, Outcome, ScanResult
from rlsentry.report import render_markdown

EVIL = "x|y`<script>alert(1)</script>\nz"


def res(obs):
    r = ScanResult(target="http://127.0.0.1:54321", profile="ci", started_at="now", duration_s=1.0, observations=obs)
    r.findings, r.lint_only = build_findings(r.target, obs, {}, [])
    return r


def test_markdown_escapes_hostile_names():
    md = render_markdown(res([Observation(EVIL, "anon.select", Outcome.ALLOWED, True, evidence={})]))
    assert "<script>" not in md
    row = [ln for ln in md.splitlines() if "RLS-ANON-READ" in ln][0]
    assert row.endswith("probe-only |")  # the newline in the name did not split the row
    assert len(re.findall(r"(?<!\\)\|", row)) == 7  # the pipe in the name did not add a column


def test_markdown_clean_run():
    assert "no access-control findings" in render_markdown(res([]))
