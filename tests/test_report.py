import json

from rlsentry.findings import build_findings
from rlsentry.models import Observation, Outcome, ScanResult
from rlsentry.report import render_html, render_sarif

EVIL = '<img src=x onerror=alert(1)>'


def result():
    obs = [Observation(EVIL, "anon.select", Outcome.ALLOWED, True, evidence={"count": 2, "path": f"/rest/v1/{EVIL}"})]
    r = ScanResult(target="http://127.0.0.1:54321", profile="audit", started_at="now", duration_s=1.0,
                   observations=obs, stats={"http": {"requests": 1, "data_write_requests": 0}})
    r.findings, r.lint_only = build_findings(r.target, obs, {}, [])
    return r


def test_html_escapes_hostile_object_names():
    html = render_html(result())
    assert EVIL not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "default-src 'none'" in html  # CSP: no scripts at all


def test_sarif_shape():
    s = render_sarif(result())
    assert s["version"] == "2.1.0"
    run = s["runs"][0]
    assert run["results"][0]["ruleId"] == "RLS-ANON-READ"
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"
    json.dumps(s)
