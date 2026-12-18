"""CLI behaviour without a live Supabase: run_scan is replaced by a fixed result."""
import json
from pathlib import Path

import jsonschema
import pytest

from rlsentry import cli
from rlsentry.findings import build_findings
from rlsentry.models import Observation, Outcome, ScanResult

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schema" / "finding.schema.json").read_text())


@pytest.fixture
def fake_scan(monkeypatch, jwt):
    leaked = jwt({"role": "service_role"})

    def run(profile="ci"):
        obs = [Observation("orders", "auth.select_others", Outcome.ALLOWED, True, "user A reads 3 rows of others",
                           {"as": "user_a", "method": "HEAD", "path": "/rest/v1/orders", "count": 3}),
               Observation("notes", "anon.select", Outcome.ALLOWED, True, f"anon reads rows; key {leaked}",
                           {"as": "anon", "method": "HEAD", "path": "/rest/v1/notes", "count": 5}),
               Observation("notes", "anon.insert", Outcome.DENIED, False, "denied", {"status": 401})]
        r = ScanResult(target="http://127.0.0.1:54321", profile=profile, started_at="now", duration_s=0.5,
                       observations=obs, stats={"http": {"requests": 3, "data_write_requests": 0}},
                       notes=[f"bundle contained {leaked}"])
        r.findings, r.lint_only = build_findings(r.target, obs, {}, [])
        return r

    monkeypatch.setattr(cli, "run_scan", lambda cfg: run(cfg.profile))
    return leaked


def scan(tmp_path, *extra):
    return cli.main(["scan", "--api-url", "http://127.0.0.1:54321", "--out", str(tmp_path), "-q", *extra])


def test_ci_fails_on_high_findings(fake_scan, tmp_path):
    assert scan(tmp_path, "--profile", "ci") == 1


def test_audit_never_fails_without_fail_on(fake_scan, tmp_path):
    assert scan(tmp_path, "--profile", "audit") == 0


def test_baseline_only_fails_on_new_findings(fake_scan, tmp_path):
    out1, out2 = tmp_path / "1", tmp_path / "2"
    assert scan(out1, "--profile", "ci") == 1
    assert scan(out2, "--profile", "ci", "--baseline", str(out1 / "findings.json")) == 0
    # drop one finding from the baseline: that one is new again
    b = json.loads((out1 / "findings.json").read_text())
    b["findings"] = [f for f in b["findings"] if f["object"] != "orders"]
    (out1 / "findings.json").write_text(json.dumps(b))
    assert scan(out2, "--profile", "ci", "--baseline", str(out1 / "findings.json")) == 1
    assert "🆕" in (out2 / "summary.md").read_text()


def test_missing_baseline_counts_everything_as_new(fake_scan, tmp_path, capsys):
    assert scan(tmp_path, "--profile", "ci", "--baseline", str(tmp_path / "nope.json")) == 1
    assert "not found" in capsys.readouterr().err


def test_every_output_file_is_masked(fake_scan, tmp_path):
    scan(tmp_path, "--profile", "audit")
    files = ["findings.json", "rlsentry.sarif", "report.html", "summary.md"]
    for name in files:
        text = (tmp_path / name).read_text()
        assert fake_scan not in text, f"token leaked into {name}"


def test_findings_json_matches_schema(fake_scan, tmp_path):
    scan(tmp_path, "--profile", "audit")
    jsonschema.validate(json.loads((tmp_path / "findings.json").read_text()), SCHEMA)


def test_secrets_are_never_taken_from_the_command_line():
    opts = {a.dest for s in cli.build_parser()._subparsers._group_actions[0].choices.values() for a in s._actions}
    assert not {"anon_key", "password", "service_key", "token"} & opts
