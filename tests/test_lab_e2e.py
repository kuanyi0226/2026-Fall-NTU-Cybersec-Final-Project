"""End-to-end against the running lab: `make lab`, then `pytest -m lab`."""
import os
from pathlib import Path

import pytest

from rlsentry.cli import load_env_file
from rlsentry.scan import Credentials, ScanConfig, run_scan

LAB = Path(__file__).resolve().parents[1] / "lab"


def cfg(profile):
    load_env_file(str(LAB / "lab.env"))
    e = os.environ
    return ScanConfig(profile=profile, api_url=e["RLSENTRY_API_URL"].strip('"'), anon_key=e["RLSENTRY_ANON_KEY"],
                      policy_file=str(LAB / "expected_policy.yaml"),
                      db_url=e["RLSENTRY_DB_URL"] if profile != "audit" else None,
                      user_a=Credentials(e["RLSENTRY_USER_A_EMAIL"], e["RLSENTRY_USER_A_PASSWORD"]),
                      user_b=Credentials(e["RLSENTRY_USER_B_EMAIL"], e["RLSENTRY_USER_B_PASSWORD"]))


@pytest.mark.lab
@pytest.mark.parametrize("profile", ["audit", "dev", "ci"])
def test_profile_end_to_end(profile):
    r = run_scan(cfg(profile))
    objs = {f.object for f in r.findings}
    assert {"v01_notes", "v02_messages", "v03_orders"} <= objs
    assert not [o for o in objs if o.startswith(("s0", "s1", "c1", "x1"))], "control flagged"
    if profile == "audit":
        assert r.stats["http"]["data_write_requests"] == 0
    else:
        assert {"v11_profiles", "v07_invoices", "v08_org_docs"} <= objs


@pytest.mark.lab
def test_dev_leaves_no_trace_and_rolls_back_function_calls():
    import psycopg
    c = cfg("dev")
    q = ("select md5(string_agg(t::text, ',' order by t::text)) from public.v19_wallets t "
         "union all select count(*)::text from public.v01_notes")
    with psycopg.connect(c.db_url) as db:
        before = db.execute(q).fetchall()
    r = run_scan(c)
    with psycopg.connect(c.db_url) as db:
        after = db.execute(q).fetchall()
    assert before == after, "a dev scan changed table contents"
    hits = {f.cell for f in r.findings}
    assert "rpc/v19_grant_credits:rpc.anon_side_effect" in hits
    assert "rpc/s19_grant_credits:rpc.anon_side_effect" not in hits
