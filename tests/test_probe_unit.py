from rlsentry.probe import parse_count, privileged_value


def test_parse_count():
    assert parse_count("0-4/5") == 5
    assert parse_count("*/0") == 0
    assert parse_count("0-4/*") is None
    assert parse_count(None) is None


def test_privileged_value():
    assert privileged_value("boolean") is True
    assert privileged_value("text") == "admin"


def test_arg_names_from_signature():
    from rlsentry.probe import _arg_names
    assert _arg_names("target uuid, amount integer") == ["target", "amount"]
    assert _arg_names("") == []
    assert _arg_names("IN email text") == ["email"]
    assert _arg_names("integer") == ["arg1"]


def _prober_answering(body):
    """A Prober whose HTTP client answers every request with `body` as JSON."""
    import json

    import httpx

    from rlsentry.identities import Identity
    from rlsentry.probe import Prober
    from rlsentry.safety import SafeClient, SafetyPolicy
    c = SafeClient(SafetyPolicy(read_only=True, allowed_hosts=set(), rate_per_sec=0))
    raw = json.dumps(body).encode()
    c._client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=raw)))
    p = Prober.__new__(Prober)
    p.client, p.key, p.api_url = c, "anon-key", "http://127.0.0.1:54321"
    return p, Identity("anon")


import pytest  # noqa: E402


@pytest.mark.parametrize("body,empty", [
    (None, True), (False, True), ("", True), ({}, True), ({"a": None, "b": False}, True),
    ({"success": False, "error": "Forbidden"}, True),   # a refusal written as data
    ({"error": "Not authenticated"}, True),
    (True, False), ("uuid-of-a-tenant", False), ({"cliente_id": "x", "master": False}, False),
    ([{"id": 1}], False),                                # a set: left to the row count
])
def test_scalar_is_empty(body, empty):
    p, anon = _prober_answering(body)
    assert p._scalar_is_empty(anon, "rpc/f") is empty


def test_canary_never_takes_a_privileged_role():
    from rlsentry.db import ColumnInfo, _safe_label
    col = ColumnInfo.__new__(ColumnInfo)
    col.enum_labels = ["admin", "moderator", "user"]
    assert _safe_label(col, "admin") == "user"
    assert _safe_label(col, "user") == "user"
    col.enum_labels = ["owner", "admin"]                 # nothing safer to pick
    assert _safe_label(col, "owner") == "owner"
