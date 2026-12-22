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


class _FakeDb:
    """Just enough of Database for one table, `t`."""
    last_row_copied = True

    def __init__(self):
        from rlsentry.db import ColumnInfo, TableInfo
        cols = {c: ColumnInfo(c, "text", True, False, None) for c in ("id", "user_id", "phone", "is_admin")}
        self.info = TableInfo("t", "table", True, cols, ["id"])
        self.is_admin, self.deleted = False, []

    def tables(self):
        return {"t": self.info}

    def first_owned_row(self, *_):
        return {"id": "1"}

    def get_value(self, *_):
        return self.is_admin

    def set_value(self, _t, _pk, _col, value):
        self.is_admin = value

    def synth_row(self, *_, **__):
        return {"id": "canary", "user_id": "a", "phone": "0912-345-678", "is_admin": None}

    def insert_canary(self, *_):
        return None

    def row_exists(self, _t, _pk):
        return False

    def delete_rows(self, _t, pk):
        self.deleted.append(pk)


def _write_prober(db):
    from rlsentry.discovery import Discovery
    from rlsentry.identities import Identity
    from rlsentry.policy import ExpectedPolicy
    from rlsentry.probe import Prober
    a = Identity("user_a", token="t", user_id="a")
    return Prober(None, "http://127.0.0.1", "k", ExpectedPolicy(), Discovery(), Identity("anon"), a, db=db,
                  write_probes=True), a


def test_protected_column_is_restored_when_the_request_dies(monkeypatch):
    db = _FakeDb()
    p, a = _write_prober(db)

    def patch_then_die(*_):
        db.is_admin = True
        raise ConnectionError("network went away")
    monkeypatch.setattr(p, "_patch", patch_then_die)
    with pytest.raises(ConnectionError):
        p._probe_protected("t", "user_id", "is_admin", a)
    assert db.is_admin is False


def _probe_insert(p, monkeypatch, post):
    from rlsentry.discovery import Relation
    monkeypatch.setattr(p, "_post", post)
    p.probe_writes(Relation(name="t", columns=["id", "user_id"]), p.policy.for_object("t", ["id", "user_id"]))


def test_values_copied_from_real_rows_stay_out_of_the_report(monkeypatch):
    p, _ = _write_prober(_FakeDb())
    sent = []
    _probe_insert(p, monkeypatch, lambda _i, _t, row: sent.append(row) or 401)
    body = next(o for o in p.observations if o.check == "anon.insert").evidence["body"]
    assert sent[0]["phone"] == "0912-345-678"            # the request itself is unchanged
    assert body["id"] == "canary" and body["user_id"] == "a"
    assert "0912" not in str(body)


def test_interrupted_insert_is_still_cleaned_up(monkeypatch):
    db = _FakeDb()
    p, _ = _write_prober(db)

    def die(*_):
        monkeypatch.setattr(db, "row_exists", lambda *_: True)   # it reached the database
        raise ConnectionError("timeout")
    with pytest.raises(ConnectionError):
        _probe_insert(p, monkeypatch, die)
    p.cleanup()
    assert db.deleted == [{"id": "canary"}]


def test_settled_insert_leaves_no_stale_cleanup_entry(monkeypatch):
    p, _ = _write_prober(_FakeDb())
    _probe_insert(p, monkeypatch, lambda *_: 401)
    assert p._pending_cleanup == []
