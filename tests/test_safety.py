import httpx
import pytest

from rlsentry.safety import SafeClient, SafetyError, SafetyPolicy, jwt_claims, mask, mask_text


def client(read_only=True, hosts=()):
    c = SafeClient(SafetyPolicy(read_only=read_only, allowed_hosts=set(hosts), rate_per_sec=0))
    c._client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
    return c


@pytest.mark.parametrize("method", ["POST", "PATCH", "PUT", "DELETE"])
def test_read_only_blocks_writes_before_sending(method):
    c = client()
    with pytest.raises(SafetyError):
        c.request(method, "http://127.0.0.1:54321/rest/v1/notes")
    assert c.log == []  # nothing left the machine


def test_read_only_allows_reads_and_sign_in():
    c = client()
    c.request("HEAD", "http://127.0.0.1:54321/rest/v1/notes")
    c.request("POST", "http://127.0.0.1:54321/auth/v1/token?grant_type=password")
    assert c.stats()["data_write_requests"] == 0
    assert c.stats()["write_requests"] == 0


def test_read_only_blocks_metadata_update():
    with pytest.raises(SafetyError):
        client().request("PUT", "http://127.0.0.1:54321/auth/v1/user")


def test_unauthorized_host_is_refused():
    with pytest.raises(SafetyError, match="not authorized"):
        client().get("https://someone-else.supabase.co/rest/v1/")


def test_allowed_host_passes():
    client(hosts=["mine.supabase.co"]).get("https://mine.supabase.co/rest/v1/")


def test_dev_profile_may_write():
    c = client(read_only=False)
    c.request("PATCH", "http://localhost:54321/rest/v1/notes")
    assert c.stats()["data_write_requests"] == 1


def test_mask_never_reveals_key(jwt):
    tok = jwt({"role": "service_role"})
    masked = mask(tok)
    assert tok not in masked and "service_role" in masked
    fake = "sb_" + "secret_" + "abcdefghijklmnop"  # assembled at runtime so secret scanners stay quiet
    assert tok not in mask_text(f"leaked: {tok} and {fake}")
    assert fake not in mask_text(f"x {fake} y")


def test_jwt_claims(jwt):
    assert jwt_claims(jwt({"role": "anon", "sub": "u1"}))["sub"] == "u1"
    assert jwt_claims("not-a-jwt") == {}


@pytest.mark.parametrize("url", [
    "postgresql://u:hunter2@db.prod.example.com/postgres",
    "host=db.prod.example.com password=hunter2",
    "postgresql://u:hunter2@127.0.0.1,db.prod.example.com/postgres",
    "postgresql://u:hunter2@localhost/postgres?hostaddr=203.0.113.9",
    "service=prod password=hunter2",
    "postgresql://u:hunter2@[broken",
])
def test_unauthorized_database_is_refused(url):
    with pytest.raises(SafetyError) as e:
        client(read_only=False).check_db_url(url)
    assert "hunter2" not in str(e.value)


def test_local_and_allowed_databases_pass():
    c = client(read_only=False, hosts=["db.staging.example.com"])
    for host in ("127.0.0.1:54322", "localhost", "[::1]", "db.staging.example.com"):
        c.check_db_url(f"postgresql://u:p@{host}/postgres")


def test_scan_checks_the_database_host_before_connecting(monkeypatch):
    from rlsentry import scan
    from rlsentry.discovery import Discovery
    monkeypatch.setattr(scan, "discover", lambda *a, **k: Discovery())
    monkeypatch.setattr(scan, "Database", lambda url: pytest.fail("connected before the host check"))
    with pytest.raises(SafetyError, match="db.prod.example.com"):
        scan.run_scan(scan.ScanConfig(profile="dev", api_url="http://127.0.0.1:1", anon_key="k",
                                      db_url="postgresql://u:p@db.prod.example.com/postgres"))
