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
