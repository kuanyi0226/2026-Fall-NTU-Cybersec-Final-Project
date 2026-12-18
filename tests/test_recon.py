import httpx

from rlsentry.recon import ReconResult, classify_key, run_recon, scan_text
from rlsentry.safety import SafeClient, SafetyPolicy


def test_classify(jwt):
    assert classify_key(jwt({"role": "anon"})) == "anon"
    assert classify_key(jwt({"role": "service_role"})) == "service_role"
    assert classify_key("sb_secret_" + "x" * 20) == "secret"
    assert classify_key("sb_publishable_" + "x" * 20) == "publishable"


def test_scan_text_extracts_everything(jwt):
    js = (f'const s=createClient("https://abcdefghijklmnopqrst.supabase.co","{jwt({"role": "anon"})}");'
          's.from("orders").select();s.rpc("get_stats")')
    r = ReconResult(page="x")
    scan_text(js, "a.js", r)
    assert r.api_url == "https://abcdefghijklmnopqrst.supabase.co"
    assert r.tables == {"orders"} and r.rpcs == {"get_stats"}
    assert [k.kind for k in r.keys] == ["anon"] and not r.secret_keys


def test_run_recon_follows_chunks_and_flags_service_role(jwt):
    secret = jwt({"role": "service_role"})
    pages = {
        "/": '<html><script type="module" src="/assets/index-1.js"></script></html>',
        "/assets/index-1.js": 'import("./chunk-2.js");',
        "/assets/chunk-2.js": f'createClient("http://127.0.0.1:54321","{secret}")',
    }
    c = SafeClient(SafetyPolicy(rate_per_sec=0))
    c._client = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(200, text=pages.get(req.url.path, ""))))
    r = run_recon(c, "http://127.0.0.1:5173/")
    assert r.api_url == "http://127.0.0.1:54321"
    assert [k.kind for k in r.secret_keys] == ["service_role"]
    assert secret not in repr(r.secret_keys)


def test_third_party_scripts_are_not_fetched():
    seen = []

    def handler(req):
        seen.append(str(req.url))
        return httpx.Response(200, text='<script src="https://cdn.example.com/x.js"></script>')
    c = SafeClient(SafetyPolicy(rate_per_sec=0))
    c._client = httpx.Client(transport=httpx.MockTransport(handler))
    run_recon(c, "http://127.0.0.1:5173/")
    assert all("cdn.example.com" not in u for u in seen)
