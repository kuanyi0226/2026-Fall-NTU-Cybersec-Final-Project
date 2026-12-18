"""M1 Recon: read the deployed front-end the way an attacker would.

Downloads the page and its JavaScript chunks, then pulls out the Supabase
project URL, the keys shipped to the browser, and the table / RPC names the
code uses. A key whose role is service_role (or an sb_secret_ key) in the
bundle is a critical finding on its own: it bypasses RLS completely.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .safety import JWT_RE, NEW_KEY_RE, SafeClient, jwt_claims, mask

SCRIPT_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
PRELOAD_RE = re.compile(r"""<link[^>]+rel=["']modulepreload["'][^>]*href=["']([^"']+)["']""", re.I)
IMPORT_RE = re.compile(r"""(?:import\(|from\s*)["'](\.{0,2}/[^"']+\.js)["']""")
SUPABASE_URL_RE = re.compile(r"https://[a-z0-9]{10,40}\.supabase\.co")
CREATE_CLIENT_RE = re.compile(r"""createClient\(\s*["'`]([^"'`]+)["'`]\s*,\s*["'`]([^"'`]+)["'`]""")
FROM_RE = re.compile(r"""\.from\(\s*["'`]([A-Za-z0-9_]+)["'`]\s*\)""")
RPC_RE = re.compile(r"""\.rpc\(\s*["'`]([A-Za-z0-9_]+)["'`]""")

MAX_SCRIPTS = 40
MAX_BYTES = 8 * 1024 * 1024


@dataclass
class ExposedKey:
    kind: str          # "anon" | "service_role" | "publishable" | "secret" | other JWT role
    masked: str
    where: str
    value: str = field(repr=False, default="")

    @property
    def is_secret(self) -> bool:
        return self.kind in {"service_role", "secret", "supabase_admin"}


@dataclass
class ReconResult:
    page: str
    api_url: str | None = None
    anon_key: str | None = field(default=None, repr=False)
    keys: list[ExposedKey] = field(default_factory=list)
    tables: set[str] = field(default_factory=set)
    rpcs: set[str] = field(default_factory=set)
    scripts: list[str] = field(default_factory=list)

    @property
    def secret_keys(self) -> list[ExposedKey]:
        return [k for k in self.keys if k.is_secret]


def classify_key(value: str) -> str:
    if value.startswith("sb_publishable_"):
        return "publishable"
    if value.startswith("sb_secret_"):
        return "secret"
    return str(jwt_claims(value).get("role", "unknown"))


def scan_text(text: str, where: str, result: ReconResult) -> None:
    seen = {k.value for k in result.keys}
    for m in list(JWT_RE.finditer(text)) + list(NEW_KEY_RE.finditer(text)):
        value = m.group(0)
        if value in seen:
            continue
        seen.add(value)
        kind = classify_key(value)
        if kind == "unknown":
            continue
        result.keys.append(ExposedKey(kind=kind, masked=mask(value), where=where, value=value))
    for url, _key in CREATE_CLIENT_RE.findall(text):
        if url.startswith("http"):
            result.api_url = result.api_url or url.rstrip("/")
    if not result.api_url:
        m = SUPABASE_URL_RE.search(text)
        if m:
            result.api_url = m.group(0)
    result.tables.update(FROM_RE.findall(text))
    result.rpcs.update(RPC_RE.findall(text))


def run_recon(client: SafeClient, page_url: str) -> ReconResult:
    result = ReconResult(page=page_url)
    resp = client.get(page_url, role="recon")
    html = resp.text[:MAX_BYTES]
    scan_text(html, page_url, result)

    queue = [urljoin(page_url, s) for s in SCRIPT_RE.findall(html) + PRELOAD_RE.findall(html)]
    origin = urlsplit(page_url).netloc
    seen: set[str] = set()
    while queue and len(seen) < MAX_SCRIPTS:
        url = queue.pop(0)
        if url in seen or urlsplit(url).netloc != origin:
            continue  # only the target's own chunks, never third-party CDNs
        seen.add(url)
        r = client.get(url, role="recon")
        if r.status_code != 200:
            continue
        body = r.text[:MAX_BYTES]
        result.scripts.append(urlsplit(url).path)
        scan_text(body, urlsplit(url).path, result)
        queue.extend(urljoin(url, rel) for rel in IMPORT_RE.findall(body))

    publishable = [k for k in result.keys if k.kind in {"anon", "publishable"}]
    if publishable:
        result.anon_key = publishable[0].value
    return result
