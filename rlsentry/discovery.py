"""M2 Discovery: list every table, view and RPC the Data API exposes.

Primary source is the PostgREST OpenAPI document at /rest/v1/. If a project
has turned that off, fall back to the names Recon found in the JS bundle and
confirm each one with a HEAD request.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .safety import SafeClient


@dataclass
class Relation:
    name: str
    columns: list[str] = field(default_factory=list)
    types: dict[str, str] = field(default_factory=dict)
    pk: list[str] = field(default_factory=list)
    kind: str = "relation"   # "table" | "view" | "relation" (unknown)


@dataclass
class Rpc:
    name: str
    params: list[str] = field(default_factory=list)


@dataclass
class Discovery:
    relations: dict[str, Relation] = field(default_factory=dict)
    rpcs: dict[str, Rpc] = field(default_factory=dict)
    source: str = "openapi"


def api_headers(key: str, token: str | None = None) -> dict[str, str]:
    h = {"apikey": key}
    if token:
        h["Authorization"] = f"Bearer {token}"
    elif key.startswith("eyJ"):
        h["Authorization"] = f"Bearer {key}"
    return h


def parse_openapi(doc: dict) -> Discovery:
    out = Discovery()
    for name, d in (doc.get("definitions") or {}).items():
        props = d.get("properties") or {}
        rel = Relation(name=name, columns=list(props))
        for col, meta in props.items():
            rel.types[col] = meta.get("format") or meta.get("type") or ""
            if "<pk/>" in (meta.get("description") or ""):
                rel.pk.append(col)
        out.relations[name] = rel
    for path, ops in (doc.get("paths") or {}).items():
        if not path.startswith("/rpc/"):
            continue
        fn = path[len("/rpc/"):]
        params: list[str] = []
        for op in ops.values():
            for p in op.get("parameters", []) if isinstance(op, dict) else []:
                if p.get("in") == "query" and p.get("name"):
                    params.append(p["name"])
        out.rpcs[fn] = Rpc(name=fn, params=sorted(set(params)))
    return out


def discover(client: SafeClient, api_url: str, key: str, tokens: list[str],
             hints: set[str] | None = None, rpc_hints: set[str] | None = None) -> Discovery:
    merged = Discovery()
    for token in [None, *tokens]:
        r = client.get(f"{api_url}/rest/v1/", headers=api_headers(key, token), role="discovery")
        if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
            part = parse_openapi(r.json())
            for n, rel in part.relations.items():
                merged.relations.setdefault(n, rel)
            for n, fn in part.rpcs.items():
                merged.rpcs.setdefault(n, fn)
    if merged.relations or merged.rpcs:
        return merged

    # OpenAPI disabled: confirm the names the bundle referenced.
    merged.source = "bundle-hints"
    for name in sorted(hints or []):
        r = client.request("HEAD", f"{api_url}/rest/v1/{name}?limit=0",
                           headers=api_headers(key, tokens[0] if tokens else None), role="discovery")
        if r.status_code != 404:
            merged.relations[name] = Relation(name=name)
    for name in sorted(rpc_hints or []):
        merged.rpcs[name] = Rpc(name=name)
    return merged
