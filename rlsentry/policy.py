"""Expected policy: what each object SHOULD allow.

Without a policy file RLSentry uses a conservative default: anonymous users
get nothing, signed-in users get their own rows only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

LEVELS = ["none", "own", "tenant", "all"]
OPS = ["select", "insert", "update", "delete"]

DEFAULT_OWNER_COLUMNS = ["user_id", "owner_id", "created_by", "author_id", "profile_id"]


def _level(value: Any) -> str:
    if value is True:
        return "all"
    if value is False or value is None:
        return "none"
    v = str(value).lower()
    if v not in LEVELS:
        raise ValueError(f"unknown access level {value!r}; use one of {LEVELS}")
    return v


@dataclass
class TenantSpec:
    column: str
    membership_table: str
    user_column: str
    tenant_column: str


@dataclass
class ObjectPolicy:
    name: str
    owner_column: str | None
    anon: dict[str, str]
    authenticated: dict[str, str]
    protected_columns: list[str] = field(default_factory=list)
    tenant: TenantSpec | None = None

    def allows(self, role: str, op: str, level: str) -> bool:
        """True if `role` may perform `op` at `level` (or wider)."""
        granted = (self.anon if role == "anon" else self.authenticated).get(op, "none")
        return LEVELS.index(granted) >= LEVELS.index(level)

    def describe(self, role: str, op: str) -> str:
        return (self.anon if role == "anon" else self.authenticated).get(op, "none")


@dataclass
class RpcPolicy:
    name: str
    anon: str
    authenticated: str


@dataclass
class ExpectedPolicy:
    schema: str = "public"
    owner_columns: list[str] = field(default_factory=lambda: list(DEFAULT_OWNER_COLUMNS))
    anon_default: dict[str, str] = field(default_factory=lambda: {op: "none" for op in OPS})
    auth_default: dict[str, str] = field(default_factory=lambda: {op: "own" for op in OPS})
    rpc_default: dict[str, str] = field(default_factory=lambda: {"anon": "none", "authenticated": "own"})
    tables: dict[str, dict[str, Any]] = field(default_factory=dict)
    rpcs: dict[str, dict[str, Any]] = field(default_factory=dict)
    source: str = "built-in conservative default"

    @classmethod
    def load(cls, path: str | Path | None) -> ExpectedPolicy:
        if not path:
            return cls()
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        d = raw.get("defaults", {}) or {}
        pol = cls(
            schema=raw.get("schema", "public"),
            owner_columns=list(d.get("owner_columns", DEFAULT_OWNER_COLUMNS)),
            anon_default={op: _level((d.get("anon") or {}).get(op, "none")) for op in OPS},
            auth_default={op: _level((d.get("authenticated") or {}).get(op, "own")) for op in OPS},
            rpc_default={k: _level(v) for k, v in (raw.get("rpc_defaults") or {}).items()}
            or {"anon": "none", "authenticated": "own"},
            tables=raw.get("tables", {}) or {},
            rpcs=raw.get("rpc", {}) or {},
            source=Path(path).name,  # reports are shared: keep local directories out of them
        )
        return pol

    def for_object(self, name: str, columns: list[str], fk_owner: str | None = None) -> ObjectPolicy:
        """fk_owner: a column known (from the database) to reference auth.users."""
        spec = self.tables.get(name, {}) or {}
        if "owner_column" in spec:
            owner = spec["owner_column"]
        else:
            owner = next((c for c in self.owner_columns if c in columns), None) or fk_owner
        anon = dict(self.anon_default)
        anon.update({op: _level(v) for op, v in (spec.get("anon") or {}).items()})
        auth = dict(self.auth_default)
        if owner is None:
            # No owner column: "own" cannot be evaluated, treat signed-in users
            # like the table-level default says, but never wider than "none"
            # for writes unless the file says so.
            auth = {"select": "all", "insert": "none", "update": "none", "delete": "none"}
        auth.update({op: _level(v) for op, v in (spec.get("authenticated") or {}).items()})
        tenant = None
        if spec.get("tenant"):
            t = spec["tenant"]
            tenant = TenantSpec(t["column"], t["membership_table"], t["user_column"], t["tenant_column"])
        return ObjectPolicy(
            name=name,
            owner_column=owner,
            anon=anon,
            authenticated=auth,
            protected_columns=list(spec.get("protected_columns", [])),
            tenant=tenant,
        )

    def for_rpc(self, name: str) -> RpcPolicy:
        spec = self.rpcs.get(name, {}) or {}
        return RpcPolicy(
            name=name,
            anon=_level(spec.get("anon", self.rpc_default.get("anon", "none"))),
            authenticated=_level(spec.get("authenticated", self.rpc_default.get("authenticated", "own"))),
        )
