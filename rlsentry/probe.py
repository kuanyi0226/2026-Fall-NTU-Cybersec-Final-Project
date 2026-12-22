"""M3 Probe: the differential access matrix.

For every object and every operation, try it as anon, user A and user B and
compare what actually happened with the expected policy.

* Reads use HEAD + `Prefer: count=exact`: we learn how many rows a role can
  see without downloading any of them. Two reads need a GET: the test user's
  own tenant ids, and whether a scalar function result is empty (the value is
  neither kept nor reported).
* Writes (dev / ci profiles only) are aimed at canary rows that RLSentry
  inserted itself, and the result is verified in the database, so the
  verdict does not depend on how the API phrases its response.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .db import Database
from .discovery import Discovery, Relation, api_headers
from .identities import Identity, refresh, set_user_metadata
from .models import Observation, Outcome
from .policy import ExpectedPolicy, ObjectPolicy
from .safety import SafeClient

log = logging.getLogger("rlsentry.probe")

ESCALATION_METADATA = {"role": "admin", "is_admin": True, "admin": True, "user_role": "admin"}


def parse_count(content_range: str | None) -> int | None:
    if not content_range or "/" not in content_range:
        return None
    total = content_range.rsplit("/", 1)[1]
    return int(total) if total.isdigit() else None


def _arg_names(signature: str) -> list[str]:
    """'email text, n integer' -> ['email', 'n'] (for the repro curl body)."""
    names = []
    for part in signature.split(","):
        bits = part.split()
        if bits and bits[0] in ("IN", "INOUT"):
            bits = bits[1:]
        names.append(bits[0] if len(bits) > 1 else f"arg{len(names) + 1}")
    return names if signature.strip() else []


REDACTED = "<copied from an existing row, not shown>"


def report_body(row: dict[str, Any], keep: set[str], copied: bool) -> dict[str, Any]:
    """The request body as it may appear in a report. When the row was modelled
    on an existing one, its values can be real data: only the columns in `keep`
    (key and owner) are shown."""
    if not copied:
        return dict(row)
    return {k: (v if k in keep or v is None else REDACTED) for k, v in row.items()}


def privileged_value(data_type: str) -> Any:
    dt = data_type.lower()
    if dt == "boolean":
        return True
    if dt in {"integer", "smallint", "bigint", "numeric"}:
        return 999999
    return "admin"


@dataclass
class Prober:
    client: SafeClient
    api_url: str
    key: str
    policy: ExpectedPolicy
    discovery: Discovery
    anon: Identity
    user_a: Identity | None = None
    user_b: Identity | None = None
    db: Database | None = None
    write_probes: bool = False
    observations: list[Observation] = field(default_factory=list)
    _pending_cleanup: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    _kept: list[tuple[str, dict[str, Any]]] = field(default_factory=list)   # needed by later probes
    _removed: int = 0
    _joined: dict[str, Any] = field(default_factory=dict)   # membership table -> the row A joined with

    # ================================================================ helpers
    def _h(self, ident: Identity, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = api_headers(self.key, ident.token)
        if extra:
            h.update(extra)
        return h

    def _url(self, obj: str) -> str:
        return f"{self.api_url}/rest/v1/{obj}"

    def _record(self, obj: str, check: str, outcome: Outcome, violation: bool,
                detail: str = "", **evidence: Any) -> Observation:
        if "as_" in evidence:
            evidence["as"] = evidence.pop("as_")
        o = Observation(obj, check, outcome, violation and outcome == Outcome.ALLOWED, detail, evidence)
        self.observations.append(o)
        return o

    def count(self, ident: Identity, obj: str, params: dict[str, str] | None = None) -> tuple[int, int | None]:
        params = dict(params or {})
        r = self.client.request("HEAD", self._url(obj), params=params,
                                headers=self._h(ident, {"Prefer": "count=exact"}), role=ident.name)
        return r.status_code, parse_count(r.headers.get("content-range"))

    def _scalar_is_empty(self, ident: Identity, obj: str) -> bool:
        """True when a function answers with one scalar that carries no data
        (null, false, "", {} or an object of nulls). Only the emptiness is
        kept, never the value. A set-returning function answers with a JSON
        list, which is left to the row count."""
        r = self.client.get(self._url(obj), headers=self._h(ident), role=ident.name)
        if r.status_code >= 400:
            return False
        try:
            v = r.json()
        except ValueError:
            return False
        if isinstance(v, list):
            return False
        if isinstance(v, dict):
            # {"success": false, "error": "Forbidden"} is a refusal written as data
            if v.get("success") is False or v.get("ok") is False or ("error" in v and v["error"]):
                return True
            return all(x in (None, False, "", [], {}) for x in v.values())
        return v in (None, False, "")

    def _read(self, ident: Identity, obj: str, check: str, params: dict[str, str],
              violation_if_rows: bool, detail: str) -> Observation:
        status, n = self.count(ident, obj, params)
        ev = {"method": "HEAD", "path": f"/rest/v1/{obj}", "query": params, "as": ident.name,
              "status": status, "count": n}
        if status >= 400:
            outcome = Outcome.DENIED if status in (401, 403) else Outcome.ERROR
            return self._record(obj, check, outcome, False, detail, **ev)
        if n is None:
            return self._record(obj, check, Outcome.ERROR, False, detail, **ev)
        outcome = Outcome.ALLOWED if n > 0 else Outcome.DENIED
        return self._record(obj, check, outcome, violation_if_rows, detail, **ev)

    def _tenant_ids(self, ident: Identity, pol: ObjectPolicy) -> list[str] | None:
        t = pol.tenant
        assert t is not None
        r = self.client.get(self._url(t.membership_table),
                            params={"select": t.tenant_column, t.user_column: f"eq.{ident.user_id}"},
                            headers=self._h(ident), role=ident.name)
        if r.status_code != 200:
            return None
        return [str(row[t.tenant_column]) for row in r.json()]

    def _users(self) -> list[Identity]:
        return [u for u in (self.user_a, self.user_b) if u and u.token]

    # ================================================================== reads
    def _seed_read_canary(self, rel: Relation, pol: ObjectPolicy) -> bool:
        """dev/ci: plant one row owned by user B, so read checks do not depend on
        whatever data the table happens to hold (a brand-new table in CI is empty).
        Returns True when a row was planted."""
        b = self.user_b
        if not (self.write_probes and self.db and b and b.user_id) or pol.tenant:
            return False
        info = self.db.tables().get(rel.name)
        if not info or info.kind != "table" or not info.pk:
            return False
        if any(ci.fk_table and not (ci.fk_schema == "auth" and ci.fk_table == "users")
               for ci in info.columns.values()):
            return False  # e.g. membership tables: a canary there would change who belongs where
        owner = pol.owner_column if pol.owner_column in info.columns else None
        pk = self.db.insert_canary(rel.name, owner, b.user_id)
        if pk:
            self._pending_cleanup.append((rel.name, pk))
        return bool(pk)

    def probe_reads(self, rel: Relation, pol: ObjectPolicy) -> None:
        name = rel.name
        seeded = self._seed_read_canary(rel, pol)
        # anon
        self._read(self.anon, name, "anon.select", {"limit": "1"},
                   not pol.allows("anon", "select", "all"),
                   f"expected anon select: {pol.describe('anon', 'select')}")
        users = self._users()
        if not users:
            self._record(name, "auth.select_others", Outcome.SKIPPED, False, "no test users configured")
            return
        if pol.tenant:
            for u in users:
                ids = self._tenant_ids(u, pol)
                if ids is None:
                    self._record(name, "auth.select_cross_tenant", Outcome.ERROR, False, "membership unreadable")
                    continue
                params = {pol.tenant.column: f"not.in.({','.join(ids)})"} if ids else {}
                self._read(u, name, "auth.select_cross_tenant", params,
                           not pol.allows("authenticated", "select", "all"),
                           f"rows outside {u.name}'s tenants {ids}")
        elif pol.owner_column and pol.owner_column in rel.columns:
            # one observation per relation: worst case of user A and user B. When a canary
            # owned by B was planted, only A judges: the canary (e.g. a role row copied from
            # an admin template) may itself have widened what B can see.
            readers = [u for u in users if not (seeded and u is self.user_b)] or users
            obs = [self._read_silent(u, name, {pol.owner_column: f"neq.{u.user_id}"}) for u in readers]
            best = max(obs, key=lambda o: (o["count"] or 0))
            violation = not pol.allows("authenticated", "select", "all")
            outcome = Outcome.ALLOWED if (best["count"] or 0) > 0 else (
                Outcome.DENIED if best["status"] < 500 else Outcome.ERROR)
            self._record(name, "auth.select_others", outcome, violation,
                         f"rows not owned by the caller (owner column {pol.owner_column})", **best)
        else:
            u = users[0]
            self._read(u, name, "auth.select", {"limit": "1"},
                       not pol.allows("authenticated", "select", "own"),
                       f"expected authenticated select: {pol.describe('authenticated', 'select')}")

    def _read_silent(self, ident: Identity, obj: str, params: dict[str, str]) -> dict[str, Any]:
        status, n = self.count(ident, obj, params)
        return {"method": "HEAD", "path": f"/rest/v1/{obj}", "query": params, "as": ident.name,
                "status": status, "count": n if status < 400 else None}

    # ================================================================= writes
    def _post(self, ident: Identity, table: str, row: dict[str, Any]) -> int:
        r = self.client.request("POST", self._url(table), json=row,
                                headers=self._h(ident, {"Prefer": "return=minimal"}), role=ident.name)
        return r.status_code

    def _patch(self, ident: Identity, table: str, pk: dict[str, Any], body: dict[str, Any]) -> int:
        params = {k: f"eq.{v}" for k, v in pk.items()}
        r = self.client.request("PATCH", self._url(table), params=params, json=body,
                                headers=self._h(ident, {"Prefer": "return=minimal"}), role=ident.name)
        return r.status_code

    def _delete(self, ident: Identity, table: str, pk: dict[str, Any]) -> int:
        params = {k: f"eq.{v}" for k, v in pk.items()}
        r = self.client.request("DELETE", self._url(table), params=params,
                                headers=self._h(ident, {"Prefer": "return=minimal"}), role=ident.name)
        return r.status_code

    def _text_column(self, table: str, owner: str | None) -> str | None:
        assert self.db
        info = self.db.tables()[table]
        for c, ci in info.columns.items():
            if c not in info.pk and c != owner and ci.data_type in ("text", "character varying") and not ci.fk_table:
                return c
        return None

    def probe_writes(self, rel: Relation, pol: ObjectPolicy) -> None:
        name = rel.name
        assert self.db
        info = self.db.tables().get(name)
        if not info or info.kind != "table" or not info.pk:
            return
        a, b = self.user_a, self.user_b
        owner = pol.owner_column if pol.owner_column in info.columns else None
        has_users = bool(a and a.token and b and b.token)

        # ---- INSERT
        def try_insert(ident: Identity, check: str, owner_uid: str | None, violation: bool,
                       keep: bool = False) -> Observation:
            row = self.db.synth_row(name, owner, owner_uid, for_api=True)
            copied = self.db.last_row_copied
            if row is None:
                return self._record(name, check, Outcome.SKIPPED, False, "could not build a valid row")
            pk = {k: row[k] for k in info.pk if k in row}
            if len(pk) != len(info.pk):
                return self._record(name, check, Outcome.SKIPPED, False, "primary key not controllable")
            if self.db.row_exists(name, pk):
                # e.g. profiles keyed by the user id: the row already exists, so an
                # insert cannot be judged and must not be "cleaned up" afterwards
                return self._record(name, check, Outcome.SKIPPED, False,
                                    "primary key collides with an existing row")
            # registered before sending, so cleanup() removes it even if this probe is interrupted
            self._pending_cleanup.append((name, pk))
            status = self._post(ident, name, row)
            exists = self.db.row_exists(name, pk)
            if exists and keep:
                self._kept.append((name, pk))
                self._joined[name] = row
            elif exists:
                self.db.delete_rows(name, pk)
            # settled: a stale entry would delete a later row that reuses this key
            self._pending_cleanup.remove((name, pk))
            outcome = Outcome.ALLOWED if exists else Outcome.DENIED
            return self._record(name, check, outcome, violation,
                                f"insert as {ident.name}, owner={owner_uid}",
                                method="POST", path=f"/rest/v1/{name}",
                                body=report_body(row, {*info.pk, owner}, copied), as_=ident.name,
                                status=status, verified_by="database")

        try_insert(self.anon, "anon.insert", a.user_id if a else None, not pol.allows("anon", "insert", "all"))
        if has_users and owner:
            try_insert(a, "auth.insert_spoof", b.user_id, not pol.allows("authenticated", "insert", "all"))
            if not pol.allows("authenticated", "insert", "own"):
                try_insert(a, "auth.insert", a.user_id, True, keep=True)
        elif has_users:
            try_insert(a, "auth.insert", None, not pol.allows("authenticated", "insert", "own"))

        # ---- UPDATE / DELETE on canaries
        text_col = self._text_column(name, owner)

        def canary(owner_uid: str | None) -> dict[str, Any] | None:
            pk = self.db.insert_canary(name, owner, owner_uid)
            if pk:
                self._pending_cleanup.append((name, pk))
            return pk

        def try_update(ident: Identity, check: str, owner_uid: str | None, body_fn, verify_fn,
                       violation: bool, detail: str) -> None:
            pk = canary(owner_uid)
            if not pk:
                self._record(name, check, Outcome.SKIPPED, False, "could not create canary row")
                return
            body = body_fn(pk)
            if body is None:
                self._record(name, check, Outcome.SKIPPED, False, "no column to modify")
                return
            status = self._patch(ident, name, pk, body)
            changed = verify_fn(pk)
            self._record(name, check, Outcome.ALLOWED if changed else Outcome.DENIED, violation, detail,
                         method="PATCH", path=f"/rest/v1/{name}", query={k: f"eq.{v}" for k, v in pk.items()},
                         body=body, as_=ident.name, status=status, verified_by="database")

        def try_delete(ident: Identity, check: str, owner_uid: str | None, violation: bool, detail: str) -> None:
            pk = canary(owner_uid)
            if not pk:
                self._record(name, check, Outcome.SKIPPED, False, "could not create canary row")
                return
            status = self._delete(ident, name, pk)
            gone = not self.db.row_exists(name, pk)
            self._record(name, check, Outcome.ALLOWED if gone else Outcome.DENIED, violation, detail,
                         method="DELETE", path=f"/rest/v1/{name}", query={k: f"eq.{v}" for k, v in pk.items()},
                         as_=ident.name, status=status, verified_by="database")

        def modify_text(pk):  # noqa: ARG001
            return {text_col: "rlsentry-modified"} if text_col else None

        def text_changed(pk):
            return text_col is not None and self.db.get_value(name, pk, text_col) == "rlsentry-modified"

        a_uid = a.user_id if a else None
        try_update(self.anon, "anon.update", a_uid, modify_text, text_changed,
                   not pol.allows("anon", "update", "all"), "anon modifies a row")
        try_delete(self.anon, "anon.delete", a_uid, not pol.allows("anon", "delete", "all"), "anon deletes a row")
        if not has_users:
            return
        if owner:
            try_update(a, "auth.update_others", b.user_id, modify_text, text_changed,
                       not pol.allows("authenticated", "update", "all"), "user A modifies user B's row")
            try_update(a, "auth.update_owner_change", a.user_id, lambda pk: {owner: b.user_id},
                       lambda pk: str(self.db.get_value(name, pk, owner)) == b.user_id,
                       not pol.allows("authenticated", "update", "all"),
                       "user A hands their row over to user B")
            try_delete(a, "auth.delete_others", b.user_id, not pol.allows("authenticated", "delete", "all"),
                       "user A deletes user B's row")
            for col in pol.protected_columns:
                self._probe_protected(name, owner, col, a)
        else:
            try_update(a, "auth.update", None, modify_text, text_changed,
                       not pol.allows("authenticated", "update", "own"), "signed-in user modifies a row")
            try_delete(a, "auth.delete", None, not pol.allows("authenticated", "delete", "own"),
                       "signed-in user deletes a row")

    def _probe_protected(self, table: str, owner: str, col: str, a: Identity) -> None:
        assert self.db
        pk = self.db.first_owned_row(table, owner, a.user_id)
        info = self.db.tables()[table]
        if not pk or col not in info.columns:
            self._record(table, "auth.update_protected", Outcome.SKIPPED, False, f"no own row / column {col}")
            return
        original = self.db.get_value(table, pk, col)
        value = privileged_value(info.columns[col].data_type)
        try:
            status = self._patch(a, table, pk, {col: value})
            changed = self.db.get_value(table, pk, col) == value and original != value
        finally:   # never leave the test account with the privilege, whatever went wrong
            self.db.set_value(table, pk, col, original)
        self._record(table, "auth.update_protected", Outcome.ALLOWED if changed else Outcome.DENIED, True,
                     f"user A sets protected column {col} on their own row",
                     method="PATCH", path=f"/rest/v1/{table}", query={k: f"eq.{v}" for k, v in pk.items()},
                     body={col: value}, as_=a.name, status=status, verified_by="database", column=col)

    # ========================================================= metadata / tenant
    def probe_metadata_escalation(self, rels: list[tuple[Relation, ObjectPolicy]]) -> None:
        """Does editing your own user_metadata unlock other users' rows?"""
        a = self.user_a
        if not (a and a.token and self.db):
            return
        targets = [(r, p) for r, p in rels
                   if p.owner_column and p.owner_column in r.columns and not p.allows("authenticated", "select", "all")]
        before = {r.name: (self._read_silent(a, r.name, {p.owner_column: f"neq.{a.user_id}"})["count"] or 0)
                  for r, p in targets}
        original = self.db.user_metadata(a.user_id)
        try:
            set_user_metadata(self.client, self.api_url, self.key, a, ESCALATION_METADATA)
            a2 = refresh(self.client, self.api_url, self.key, a)
            for r, p in targets:
                ev = self._read_silent(a2, r.name, {p.owner_column: f"neq.{a.user_id}"})
                gained = (ev["count"] or 0) > 0 and before[r.name] == 0
                self._record(r.name, "auth.metadata_escalation", Outcome.ALLOWED if gained else Outcome.DENIED,
                             True, "user A edits their own user_metadata, then re-reads other users' rows",
                             metadata=ESCALATION_METADATA, before_count=before[r.name], **ev)
        finally:
            self.db.clear_user_metadata(a.user_id, original)

    def probe_tenant_escape(self, rels: list[tuple[Relation, ObjectPolicy]]) -> None:
        """If user A could join a foreign tenant, can A now read that tenant's data?"""
        a = self.user_a
        if not (a and a.token):
            return
        for r, p in rels:
            if not p.tenant or p.tenant.membership_table not in self._joined:
                if p.tenant:
                    self._record(r.name, "auth.tenant_escape", Outcome.DENIED, True,
                                 "user A could not join a foreign tenant")
                continue
            joined = self._joined[p.tenant.membership_table]
            own = [t for t in (self._tenant_ids(a, p) or []) if t != str(joined.get(p.tenant.tenant_column))]
            params = {p.tenant.column: f"not.in.({','.join(own)})"} if own else {}
            ev = self._read_silent(a, r.name, params)
            self._record(r.name, "auth.tenant_escape", Outcome.ALLOWED if (ev["count"] or 0) > 0 else Outcome.DENIED,
                         True, f"after self-joining tenant {joined.get(p.tenant.tenant_column)} via "
                         f"{p.tenant.membership_table}, user A reads rows of a foreign tenant",
                         joined_via=p.tenant.membership_table, **ev)

    # ==================================================================== rpc
    def probe_rpcs(self) -> None:
        for name in sorted(self.discovery.rpcs):
            rp = self.policy.for_rpc(name)
            obj = f"rpc/{name}"
            status, n = self.count(self.anon, obj)
            ev = {"method": "HEAD", "path": f"/rest/v1/{obj}", "as": "anon", "status": status, "count": n}
            if status >= 400:
                self._record(obj, "rpc.anon", Outcome.DENIED if status in (401, 403, 404) else Outcome.ERROR,
                             False, "anon cannot call", **ev)
            elif n == 1 and self._scalar_is_empty(self.anon, obj):
                # a scalar function always reports one row; null / false / {} for anon is "nothing"
                self._record(obj, "rpc.anon", Outcome.DENIED, False,
                             "function returns an empty scalar (null/false) to anon", **ev, value="empty")
            elif n is not None:
                self._record(obj, "rpc.anon", Outcome.ALLOWED if n > 0 else Outcome.DENIED, rp.anon != "all",
                             f"function returns {n} rows to anon", **ev)
            else:
                # a scalar result carries no row count, so exposure cannot be judged
                self._record(obj, "rpc.anon", Outcome.ALLOWED, False,
                             "anon can call it (scalar result, not judged)", **ev)
            a = self.user_a
            if not (a and a.token):
                continue
            for oc in self.policy.owner_columns:
                params = {oc: f"neq.{a.user_id}"}
                st, cnt = self.count(a, obj, params)
                if st == 400:
                    continue  # column not in the result set, try the next candidate
                evu = {"method": "HEAD", "path": f"/rest/v1/{obj}", "query": params, "as": a.name,
                       "status": st, "count": cnt}
                ok = st < 400 and (cnt or 0) > 0
                self._record(obj, "rpc.auth_others", Outcome.ALLOWED if ok else Outcome.DENIED,
                             rp.authenticated != "all", "function returns other users' rows to user A", **evu)
                break

    def probe_function_side_effects(self, wanted=lambda _name: True) -> None:
        """dev/ci: call every function anon may EXECUTE, as anon, with harmless
        arguments, inside a transaction that is always rolled back. A function
        that would change rows is an unauthenticated write path, whatever its
        parameters are - the HTTP probes above only try parameter-less calls."""
        if not (self.write_probes and self.db):
            return
        victim = self.user_b.user_id if self.user_b else None
        for fn in self.db.functions_executable_by("anon"):
            name = fn["name"]
            if not wanted(name):
                continue
            rp = self.policy.for_rpc(name)
            r = self.db.call_rolled_back(fn, "anon", {"role": "anon"}, victim)
            writes = r.get("writes") or []
            if r["status"] == "raised":
                self._record(f"rpc/{name}", "rpc.anon_side_effect", Outcome.DENIED, False,
                             f"anon call raised {r.get('sqlstate')}", **r)
                continue
            self._record(f"rpc/{name}", "rpc.anon_side_effect", Outcome.ALLOWED if writes else Outcome.DENIED,
                         bool(writes) and rp.anon != "all",
                         ("anon call would change " + ", ".join(
                             f"{w['table']} (+{w['ins']} ~{w['upd']} -{w['del']})" for w in writes)
                          + " - rolled back") if writes else "anon can call it, no rows changed",
                         **{"as": "anon", "method": "POST", "path": f"/rest/v1/rpc/{name}",
                            "body": dict(zip(_arg_names(fn["signature"]), r["args"], strict=False)),
                            "verified_by": "database (rolled back)", **r})

    # ================================================================ cleanup
    def _flush(self, rows: list[tuple[str, dict[str, Any]]]) -> None:
        """Remove canary rows. Called as soon as an object's probes are done, so
        a canary (e.g. a role row copied from a template) never influences the
        probes of another object."""
        if self.db:
            for table, pk in reversed(rows):
                try:
                    if self.db.row_exists(table, pk):
                        self.db.delete_rows(table, pk)
                        self._removed += 1
                except Exception:  # noqa: BLE001 - best effort, reported below
                    log.warning("could not remove canary from %s", table)
        rows.clear()

    def cleanup(self) -> int:
        self._flush(self._pending_cleanup)
        self._flush(self._kept)
        return self._removed

