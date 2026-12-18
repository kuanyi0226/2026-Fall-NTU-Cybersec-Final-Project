"""Direct database access, used only by the dev / ci profiles.

Two jobs:
1. Canary rows. Write probes never touch real data: RLSentry inserts its own
   marked rows (as the database owner), lets the attacker identity try to
   change or delete them through the API, then removes them.
2. Context for the report: RLS on/off, existing policies, object kinds,
   and the splinter lints (M4).
"""

from __future__ import annotations

import json
import random
import uuid
from dataclasses import dataclass, field
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

CANARY_TEXT = "rlsentry-canary"


@dataclass
class ColumnInfo:
    name: str
    data_type: str
    nullable: bool
    has_default: bool
    identity: str | None          # None | "ALWAYS" | "BY DEFAULT"
    fk_table: str | None = None
    fk_schema: str | None = None
    fk_column: str | None = None


@dataclass
class TableInfo:
    name: str
    kind: str                      # "table" | "view" | "matview" | ...
    rls_enabled: bool
    columns: dict[str, ColumnInfo] = field(default_factory=dict)
    pk: list[str] = field(default_factory=list)
    policies: list[dict[str, Any]] = field(default_factory=list)


class Database:
    def __init__(self, url: str, schema: str = "public"):
        self.url = url
        self.schema = schema
        self.conn = psycopg.connect(url, autocommit=True, row_factory=dict_row)
        self._tables: dict[str, TableInfo] | None = None

    def close(self) -> None:
        self.conn.close()

    # ------------------------------------------------------------ metadata
    def tables(self) -> dict[str, TableInfo]:
        if self._tables is not None:
            return self._tables
        kinds = {"r": "table", "p": "table", "v": "view", "m": "matview", "f": "foreign"}
        out: dict[str, TableInfo] = {}
        rows = self.conn.execute(
            """select c.relname, c.relkind, c.relrowsecurity from pg_class c
               join pg_namespace n on n.oid = c.relnamespace
               where n.nspname = %s and c.relkind in ('r','p','v','m','f')""", (self.schema,)).fetchall()
        for r in rows:
            out[r["relname"]] = TableInfo(r["relname"], kinds[r["relkind"]], bool(r["relrowsecurity"]))
        cols = self.conn.execute(
            """select table_name, column_name, data_type, is_nullable, column_default,
                      is_identity, identity_generation
               from information_schema.columns where table_schema = %s
               order by table_name, ordinal_position""", (self.schema,)).fetchall()
        for c in cols:
            t = out.get(c["table_name"])
            if t:
                t.columns[c["column_name"]] = ColumnInfo(
                    c["column_name"], c["data_type"], c["is_nullable"] == "YES",
                    c["column_default"] is not None or c["is_identity"] == "YES",
                    c["identity_generation"] if c["is_identity"] == "YES" else None)
        fks = self.conn.execute(
            """select cl.relname as tbl, a.attname as col, fn.nspname as fschema,
                      fc.relname as ftbl, fa.attname as fcol
               from pg_constraint k
               join pg_class cl on cl.oid = k.conrelid
               join pg_namespace n on n.oid = cl.relnamespace
               join pg_class fc on fc.oid = k.confrelid
               join pg_namespace fn on fn.oid = fc.relnamespace
               join lateral unnest(k.conkey, k.confkey) as u(attnum, fattnum) on true
               join pg_attribute a on a.attrelid = k.conrelid and a.attnum = u.attnum
               join pg_attribute fa on fa.attrelid = k.confrelid and fa.attnum = u.fattnum
               where k.contype = 'f' and n.nspname = %s""", (self.schema,)).fetchall()
        for f in fks:
            t = out.get(f["tbl"])
            if t and f["col"] in t.columns:
                ci = t.columns[f["col"]]
                ci.fk_schema, ci.fk_table, ci.fk_column = f["fschema"], f["ftbl"], f["fcol"]
        pks = self.conn.execute(
            """select cl.relname as tbl, a.attname as col from pg_index i
               join pg_class cl on cl.oid = i.indrelid
               join pg_namespace n on n.oid = cl.relnamespace
               join pg_attribute a on a.attrelid = cl.oid and a.attnum = any(i.indkey)
               where i.indisprimary and n.nspname = %s""", (self.schema,)).fetchall()
        for p in pks:
            if p["tbl"] in out:
                out[p["tbl"]].pk.append(p["col"])
        pols = self.conn.execute(
            """select tablename, policyname, cmd, roles::text[] as roles, qual, with_check
               from pg_policies where schemaname = %s""", (self.schema,)).fetchall()
        for p in pols:
            if p["tablename"] in out:
                out[p["tablename"]].policies.append(dict(p))
        self._tables = out
        return out

    # -------------------------------------------------------------- values
    def _fk_value(self, col: ColumnInfo, avoid_owner: tuple[str, str] | None, table: str) -> Any:
        q = sql.SQL("select {fc} as v from {fs}.{ft}").format(
            fc=sql.Identifier(col.fk_column), fs=sql.Identifier(col.fk_schema), ft=sql.Identifier(col.fk_table))
        params: list[Any] = []
        if avoid_owner:
            owner_col, uid = avoid_owner
            q = q + sql.SQL(" where {fc} not in (select {c} from {s}.{t} where {oc} = %s)").format(
                fc=sql.Identifier(col.fk_column), c=sql.Identifier(col.name), s=sql.Identifier(self.schema),
                t=sql.Identifier(table), oc=sql.Identifier(owner_col))
            params.append(uid)
        row = self.conn.execute(q + sql.SQL(" limit 1"), params).fetchone()
        return row["v"] if row else None

    def synth_row(self, table: str, owner_col: str | None, owner_uid: str | None,
                  for_api: bool = False) -> dict[str, Any] | None:
        """Build a minimal valid row. Returns None if that is not possible."""
        info = self.tables()[table]
        row: dict[str, Any] = {}
        for name, col in info.columns.items():
            if name == owner_col:
                row[name] = owner_uid
                continue
            needed = name in info.pk or (not col.nullable and not col.has_default)
            if not needed:
                continue
            if col.identity == "ALWAYS":
                return None
            if col.fk_table:
                if col.fk_schema == "auth" and col.fk_table == "users":
                    row[name] = owner_uid
                    continue
                avoid = (owner_col, owner_uid) if owner_col and owner_uid else None
                v = self._fk_value(col, avoid, table)
                if v is None:
                    return None
                row[name] = str(v) if for_api else v
                continue
            row[name] = _synth_value(col.data_type, for_api)
            if row[name] is None:
                return None
        return row

    # ------------------------------------------------------------- canaries
    def insert_canary(self, table: str, owner_col: str | None, owner_uid: str | None) -> dict[str, Any] | None:
        row = self.synth_row(table, owner_col, owner_uid)
        if row is None:
            return None
        info = self.tables()[table]
        q = sql.SQL("insert into {s}.{t} ({cols}) values ({vals}) returning {pk}").format(
            s=sql.Identifier(self.schema), t=sql.Identifier(table),
            cols=sql.SQL(", ").join(map(sql.Identifier, row)),
            vals=sql.SQL(", ").join(sql.Placeholder() * len(row)),
            pk=sql.SQL(", ").join(map(sql.Identifier, info.pk)))
        try:
            got = self.conn.execute(q, list(row.values())).fetchone()
        except psycopg.Error:
            return None
        return {k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in got.items()}

    def delete_rows(self, table: str, pk: dict[str, Any]) -> None:
        cond = sql.SQL(" and ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in pk)
        self.conn.execute(sql.SQL("delete from {s}.{t} where ").format(
            s=sql.Identifier(self.schema), t=sql.Identifier(table)) + cond, list(pk.values()))

    def row_exists(self, table: str, pk: dict[str, Any]) -> bool:
        cond = sql.SQL(" and ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in pk)
        q = sql.SQL("select 1 from {s}.{t} where ").format(s=sql.Identifier(self.schema), t=sql.Identifier(table))
        return self.conn.execute(q + cond, list(pk.values())).fetchone() is not None

    def get_value(self, table: str, pk: dict[str, Any], column: str) -> Any:
        cond = sql.SQL(" and ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in pk)
        q = sql.SQL("select {c} as v from {s}.{t} where ").format(
            c=sql.Identifier(column), s=sql.Identifier(self.schema), t=sql.Identifier(table))
        row = self.conn.execute(q + cond, list(pk.values())).fetchone()
        return row["v"] if row else None

    def set_value(self, table: str, pk: dict[str, Any], column: str, value: Any) -> None:
        cond = sql.SQL(" and ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in pk)
        q = sql.SQL("update {s}.{t} set {c} = %s where ").format(
            c=sql.Identifier(column), s=sql.Identifier(self.schema), t=sql.Identifier(table))
        self.conn.execute(q + cond, [value, *pk.values()])

    def first_owned_row(self, table: str, owner_col: str, uid: str) -> dict[str, Any] | None:
        info = self.tables()[table]
        q = sql.SQL("select {pk} from {s}.{t} where {oc} = %s limit 1").format(
            pk=sql.SQL(", ").join(map(sql.Identifier, info.pk)), s=sql.Identifier(self.schema),
            t=sql.Identifier(table), oc=sql.Identifier(owner_col))
        row = self.conn.execute(q, (uid,)).fetchone()
        return {k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in row.items()} if row else None

    def clear_user_metadata(self, uid: str, original: Any) -> None:
        self.conn.execute("update auth.users set raw_user_meta_data = %s where id = %s",
                          (psycopg.types.json.Jsonb(original or {}), uid))

    def user_metadata(self, uid: str) -> Any:
        row = self.conn.execute("select raw_user_meta_data as m from auth.users where id = %s", (uid,)).fetchone()
        return row["m"] if row else {}

    # ---------------------------------------------------------------- stats
    def write_counters(self) -> dict[str, int]:
        self.conn.execute("select pg_stat_clear_snapshot()")
        row = self.conn.execute(
            """select coalesce(sum(n_tup_ins),0)::bigint as ins, coalesce(sum(n_tup_upd),0)::bigint as upd,
                      coalesce(sum(n_tup_del),0)::bigint as del
               from pg_stat_user_tables where schemaname = %s""", (self.schema,)).fetchone()
        return {"insert": int(row["ins"]), "update": int(row["upd"]), "delete": int(row["del"])}

    # ------------------------------------------------------------- splinter
    # --------------------------------------------------- function side effects
    def functions_executable_by(self, role: str) -> list[dict[str, Any]]:
        """Plain functions in the schema that `role` may EXECUTE (no triggers,
        aggregates, variadics or extension members)."""
        return self.conn.execute(
            """
            select p.proname as name, p.prosecdef as security_definer,
                   pg_get_function_identity_arguments(p.oid) as signature,
                   coalesce(array_agg(t.oid::regtype::text order by a.ord)
                            filter (where t.oid is not null), '{}') as arg_types,
                   coalesce(array_agg(t.typtype::text order by a.ord)
                            filter (where t.oid is not null), '{}') as arg_kinds,
                   coalesce(array_agg(t.oid order by a.ord) filter (where t.oid is not null), '{}') as arg_oids
            from pg_proc p
            join pg_namespace n on n.oid = p.pronamespace
            left join lateral unnest(p.proargtypes) with ordinality as a(typ, ord) on true
            left join pg_type t on t.oid = a.typ
            where n.nspname = %s and p.prokind = 'f' and p.provariadic = 0
              and p.prorettype <> 'trigger'::regtype and p.prorettype <> 'event_trigger'::regtype
              and has_function_privilege(%s, p.oid, 'EXECUTE')
              and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')
            group by p.oid, p.proname, p.prosecdef
            order by p.proname
            """, [self.schema, role]).fetchall()

    def _probe_arg(self, type_name: str, kind: str, type_oid: int, victim_uid: str | None) -> Any:
        if kind == "e":  # enum: its first label
            row = self.conn.execute("select enumlabel from pg_enum where enumtypid = %s order by enumsortorder limit 1",
                                    [type_oid]).fetchone()
            return row["enumlabel"] if row else None
        if type_name == "uuid":
            return victim_uid or str(uuid.uuid4())  # aim at the victim, as an attacker would
        if type_name in {"text", "character varying", "citext"}:
            return "rlsentry-probe@example.invalid"
        if type_name in {"integer", "smallint", "bigint", "numeric", "real", "double precision"}:
            return 1
        if type_name in {"json", "jsonb"}:
            return json.dumps({})
        return _synth_value(type_name, for_api=False)

    def call_rolled_back(self, fn: dict[str, Any], role: str, claims: dict[str, Any],
                         victim_uid: str | None = None, timeout_ms: int = 3000) -> dict[str, Any]:
        """Call `fn` as `role` inside a transaction that is ALWAYS rolled back,
        and report which tables it would have changed (pg_stat_xact_* counters
        cover exactly the current transaction)."""
        args = [self._probe_arg(t, k, o, victim_uid)
                for t, k, o in zip(fn["arg_types"], fn["arg_kinds"], fn["arg_oids"], strict=True)]
        call = sql.SQL("select {}.{}({})").format(
            sql.Identifier(self.schema), sql.Identifier(fn["name"]),
            sql.SQL(", ").join(sql.SQL("{}::{}").format(sql.Placeholder(), sql.SQL(t)) for t in fn["arg_types"]))
        out: dict[str, Any] = {"args": args, "signature": fn["signature"], "security_definer": fn["security_definer"]}
        with psycopg.connect(self.url, autocommit=False, row_factory=dict_row) as c:
            try:
                c.execute("select set_config('statement_timeout', %s, true), set_config('lock_timeout', '1000', true),"
                          " set_config('request.jwt.claims', %s, true)", [str(timeout_ms), json.dumps(claims)])
                c.execute(sql.SQL("set local role {}").format(sql.Identifier(role)))
                c.execute(call, args)
                c.execute("reset role")
                out["writes"] = [dict(r) for r in c.execute(
                    """select schemaname || '.' || relname as "table", n_tup_ins as ins, n_tup_upd as upd,
                              n_tup_del as del
                       from pg_stat_xact_all_tables where n_tup_ins + n_tup_upd + n_tup_del > 0
                       order by 1""").fetchall()]
                out["status"] = "ok"
            except psycopg.Error as e:
                out["status"] = "raised"
                out["sqlstate"] = e.sqlstate
                out["writes"] = []
            finally:
                c.rollback()
        return out

    def run_splinter(self, splinter_sql: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(splinter_sql).fetchall()  # noqa: S608 - static, vendored SQL
        return [dict(r) for r in rows]


def _synth_value(data_type: str, for_api: bool) -> Any:
    dt = data_type.lower()
    if dt in {"text", "character varying", "character", "citext"}:
        return CANARY_TEXT
    if dt == "uuid":
        return str(uuid.uuid4())
    if dt in {"integer", "smallint"}:
        return random.randint(1_000_000, 2_000_000_000)  # noqa: S311 - not security sensitive
    if dt in {"bigint", "numeric", "real", "double precision"}:
        return random.randint(10**12, 10**13)  # noqa: S311
    if dt == "boolean":
        return False
    if dt.startswith("timestamp"):
        return "2000-01-01T00:00:00Z" if for_api else "2000-01-01 00:00:00+00"
    if dt == "date":
        return "2000-01-01"
    if dt in {"json", "jsonb"}:
        return {} if for_api else psycopg.types.json.Jsonb({})
    return None
