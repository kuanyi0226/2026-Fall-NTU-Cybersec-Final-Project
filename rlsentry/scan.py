"""run_scan(): the M1 -> M5 pipeline shared by the CLI and the GitHub Action."""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .db import Database
from .discovery import discover
from .findings import build_findings
from .identities import AuthError, Identity, sign_in
from .models import Observation, Outcome, ScanResult
from .policy import ExpectedPolicy, ObjectPolicy
from .probe import Prober
from .recon import run_recon
from .safety import LOCAL_HOSTS, SafeClient, SafetyPolicy
from .whitebox import run_splinter

log = logging.getLogger("rlsentry")

PROFILES = ("audit", "dev", "ci")


@dataclass
class Credentials:
    email: str
    password: str = field(repr=False)


@dataclass
class ScanConfig:
    profile: str = "audit"
    app_url: str | None = None
    api_url: str | None = None
    anon_key: str | None = field(default=None, repr=False)
    policy_file: str | None = None
    db_url: str | None = field(default=None, repr=False)
    user_a: Credentials | None = None
    user_b: Credentials | None = None
    allowed_hosts: set[str] = field(default_factory=set)
    include: str | None = None
    exclude: str | None = None
    rate_per_sec: float | None = None
    splinter: bool = True


class ScanError(RuntimeError):
    pass


def _rate_for(cfg: ScanConfig, url: str) -> float:
    if cfg.rate_per_sec is not None:
        return cfg.rate_per_sec
    from urllib.parse import urlsplit
    return 200.0 if (urlsplit(url).hostname or "") in LOCAL_HOSTS else 10.0


def run_scan(cfg: ScanConfig) -> ScanResult:
    if cfg.profile not in PROFILES:
        raise ScanError(f"unknown profile {cfg.profile!r}")
    started = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    read_only = cfg.profile == "audit"
    target = cfg.app_url or cfg.api_url or "?"
    client = SafeClient(SafetyPolicy(read_only=read_only, allowed_hosts=cfg.allowed_hosts,
                                     rate_per_sec=_rate_for(cfg, target)))
    result = ScanResult(target=target, profile=cfg.profile, started_at=started_at, duration_s=0)
    observations: list[Observation] = []
    db: Database | None = None
    prober: Prober | None = None
    try:
        # ---------------------------------------------------------- M1 Recon
        api_url, key = cfg.api_url, cfg.anon_key
        if cfg.app_url:
            rec = run_recon(client, cfg.app_url)
            api_url = (api_url or rec.api_url or "").rstrip("/") or None
            key = key or rec.anon_key
            secret = rec.secret_keys
            observations.append(Observation(
                "bundle", "recon.secret_key", Outcome.ALLOWED if secret else Outcome.DENIED, bool(secret),
                f"{len(rec.scripts)} scripts scanned; keys found: {[k.kind for k in rec.keys]}",
                {"keys": [{"kind": k.kind, "key": k.masked, "file": k.where} for k in rec.keys],
                 "scripts": rec.scripts}))
            result.stats["recon"] = {"scripts": len(rec.scripts), "tables_in_bundle": sorted(rec.tables),
                                     "rpcs_in_bundle": sorted(rec.rpcs), "api_url": api_url}
            hints, rpc_hints = rec.tables, rec.rpcs
        else:
            hints, rpc_hints = set(), set()
        if not api_url or not key:
            raise ScanError("Could not determine the Supabase API URL and anon key. "
                            "Pass --api-url and set RLSENTRY_ANON_KEY, or give --app-url.")

        # ------------------------------------------------------- identities
        anon = Identity("anon")
        users: dict[str, Identity] = {}
        for name, cred in (("user_a", cfg.user_a), ("user_b", cfg.user_b)):
            if cred:
                try:
                    users[name] = sign_in(client, api_url, key, name, cred.email, cred.password)
                except AuthError as e:
                    result.notes.append(str(e))
        if len(users) < 2:
            result.notes.append("Fewer than two test users: cross-user checks were skipped or reduced.")

        # ------------------------------------------------------ M2 Discovery
        disc = discover(client, api_url, key, [u.token for u in users.values() if u.token], hints, rpc_hints)
        inc = re.compile(cfg.include) if cfg.include else None
        exc = re.compile(cfg.exclude) if cfg.exclude else None

        def wanted(n: str) -> bool:
            return (not inc or inc.search(n) is not None) and (not exc or exc.search(n) is None)

        disc.relations = {n: r for n, r in disc.relations.items() if wanted(n)}
        disc.rpcs = {n: r for n, r in disc.rpcs.items() if wanted(n)}
        result.stats["discovery"] = {"source": disc.source, "relations": len(disc.relations),
                                     "rpcs": len(disc.rpcs)}

        # -------------------------------------------------- database (dev/ci)
        write_mode = not read_only and bool(cfg.db_url)
        if not read_only and cfg.db_url:
            client.check_db_url(cfg.db_url)
            db = Database(cfg.db_url)
        elif not read_only:
            result.notes.append("No --db-url: write probes and splinter skipped (read probes only).")

        policy = ExpectedPolicy.load(cfg.policy_file)
        result.stats["policy"] = policy.source
        policies: dict[str, ObjectPolicy] = {}
        for name, rel in disc.relations.items():
            fk_owner = None
            if db and name in db.tables():
                info = db.tables()[name]
                rel.kind = info.kind
                rel.columns = rel.columns or list(info.columns)
                # e.g. profiles.id references auth.users(id): that column is the owner
                fk_owner = next((c for c, ci in info.columns.items()
                                 if ci.fk_schema == "auth" and ci.fk_table == "users"), None)
            policies[name] = policy.for_object(name, rel.columns, fk_owner)

        # --------------------------------------------------------- M3 Probe
        prober = Prober(client, api_url, key, policy, disc, anon, users.get("user_a"), users.get("user_b"),
                        db=db, write_probes=write_mode)
        rels = [(disc.relations[n], policies[n]) for n in sorted(disc.relations)]
        for rel, pol in rels:
            prober.probe_reads(rel, pol)
            if write_mode:
                prober.probe_writes(rel, pol)
            prober._flush(prober._pending_cleanup)   # this object's canaries go before the next object
        prober.probe_rpcs()
        if write_mode:
            prober.probe_metadata_escalation(rels)
            prober.probe_tenant_escape(rels)
            prober.probe_function_side_effects(wanted)
        observations.extend(prober.observations)

        # ------------------------------------------------------ M4 Whitebox
        lints = []
        if db and cfg.splinter:
            try:
                lints = [li for li in run_splinter(cfg.db_url) if wanted(li.object.split("/")[-1])]
            except Exception as e:  # noqa: BLE001 - splinter is optional context
                result.notes.append(f"splinter failed: {e}")

        # -------------------------------------------------------- M5 Report
        whitebox_ran = bool(db and cfg.splinter and not any(n.startswith('splinter failed') for n in result.notes))
        findings, lint_only = build_findings(api_url, observations, policies, lints, whitebox_ran)
        result.stats["whitebox"] = "splinter" if whitebox_ran else "not run"
        result.findings, result.lint_only, result.lints = findings, lint_only, lints
        result.observations = observations
        result.target = api_url if not cfg.app_url else f"{cfg.app_url} -> {api_url}"
    finally:
        if prober:
            removed = prober.cleanup()
            result.stats["canaries_removed_at_end"] = removed
        if db:
            db.close()
        result.stats["http"] = client.stats()
        client.close()
        result.duration_s = time.monotonic() - started
    return result
