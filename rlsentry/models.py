"""Data model shared by every stage of a scan.

findings.json is the contract between the scanner, the report renderers and
the benchmark: see schema/finding.schema.json.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from . import __version__


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Outcome(str, Enum):
    ALLOWED = "allowed"      # the action worked
    DENIED = "denied"        # the action was refused or matched no rows
    SKIPPED = "skipped"      # not run (profile, missing identity, no data ...)
    ERROR = "error"          # unexpected response


@dataclass
class Observation:
    """One probe: who tried what on which object, and what happened."""

    object: str              # table/view name, "rpc/<fn>" or "bundle"
    check: str               # e.g. "anon.select", "auth.update_others"
    outcome: Outcome
    violation: bool = False  # outcome is wider than the expected policy
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def cell(self) -> str:
        return f"{self.object}:{self.check}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        d["cell"] = self.cell
        return d


@dataclass
class Finding:
    rule_id: str
    title: str
    object: str
    check: str
    severity: Severity
    source: str              # "probe-only" | "confirmed" | "probe" (no splinter) | "recon"
    description: str
    evidence: dict[str, Any]
    repro_curl: str
    fix_sql: str
    expected: str = ""
    actual: str = ""
    lints: list[str] = field(default_factory=list)

    @property
    def cell(self) -> str:
        return f"{self.object}:{self.check}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["cell"] = self.cell
        return d


@dataclass
class LintItem:
    """A splinter (Supabase Security Advisor) result."""

    name: str
    level: str
    object: str
    title: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    profile: str
    started_at: str
    duration_s: float
    findings: list[Finding] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    lints: list[LintItem] = field(default_factory=list)
    lint_only: list[LintItem] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "rlsentry",
            "version": __version__,
            "target": self.target,
            "profile": self.profile,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 2),
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "observations": [o.to_dict() for o in self.observations],
            "lints": [x.to_dict() for x in self.lints],
            "lint_only": [x.to_dict() for x in self.lint_only],
            "stats": self.stats,
            "notes": self.notes,
        }

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            by_sev[f.severity.value] += 1
        return {
            "findings": len(self.findings),
            "by_severity": by_sev,
            "probe_only": sum(1 for f in self.findings if f.source == "probe-only"),
            "confirmed": sum(1 for f in self.findings if f.source == "confirmed"),
            "lint_only": len(self.lint_only),
            "objects_tested": len({o.object for o in self.observations}),
            "checks_run": sum(1 for o in self.observations if o.outcome != Outcome.SKIPPED),
        }
