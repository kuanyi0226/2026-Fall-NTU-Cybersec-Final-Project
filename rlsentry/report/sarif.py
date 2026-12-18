"""SARIF 2.1.0 output, uploaded to GitHub code scanning by the Action."""

from __future__ import annotations

from typing import Any

from ..findings import RULES
from ..models import ScanResult

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def render_sarif(result: ScanResult, artifact_uri: str = "supabase/migrations") -> dict[str, Any]:
    used = {f.rule_id for f in result.findings}
    rules = []
    for check, r in RULES.items():
        if r.rule_id not in used:
            continue
        rules.append({
            "id": r.rule_id,
            "name": check,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.why},
            "properties": {"security-severity": SCORE[r.severity.value], "tags": ["security", "supabase", "rls"]},
        })
    results = []
    for f in result.findings:
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity.value],
            "message": {"text": f"{f.title} on `{f.object}` ({f.source}). {f.actual}. Fix:\n{f.fix_sql}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}},
                           "logicalLocations": [{"name": f.object, "kind": "object"}]}],
            "partialFingerprints": {"rlsentry/v1": f.cell},
            "properties": {"object": f.object, "check": f.check, "source": f.source},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RLSentry", "version": "0.1.0",
                                "informationUri": "https://github.com/", "rules": rules}},
            "results": results,
        }],
    }
