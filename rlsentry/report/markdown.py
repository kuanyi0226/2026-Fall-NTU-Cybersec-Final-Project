"""Short Markdown summary, for the GitHub Actions job summary or a PR comment."""

from __future__ import annotations

from ..findings import rule_zh
from ..models import ScanResult


def _cell(text: str) -> str:
    # object names come from the target: keep them from breaking the table or injecting markup
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'").replace("\n", " ")


def render_markdown(res: ScanResult, new_cells: set[str] | None = None) -> str:
    s = res.summary()
    sev = s["by_severity"]
    head = "✅ RLSentry: no access-control findings" if not res.findings else \
        f"🚨 RLSentry: {s['findings']} finding(s)"
    cmp = (f"probe-only {s['probe_only']} · lint-only {s['lint_only']}" if res.stats.get("whitebox") == "splinter"
           else "splinter not run")
    lines = [f"## {head}", "",
             f"profile `{res.profile}` · {s['checks_run']} checks on {s['objects_tested']} objects · "
             f"{res.duration_s:.1f} s · critical {sev['critical']} · high {sev['high']} · medium {sev['medium']} · "
             f"{cmp}", ""]
    if res.findings:
        lines += ["| | Severity | Rule | Object | 說明 | Source |", "| --- | --- | --- | --- | --- | --- |"]
        for f in res.findings:
            mark = "🆕" if new_cells is not None and f.cell in new_cells else ""
            lines.append(f"| {mark} | {f.severity.value} | `{f.rule_id}` | `{_cell(f.object)}` | "
                         f"{_cell(rule_zh(f.check))} | {f.source} |")
        if new_cells is not None:
            lines += ["", f"🆕 = not in the baseline ({len(new_cells)} new)."]
    lines += ["", "Full report (evidence, repro, fix SQL): the `rlsentry-report` artifact → `report.html`."]
    return "\n".join(lines) + "\n"
