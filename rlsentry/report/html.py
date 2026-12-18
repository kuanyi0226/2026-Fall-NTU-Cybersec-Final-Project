"""Self-contained HTML report. Every value is HTML-escaped by Jinja2
autoescape: object names come from the target and must be treated as hostile.
"""

from __future__ import annotations

from collections import defaultdict

from jinja2 import Environment, PackageLoader, select_autoescape

from ..findings import rule_zh
from ..models import ScanResult

MATRIX_CHECKS = [
    ("anon.select", "anon 讀"), ("anon.insert", "anon 增"), ("anon.update", "anon 改"), ("anon.delete", "anon 刪"),
    ("auth.select_others", "讀他人"), ("auth.insert_spoof", "冒名增"), ("auth.update_others", "改他人"),
    ("auth.update_owner_change", "轉移擁有者"), ("auth.delete_others", "刪他人"),
    ("auth.update_protected", "改權限欄位"), ("auth.metadata_escalation", "metadata 提權"),
    ("auth.insert", "登入者增"), ("auth.select_cross_tenant", "跨租戶讀"), ("auth.tenant_escape", "租戶逃逸"),
    ("rpc.anon", "函式 anon"), ("rpc.auth_others", "函式 他人"),
]


def _env() -> Environment:
    env = Environment(loader=PackageLoader("rlsentry.report", "templates"),
                      autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["zh"] = rule_zh
    return env


def render_html(result: ScanResult) -> str:
    cells: dict[str, dict[str, str]] = defaultdict(dict)
    for o in result.observations:
        if o.object == "bundle":
            continue
        state = "skip" if o.outcome.value in ("skipped", "error") else (
            "vuln" if o.violation else ("ok-allowed" if o.outcome.value == "allowed" else "ok"))
        cells[o.object][o.check] = state
    used = [c for c in MATRIX_CHECKS if any(c[0] in row for row in cells.values())]
    data = result.to_dict()
    return _env().get_template("report.html").render(
        r=data, matrix=dict(sorted(cells.items())), columns=used)
