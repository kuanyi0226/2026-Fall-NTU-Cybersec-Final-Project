"""M5 Report: HTML, JSON, SARIF and Markdown renderers. They only read ScanResult data."""

from .html import render_html
from .markdown import render_markdown
from .sarif import render_sarif

__all__ = ["render_html", "render_markdown", "render_sarif"]
