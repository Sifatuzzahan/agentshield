"""Output formats: text, json, sarif, markdown, html."""

from __future__ import annotations

import html
import json
from typing import Dict, List

from . import __version__
from .models import SEVERITIES, Finding, ScanResult
from .rules import RULES

FORMATS = ("text", "json", "sarif", "markdown", "html")

_ANSI = {
    "critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2",
    "bold": "1", "green": "32", "yellow": "33", "dim": "2",
}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
_GRADE_COLOR = {"A": "green", "B": "green", "C": "yellow", "D": "yellow", "F": "critical"}


def _paint(text: str, style: str, color: bool) -> str:
    if not color:
        return text
    return "\033[%sm%s\033[0m" % (_ANSI[style], text)


def _counts_line(result: ScanResult) -> str:
    counts = result.counts()
    return " | ".join("%d %s" % (counts[s], s) for s in reversed(SEVERITIES))


# --------------------------------------------------------------------------- text


def render_text(result: ScanResult, color: bool = False) -> str:
    lines: List[str] = []
    lines.append(_paint("AgentShield v%s" % __version__, "bold", color) + " - AI agent & MCP security scan")
    lines.append("")
    lines.append("Scanned %d file(s), %d MCP server(s)" % (len(result.files), result.servers))
    for error in result.errors:
        lines.append(_paint("warning: %s" % error, "yellow", color))
    if not result.files and not result.errors:
        lines.append("No MCP or agent config files found. Pass a file path, or use --auto to check your home directory.")
    lines.append("")

    if not result.findings:
        if result.files:
            lines.append(_paint("No issues found.", "green", color))
            lines.append("")
    else:
        grouped: Dict[str, List[Finding]] = {}
        for finding in result.findings:
            grouped.setdefault(finding.file, []).append(finding)
        for file, items in grouped.items():
            lines.append(_paint(file, "bold", color))
            for f in items:
                badge = _paint("[%s]" % f.severity.upper().ljust(8), f.severity, color)
                where = f.server if f.server else "(file)"
                lines.append("  %s %s  %s  (line %d)" % (badge, f.rule_id, where, f.line))
                lines.append("      %s" % f.message)
                lines.append(_paint("      Fix: %s" % f.fix, "dim", color))
            lines.append("")

    lines.append("Summary: " + _counts_line(result))
    grade = result.grade
    lines.append(
        "Security score: %s (grade %s)"
        % (_paint("%d/100" % result.score, _GRADE_COLOR[grade], color), _paint(grade, _GRADE_COLOR[grade], color))
    )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- json


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "agentshield",
        "version": __version__,
        "summary": {
            "files_scanned": len(result.files),
            "servers_scanned": result.servers,
            "score": result.score,
            "grade": result.grade,
            "counts": result.counts(),
        },
        "files": result.files,
        "errors": result.errors,
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


# --------------------------------------------------------------------------- sarif


def render_sarif(result: ScanResult) -> str:
    rule_ids = list(RULES.keys())
    rules = []
    for meta in RULES.values():
        rules.append(
            {
                "id": meta.id,
                "name": meta.title.replace(" ", "").replace("/", ""),
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "help": {"text": meta.fix},
                "defaultConfiguration": {"level": _SARIF_LEVEL[meta.severity]},
                "properties": {
                    "security-severity": _SARIF_SCORE[meta.severity],
                    "tags": ["security", "mcp", "ai-agent"],
                },
            }
        )
    results = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_ids.index(f.rule_id),
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": ("[%s] %s" % (f.server, f.message)) if f.server else f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "server": f.server},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AgentShield", "version": __version__, "rules": rules}}, "results": results}],
    }
    return json.dumps(sarif, indent=2) + "\n"


# --------------------------------------------------------------------------- markdown


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult) -> str:
    lines = ["# AgentShield report", ""]
    lines.append("- Files scanned: **%d**" % len(result.files))
    lines.append("- MCP servers scanned: **%d**" % result.servers)
    lines.append("- Security score: **%d/100 (grade %s)**" % (result.score, result.grade))
    lines.append("- Findings: " + _counts_line(result))
    lines.append("")
    for error in result.errors:
        lines.append("> warning: %s" % error)
    if result.errors:
        lines.append("")
    if not result.findings:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"
    lines.append("| Severity | Rule | Server | Location | Issue | Fix |")
    lines.append("|---|---|---|---|---|---|")
    for f in result.findings:
        lines.append(
            "| %s | %s | %s | %s:%d | %s | %s |"
            % (f.severity.upper(), f.rule_id, _md(f.server or "-"), _md(f.file), f.line, _md(f.message), _md(f.fix))
        )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- html

_HTML_CSS = """
:root{--bg:#f6f8fa;--card:#ffffff;--text:#1f2328;--muted:#59636e;--border:#d1d9e0;
--critical:#82071e;--high:#cf222e;--medium:#9a6700;--low:#0969da;--info:#59636e}
@media (prefers-color-scheme: dark){:root{--bg:#0d1117;--card:#151b23;--text:#f0f6fc;--muted:#9198a1;
--border:#3d444d;--critical:#ff8182;--high:#ff7b72;--medium:#e3b341;--low:#58a6ff;--info:#9198a1}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:920px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}
.sub{color:var(--muted);margin:0 0 24px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px 20px;margin-bottom:14px}
.score{display:flex;gap:24px;align-items:center;flex-wrap:wrap}
.big{font-size:48px;font-weight:700;line-height:1}
.grade{font-size:20px;font-weight:600;color:var(--muted)}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}
.pill{border:1px solid var(--border);border-radius:999px;padding:2px 12px;font-size:13px}
.badge{display:inline-block;font-size:12px;font-weight:700;letter-spacing:.04em;padding:2px 9px;border-radius:6px;
border:1px solid currentColor}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.meta{color:var(--muted);font-size:13px;margin-top:6px}
.fix{margin-top:8px;padding-top:8px;border-top:1px dashed var(--border);font-size:14px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
"""


def render_html(result: ScanResult) -> str:
    esc = html.escape
    counts = result.counts()
    parts = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>AgentShield report</title><style>%s</style></head><body><main>" % _HTML_CSS,
        "<h1>AgentShield report</h1>",
        '<p class="sub">AI agent &amp; MCP security scan &middot; v%s</p>' % esc(__version__),
        '<div class="card"><div class="score">',
        '<div><div class="big">%d<span class="grade"> / 100 &middot; grade %s</span></div></div>'
        % (result.score, esc(result.grade)),
        "<div>Scanned %d file(s), %d MCP server(s)</div></div>" % (len(result.files), result.servers),
        '<div class="counts">',
    ]
    for sev in reversed(SEVERITIES):
        parts.append('<span class="pill %s">%d %s</span>' % (sev, counts[sev], sev))
    parts.append("</div></div>")
    for error in result.errors:
        parts.append('<div class="card medium">warning: %s</div>' % esc(error))
    if not result.findings:
        parts.append('<div class="card">No issues found.</div>')
    for f in result.findings:
        parts.append(
            '<div class="card"><span class="badge %s">%s</span> <strong>%s</strong> &middot; %s'
            % (f.severity, esc(f.severity.upper()), esc(f.rule_id), esc(f.title))
        )
        parts.append("<div>%s</div>" % esc(f.message))
        parts.append(
            '<div class="meta">server: <code>%s</code> &middot; <code>%s:%d</code></div>'
            % (esc(f.server or "-"), esc(f.file), f.line)
        )
        parts.append('<div class="fix"><strong>Fix:</strong> %s</div></div>' % esc(f.fix))
    parts.append("</main></body></html>")
    return "".join(parts) + "\n"


def render(result: ScanResult, fmt: str, color: bool = False) -> str:
    if fmt == "text":
        return render_text(result, color)
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    if fmt == "markdown":
        return render_markdown(result)
    if fmt == "html":
        return render_html(result)
    raise ValueError("unknown format: %s" % fmt)
