"""File discovery, parsing and rule execution."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Sequence, Tuple

from .models import Finding, ScanResult, SEVERITY_RANK
from .rules import RULES, Server, injection_issues, run_rules

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

KNOWN_CONFIG_NAMES = {
    "mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json",
    "cline_mcp_settings.json", "mcp-config.json",
}
TEXT_RULE_NAMES = {
    "agents.md", "claude.md", "gemini.md", "skill.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md",
}
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache",
    ".pytest_cache", "site-packages", ".idea",
}
SERVER_KEYS = {"mcpservers", "servers", "mcp_servers", "context_servers"}
MAX_EXPLICIT_BYTES = 2_000_000
MAX_DISCOVERED_BYTES = 512_000
MAX_FILES = 50_000
_MCP_HINT = re.compile(r"mcp[_-]?servers|context_servers|\"servers\"\s*:", re.I)


# --------------------------------------------------------------------------- parsing


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code style JSON)."""
    out: List[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def parse_config(text: str, suffix: str) -> Any:
    if suffix == ".toml":
        if tomllib is None:
            raise ValueError("TOML files need Python 3.11 or newer")
        return tomllib.loads(text)
    text = text.lstrip("\ufeff")
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(strip_jsonc(text))


def extract_servers(data: Any) -> Iterator[Tuple[str, Dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    for key, value in data.items():
        if str(key).lower() in SERVER_KEYS:
            if isinstance(value, dict) and value and all(isinstance(v, dict) for v in value.values()):
                for name, cfg in value.items():
                    yield str(name), cfg
                continue
            if isinstance(value, list) and value and all(isinstance(v, dict) and "name" in v for v in value):
                for cfg in value:
                    yield str(cfg["name"]), cfg
                continue
        if isinstance(value, dict):
            for item in extract_servers(value):
                yield item


def _line_of(text: str, name: str) -> int:
    needles = ('"%s"' % name, "mcp_servers.%s" % name, "mcp_servers.\"%s\"" % name)
    for number, line in enumerate(text.splitlines(), start=1):
        if any(needle in line for needle in needles):
            return number
    return 1


def _display_path(path: Path) -> str:
    try:
        rel = os.path.relpath(path)
        if not rel.startswith(".."):
            return rel.replace("\\", "/")
    except ValueError:
        pass
    return str(path).replace("\\", "/")


# --------------------------------------------------------------------------- collection


def _collect(paths: Sequence[str], result: ScanResult) -> Iterator[Tuple[Path, bool]]:
    count = 0
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_file():
            yield path, True
        elif path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in files:
                    count += 1
                    if count > MAX_FILES:
                        result.errors.append("Stopped after %d files; pass a narrower path." % MAX_FILES)
                        return
                    yield Path(root) / name, False
        else:
            result.errors.append("Path not found: %s" % raw)


def _add_rule_finding(result: ScanResult, rule_id: str, message: str, severity: str, file: str, server: str = "") -> None:
    meta = RULES[rule_id]
    result.findings.append(Finding(meta.id, meta.title, severity, message, file, server, 1, meta.fix))


def _scan_file(path: Path, explicit: bool, result: ScanResult) -> None:
    name, suffix = path.name.lower(), path.suffix.lower()
    is_text_rule = name in TEXT_RULE_NAMES or suffix == ".mdc"
    is_config_ext = suffix in (".json", ".jsonc", ".toml")
    if not explicit and not is_text_rule and not is_config_ext:
        return
    display = _display_path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        result.errors.append("%s: %s" % (display, exc))
        return
    if size > (MAX_EXPLICIT_BYTES if explicit else MAX_DISCOVERED_BYTES):
        if explicit:
            result.errors.append("%s: file is too large to scan" % display)
        return
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.errors.append("%s: %s" % (display, exc))
        return

    if is_text_rule or (explicit and not is_config_ext):
        result.files.append(display)
        for message, severity in injection_issues(text):
            _add_rule_finding(result, "AS007", message, severity, display)
        return

    if not explicit and name not in KNOWN_CONFIG_NAMES and not _MCP_HINT.search(text):
        return
    try:
        data = parse_config(text, suffix)
    except (ValueError, UnicodeError) as exc:
        if explicit or name in KNOWN_CONFIG_NAMES:
            result.errors.append("%s: could not parse (%s)" % (display, exc))
        return

    servers: List[Tuple[str, Dict[str, Any]]] = []
    seen = set()
    for server_name, cfg in extract_servers(data):
        key = (server_name, json.dumps(cfg, sort_keys=True, default=str))
        if key not in seen:
            seen.add(key)
            servers.append((server_name, cfg))

    result.files.append(display)
    result.servers += len(servers)
    if servers and os.name == "posix":
        try:
            if path.stat().st_mode & 0o002:
                _add_rule_finding(
                    result, "AS013", "Config file is writable by every user on this system", "medium", display
                )
        except OSError:
            pass
    for server_name, cfg in servers:
        server = Server(server_name, cfg, display, _line_of(text, server_name))
        result.findings.extend(run_rules(server))


def scan(paths: Sequence[str]) -> ScanResult:
    result = ScanResult()
    visited = set()
    for path, explicit in _collect(paths, result):
        real = os.path.realpath(path)
        if real in visited:
            continue
        visited.add(real)
        _scan_file(path, explicit, result)
    result.findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
    return result
