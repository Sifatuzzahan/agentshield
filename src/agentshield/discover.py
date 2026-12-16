"""Locate well-known MCP client configuration files."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List


def known_config_paths() -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        home / ".codex" / "config.toml",
        home / ".vscode" / "mcp.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Code" / "User" / "mcp.json",
        home / ".config" / "zed" / "settings.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        base = Path(appdata)
        candidates += [
            base / "Claude" / "claude_desktop_config.json",
            base / "Code" / "User" / "mcp.json",
            base / "Zed" / "settings.json",
        ]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        packages = Path(local) / "Packages"
        if packages.is_dir():
            candidates += list(packages.glob("Claude_*/LocalCache/Roaming/Claude/claude_desktop_config.json"))
    cwd = Path.cwd()
    candidates += [cwd / ".mcp.json", cwd / ".cursor" / "mcp.json", cwd / ".vscode" / "mcp.json"]

    found: List[Path] = []
    seen = set()
    for path in candidates:
        try:
            if path.is_file():
                key = os.path.realpath(path)
                if key not in seen:
                    seen.add(key)
                    found.append(path)
        except OSError:
            continue
    return found
