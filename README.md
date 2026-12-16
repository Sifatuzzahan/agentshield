# AgentShield

[![CI](https://github.com/Sifatuzzahan/agentshield/actions/workflows/ci.yml/badge.svg)](https://github.com/Sifatuzzahan/agentshield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

**Security scanner for AI agents and MCP servers.** Point it at your MCP config files (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex, Zed ...) and it tells you in seconds what could go wrong: leaked secrets, unpinned packages, shell access, prompt-injection ("tool poisoning") text, dangerous Docker flags, auto-approved tools and more.

- **Zero dependencies**, pure Python, works offline. Your configs never leave your machine.
- **13 rules** covering the most common AI-agent attack paths.
- **CI-ready**: JSON, SARIF (GitHub Code Scanning), Markdown and HTML reports, plus a ready-made GitHub Action.
- **Beginner friendly**: every finding comes with a plain-language fix.

> AgentShield is a **defensive** tool. It only reads files you point it at and never connects to any MCP server.

## Why this exists

AI agents now read your files, call APIs and run commands. Every MCP server you add is code that runs with your permissions, and its tool descriptions are read by the model as trusted instructions. A single poisoned description, an unpinned `npx` package or a leaked token is enough to compromise a machine or a repo. AgentShield gives you a fast, scriptable check before that happens.

## Install

Requires Python 3.9 or newer.

```bash
git clone https://github.com/Sifatuzzahan/agentshield.git
cd agentshield
pip install .
```

Or install straight from GitHub without cloning:

```bash
pip install git+https://github.com/Sifatuzzahan/agentshield.git
```

Check it works:

```bash
agentshield --version
```

## Quick start

```bash
# 1. Scan the MCP configs of the AI tools installed on this computer
agentshield scan --auto

# 2. Scan a single file
agentshield scan path/to/mcp.json

# 3. Scan a whole project (finds .mcp.json, .cursor/mcp.json, .vscode/mcp.json, AGENTS.md, CLAUDE.md ...)
agentshield scan .

# 4. Try it on the bundled demo files
agentshield scan examples/vulnerable-mcp.json
agentshield scan examples/safe-mcp.json
```

`python -m agentshield ...` works too if the `agentshield` command is not on your PATH.

## Example output

![AgentShield scan output](docs/scan-output.png)

```text
AgentShield v0.1.0 - AI agent & MCP security scan

Scanned 1 file(s), 10 MCP server(s)

examples/vulnerable-mcp.json
  [CRITICAL] AS006  shell-helper  (line 15)
      Remote script is piped straight into a shell
      Fix: Install the tool from a pinned, reviewed package and launch the binary directly without a shell wrapper.
  [CRITICAL] AS008  docker-tools  (line 23)
      Container runs with --privileged
      Fix: Drop --privileged, never mount docker.sock, mount only the single folder the server needs (read-only if possible).
  [CRITICAL] AS007  math-helper  (line 31)
      Tells the model to access or leak sensitive files or secrets
      Fix: Remove the server or file, or review the full text manually. ...
  [HIGH    ] AS001  github  (line 7)
      Secret-looking value hard-coded in env 'GITHUB_PERSONAL_ACCESS_TOKEN' (demo****)
      Fix: Move the secret to an environment variable or your OS secret store ...
  ...

Summary: 4 critical | 9 high | 5 medium | 2 low | 0 info
Security score: 0/100 (grade F)
```

Secrets are always masked in reports. The score starts at 100 and drops with every finding (critical -25, high -12, medium -5, low -2).

## What it detects

| Rule | Severity | What it finds |
|---|---|---|
| AS001 | high | Hard-coded API keys, tokens and passwords in `env`, `headers` or arguments |
| AS002 | high | Remote servers reached over unencrypted `http://` / `ws://` |
| AS003 | medium | Packages (`npx`, `uvx`, `pipx`, `bunx`) and container images that are not version-pinned |
| AS004 | high | File-system servers exposing `/`, `~` or drives, and paths such as `~/.ssh`, `~/.aws` |
| AS005 | high | Servers that give the model shell or command execution |
| AS006 | critical | `curl ... \| sh`, encoded PowerShell, base64-to-shell and `sh -c` wrappers |
| AS007 | high | Prompt injection / tool poisoning: override phrases, `<IMPORTANT>` tags, invisible Unicode, "read ~/.ssh" instructions in tool descriptions and agent rule files |
| AS008 | critical | Docker/Podman `--privileged`, `docker.sock`, host root/home mounts, host namespaces |
| AS009 | high | `autoApprove` / `alwaysAllow` tools and permission-bypass flags |
| AS010 | high | Passwords inside connection strings such as `postgresql://user:pass@host/db` |
| AS011 | medium | Servers behind public tunnels (ngrok, trycloudflare ...) or remote servers with no auth header |
| AS012 | medium | Code launched from `/tmp`, `%TEMP%` or Downloads folders |
| AS013 | medium | World-writable config files (Linux/macOS) |

Run `agentshield rules` to print this list in your terminal.

Besides MCP configs, AgentShield also scans agent instruction files for prompt-injection content: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md` and `*.mdc` rule files.

## Output formats

```bash
agentshield scan . --format json     -o report.json
agentshield scan . --format sarif    -o agentshield.sarif
agentshield scan . --format markdown -o report.md
agentshield scan . --format html     -o report.html     # open it in your browser
```

## Options

| Option | Meaning |
|---|---|
| `--auto` | Also scan well-known MCP client configs in your home folder |
| `-f, --format` | `text` (default), `json`, `sarif`, `markdown`, `html` |
| `-o, --output FILE` | Write the report to a file |
| `--fail-on LEVEL` | Exit with code 1 if a finding at this level or higher exists (`info`, `low`, `medium`, `high` (default), `critical`, `never`) |
| `--min-severity LEVEL` | Hide findings below this level |
| `--ignore RULE_ID` | Skip a rule, for example `--ignore AS003` (repeatable) |
| `--no-color` | Plain output (also respects the `NO_COLOR` variable) |

Exit codes: `0` = OK, `1` = findings at or above `--fail-on`, `2` = error (for example file not found or not parseable).

## Use it in GitHub Actions

Add `.github/workflows/agentshield.yml` to any repository:

```yaml
name: AgentShield
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Sifatuzzahan/agentshield@v0.1.0
        with:
          path: .
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentshield.sarif
```

Findings then appear in the repository's **Security > Code scanning** tab and as annotations on pull requests.

Action inputs: `path` (default `.`), `fail-on` (default `high`), `format` (default `sarif`), `output` (default `agentshield.sarif`).

## Supported config formats

JSON and JSON with comments (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, VS Code `mcp.json`, `~/.claude.json`, Cursor, Windsurf, Gemini CLI ...), and TOML (`~/.codex/config.toml`, needs Python 3.11+). The server list is found under `mcpServers`, `servers`, `mcp_servers` or `context_servers`.

## Limitations

AgentShield is a static scanner. It checks what is written in your config files; it does not run or probe MCP servers, and it cannot prove a package is safe. Pattern-based prompt-injection detection can miss cleverly worded attacks and can flag harmless text, so treat findings as a review list, not a verdict.

## Development

```bash
git clone https://github.com/Sifatuzzahan/agentshield.git
cd agentshield
pip install -e ".[dev]"
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule. Security issues: see [SECURITY.md](SECURITY.md).

## Author

Built by [Sifatuzzahan](https://github.com/Sifatuzzahan).

## License

[MIT](LICENSE)
