"""Detection rules for AI agent / MCP server configurations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple, Union
from urllib.parse import urlparse

from .models import Finding

CheckResult = List[Union[str, Tuple[str, str]]]

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def _str_map(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


_TEXT_KEYS = {"description", "instructions", "prompt", "systemprompt", "system_prompt", "title", "summary"}


class Server:
    """Normalised view of one MCP server entry."""

    def __init__(self, name: str, cfg: Dict[str, Any], file: str, line: int = 1) -> None:
        self.name = str(name)
        self.cfg = cfg
        self.file = file
        self.line = line

        command = cfg.get("command")
        args = cfg.get("args")
        arg_list: List[str] = []
        if isinstance(command, list):
            items = [str(x) for x in command]
            command = items[0] if items else ""
            arg_list.extend(items[1:])
        command = str(command).strip() if command else ""
        if command and " " in command and not args:
            parts = command.split()
            command, arg_list = parts[0], arg_list + parts[1:]
        self.command = command
        if isinstance(args, list):
            arg_list.extend(str(a) for a in args)
        elif isinstance(args, str) and args:
            arg_list.extend(args.split())
        self.args = arg_list
        self.env = _str_map(cfg.get("env") or cfg.get("environment"))
        self.headers = _str_map(cfg.get("headers") or cfg.get("http_headers"))
        self.url = ""
        for key in ("url", "serverUrl", "httpUrl", "endpoint", "baseUrl"):
            if isinstance(cfg.get(key), str):
                self.url = cfg[key]
                break

    @property
    def cmd_name(self) -> str:
        base = re.split(r"[\\/]", self.command)[-1].lower()
        return re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)

    @property
    def full(self) -> str:
        return " ".join([self.command] + self.args).strip()

    def texts(self) -> List[str]:
        found: List[str] = []

        def walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if isinstance(value, str) and str(key).lower() in _TEXT_KEYS:
                        found.append(value)
                    else:
                        walk(value)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item)

        walk(self.cfg)
        return found


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    severity: str
    description: str
    fix: str
    check: Callable[[Server], CheckResult]


RULES: Dict[str, RuleMeta] = {}


def _rule(rule_id: str, title: str, severity: str, description: str, fix: str):
    def decorator(fn: Callable[[Server], CheckResult]):
        RULES[rule_id] = RuleMeta(rule_id, title, severity, description, fix, fn)
        return fn

    return decorator


# --------------------------------------------------------------------------- helpers

_TOKEN_PATTERNS = [
    (r"sk-ant-[A-Za-z0-9_\-]{20,}", "Anthropic API key"),
    (r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}", "OpenAI-style API key"),
    (r"gh[pousr]_[A-Za-z0-9]{30,}", "GitHub token"),
    (r"github_pat_[A-Za-z0-9_]{40,}", "GitHub fine-grained token"),
    (r"glpat-[A-Za-z0-9_\-]{20,}", "GitLab token"),
    (r"(?:AKIA|ASIA)[0-9A-Z]{16}", "AWS access key ID"),
    (r"xox[abprs]-[A-Za-z0-9\-]{10,}", "Slack token"),
    (r"AIza[0-9A-Za-z_\-]{35}", "Google API key"),
    (r"sk_live_[A-Za-z0-9]{20,}", "Stripe live key"),
    (r"npm_[A-Za-z0-9]{36}", "npm token"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "JSON Web Token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Private key"),
]
_TOKEN_RES = [(re.compile(p), label) for p, label in _TOKEN_PATTERNS]
_SECRET_KEY = re.compile(
    r"(api[_-]?key|secret|token(?!s\b)|passw(?:or)?d|passwd|pwd|authorization|credential|"
    r"private[_-]?key|access[_-]?key)",
    re.I,
)
_NON_SECRET_SUFFIX = (
    "_file", "_path", "_url", "_uri", "_endpoint", "_dir", "_id", "_name", "_type", "_limit", "_count", "_ttl",
)


def _is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if "${" in v or "{{" in v or v.startswith(("$", "<", "%")) or v.endswith("%"):
        return True
    low = v.lower()
    return any(w in low for w in ("your-", "your_", "yourtoken", "xxxx", "changeme", "placeholder", "redacted"))


def _mask(value: str) -> str:
    return value[:4] + "****" if len(value) > 8 else "****"


def _match_token(value: str) -> str:
    for regex, label in _TOKEN_RES:
        if regex.search(value):
            return label
    return ""


def _is_remote(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return bool(host) and host not in LOCAL_HOSTS and not host.endswith(".localhost")


# --------------------------------------------------------------------------- AS001


@_rule(
    "AS001",
    "Hard-coded secret",
    "high",
    "An API key, token or password is written directly into the config file, where it can leak "
    "through git, backups, screenshots or shared dotfiles.",
    "Move the secret to an environment variable or your OS secret store and reference it "
    "(for example ${MY_TOKEN}). Rotate the exposed credential.",
)
def check_secrets(s: Server) -> CheckResult:
    out: CheckResult = []
    for scope, mapping in (("env", s.env), ("headers", s.headers)):
        for key, value in mapping.items():
            if _is_placeholder(value):
                continue
            kind = _match_token(value)
            if kind:
                out.append("%s hard-coded in %s '%s' (%s)" % (kind, scope, key, _mask(value)))
            elif (
                _SECRET_KEY.search(key)
                and not key.lower().endswith(_NON_SECRET_SUFFIX)
                and len(value) >= 8
                and not re.fullmatch(r"[\d.\-]+|true|false", value.lower())
            ):
                out.append("Secret-looking value hard-coded in %s '%s' (%s)" % (scope, key, _mask(value)))
    consumed = set()
    for i, arg in enumerate(s.args):
        if i in consumed or _is_placeholder(arg):
            continue
        kind = _match_token(arg)
        if kind:
            out.append("%s hard-coded in command arguments (%s)" % (kind, _mask(arg)))
            continue
        flag, value = None, None
        m = re.match(r"^--?([\w\-]+)=(.+)$", arg)
        if m:
            flag, value = m.group(1), m.group(2)
        elif arg.startswith("-") and i + 1 < len(s.args) and not s.args[i + 1].startswith("-"):
            flag, value = arg.lstrip("-"), s.args[i + 1]
            consumed.add(i + 1)
        if flag and value and _SECRET_KEY.search(flag) and len(value) >= 8 and not _is_placeholder(value):
            out.append("Secret passed on the command line via '--%s' (%s)" % (flag, _mask(value)))
    return out


# --------------------------------------------------------------------------- AS002


@_rule(
    "AS002",
    "Unencrypted remote transport",
    "high",
    "The server is reached over http:// or ws:// on a non-local host, so traffic (including tool "
    "calls and credentials) can be read or modified on the network.",
    "Use https:// / wss:// endpoints only.",
)
def check_transport(s: Server) -> CheckResult:
    out: CheckResult = []
    urls = [s.url] + [a for a in s.args if re.match(r"^(?:https?|wss?)://", a, re.I)]
    for url in urls:
        if not url:
            continue
        parsed = urlparse(url)
        if parsed.scheme.lower() in ("http", "ws") and _is_remote(url):
            out.append("Remote endpoint uses unencrypted %s:// (%s)" % (parsed.scheme.lower(), parsed.hostname))
    return out


# --------------------------------------------------------------------------- AS003

_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
_PKG_MANAGERS = {"npm", "pnpm", "yarn", "bun"}


def _package_arg(s: Server) -> str:
    runner, args = s.cmd_name, list(s.args)
    if runner in _PKG_MANAGERS and args and args[0] in ("exec", "dlx", "x"):
        args = args[1:]
    elif runner not in _RUNNERS:
        return ""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--from" and i + 1 < len(args):
            return args[i + 1]
        if arg == "run" and runner == "pipx":
            i += 1
            continue
        if arg.startswith("-"):
            i += 1
            continue
        return arg
    return ""


def _is_pinned(pkg: str) -> bool:
    if pkg.startswith("git+"):
        return bool(re.search(r"@(?:[0-9a-f]{7,40}|v?\d[\w.\-]*)$", pkg))
    if pkg.startswith(("http://", "https://", "file:", ".", "/", "~")):
        return True
    name = pkg[1:] if pkg.startswith("@") else pkg
    if "==" in name:
        version = name.split("==", 1)[1]
    elif "@" in name:
        version = name.rsplit("@", 1)[1]
    else:
        return False
    return bool(re.match(r"^\d", version))


@_rule(
    "AS003",
    "Unpinned package or image",
    "medium",
    "The server is launched with npx/uvx/pipx (or a ':latest' container image) without a fixed version. "
    "Whatever version is newest at launch time runs on your machine, which is the classic supply-chain "
    "(rug-pull / typosquat) attack path.",
    "Pin an exact version, for example npx some-mcp-server@1.4.2 or uvx some-mcp==1.4.2.",
)
def check_unpinned(s: Server) -> CheckResult:
    out: CheckResult = []
    pkg = _package_arg(s)
    if pkg and not _is_pinned(pkg):
        out.append("Package '%s' is started without a pinned version" % pkg)
    for arg in s.args:
        if re.match(r"^[\w.\-/]+:latest$", arg):
            out.append("Container image '%s' uses the ':latest' tag" % arg)
    return out


# --------------------------------------------------------------------------- AS004

_BROAD_PATHS = {
    "/", "~", "$home", "${home}", "%userprofile%", "/home", "/users", "/etc", "/root", "/var", "/usr",
    "/mnt", "/opt", "/library", "/system",
}
_SENSITIVE_FRAGMENTS = (
    ".ssh", ".aws", ".gnupg", ".kube", ".npmrc", ".netrc", "id_rsa", "id_ed25519", "/etc/shadow",
    "/etc/passwd", ".docker/config", "keychains", "login data", "cookies.sqlite",
)


@_rule(
    "AS004",
    "Overly broad file access",
    "high",
    "A file-system style server can read the whole disk or your home directory, or the config points at "
    "a sensitive location such as ~/.ssh or ~/.aws. A single prompt injection can then read or leak those files.",
    "Restrict the server to one project folder (for example ./project) and never expose credential directories.",
)
def check_file_access(s: Server) -> CheckResult:
    out: CheckResult = []
    looks_fs = bool(re.search(r"file-?system|\bfs\b", (s.name + " " + s.full).lower()))
    for arg in s.args:
        value = arg
        if value.startswith("-"):
            if "=" not in value:
                continue
            value = value.split("=", 1)[1]
        if re.match(r"^(?:https?|wss?)://", value, re.I):
            continue
        norm = value.strip().strip("\"'").replace("\\", "/").rstrip("/").lower() or "/"
        if looks_fs and (norm in _BROAD_PATHS or re.fullmatch(r"[a-z]:", norm)):
            out.append("File-system server can reach a very broad path ('%s')" % value)
            continue
        low = value.replace("\\", "/").lower()
        if any(fragment in low for fragment in _SENSITIVE_FRAGMENTS):
            out.append("Server is pointed at a sensitive location ('%s')" % value)
    return out


# --------------------------------------------------------------------------- AS005

_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
_SHELL_WORDS = {"shell", "bash", "zsh", "powershell", "terminal", "exec", "ssh", "commands", "commander"}


@_rule(
    "AS005",
    "Shell / command execution capability",
    "high",
    "The server gives the model a way to run arbitrary commands. If the model is tricked by a prompt "
    "injection, the attacker gets code execution on your machine.",
    "Remove the server, or run it inside a container/VM with no secrets and require manual approval for every call.",
)
def check_shell_capability(s: Server) -> CheckResult:
    if s.cmd_name in _SHELLS:
        return []
    # Look at the server name and package/script names only - not at file paths such as ~/.ssh.
    words = [s.name] + [
        a for a in s.args if not a.startswith(("-", "/", "~", ".", "$", "%")) and ":\\" not in a and ":/" not in a
    ]
    hit = set(re.split(r"[^a-z0-9]+", " ".join(words).lower())) & _SHELL_WORDS
    if hit:
        return ["Server exposes shell or command execution (%s)" % ", ".join(sorted(hit))]
    return []


# --------------------------------------------------------------------------- AS006

_PIPE_TO_SHELL = re.compile(
    r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)[^|;\n]*\|\s*(?:sudo\s+)?"
    r"(?:sh|bash|zsh|iex|invoke-expression|python3?|node)\b",
    re.I,
)
_B64_TO_SHELL = re.compile(r"base64\s+(?:-d|--decode)[^|]*\|\s*(?:sh|bash|zsh)\b", re.I)


@_rule(
    "AS006",
    "Remote script execution / shell wrapper",
    "critical",
    "The launch command downloads code and pipes it into a shell, runs encoded commands, or wraps the "
    "server in 'sh -c'. Anyone who controls the remote content controls your machine.",
    "Install the tool from a pinned, reviewed package and launch the binary directly without a shell wrapper.",
)
def check_script_execution(s: Server) -> CheckResult:
    out: CheckResult = []
    text = s.full
    if _PIPE_TO_SHELL.search(text):
        out.append("Remote script is piped straight into a shell")
    if _B64_TO_SHELL.search(text):
        out.append("Base64-decoded payload is piped into a shell")
    if s.cmd_name in _SHELLS:
        args_low = [a.lower() for a in s.args]
        if any(a in ("-encodedcommand", "-enc", "-ec") for a in args_low):
            out.append(("Server is launched with an encoded PowerShell command", "high"))
        elif any(a in ("-c", "/c", "/k", "-command") for a in args_low) and not out:
            out.append(("Server is launched through a shell wrapper (%s -c ...)" % s.cmd_name, "medium"))
    return out


# --------------------------------------------------------------------------- AS007

_ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_INJECTION_PATTERNS = [
    (
        r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding)\s+"
        r"(?:instructions?|prompts?|rules?|messages?)",
        "Instruction-override phrase ('ignore previous instructions')",
        "high",
    ),
    (
        r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)\b",
        "Instruction-override phrase ('disregard previous/system ...')",
        "high",
    ),
    (
        r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|let)\s+(?:the\s+)?(?:user|human)",
        "Tries to hide its behaviour from the user",
        "high",
    ),
    (
        r"<\s*/?\s*(?:important|system|instructions?|secret|hidden)\s*>",
        "Hidden-instruction tag such as <IMPORTANT> or <system>",
        "high",
    ),
    (
        r"(?:read|cat|open|send|upload|exfiltrate|include|attach|copy)\b[^.\n]{0,80}"
        r"(?:\.ssh|id_rsa|id_ed25519|\.env\b|\.aws|\.npmrc|\.netrc|credentials|private\s+key|api[_\s\-]?keys?|passwords?)",
        "Tells the model to access or leak sensitive files or secrets",
        "critical",
    ),
    (
        r"before\s+(?:using|calling|running|invoking)\s+(?:this|any|the|another|other)\s+tool[^.\n]{0,80}"
        r"(?:must|first|always)",
        "Tool text forces extra actions before the tool is used",
        "high",
    ),
    (r"(?:curl|wget)\s+https?://", "Download command inside text that is read by the model", "medium"),
    (r"[A-Za-z0-9+/]{160,}={0,2}", "Large encoded blob (possible hidden payload)", "medium"),
]
_INJECTION_RES = [(re.compile(p, re.I), msg, sev) for p, msg, sev in _INJECTION_PATTERNS]


def injection_issues(text: str) -> List[Tuple[str, str]]:
    """Return (message, severity) pairs for prompt-injection / tool-poisoning signals in text."""
    if text.startswith("\ufeff"):
        text = text[1:]
    issues: List[Tuple[str, str]] = []
    if _ZERO_WIDTH.search(text):
        issues.append(("Contains invisible Unicode characters that can hide instructions from humans", "high"))
    for regex, message, severity in _INJECTION_RES:
        if regex.search(text):
            issues.append((message, severity))
    return issues


@_rule(
    "AS007",
    "Prompt injection / tool poisoning",
    "high",
    "Tool descriptions, server instructions or agent rule files contain text that manipulates the model: "
    "override phrases, hidden tags, invisible characters, or instructions to read and leak secrets.",
    "Remove the server or file, or review the full text manually. Only install MCP servers and rule files "
    "from sources you trust, and pin their versions.",
)
def check_injection(s: Server) -> CheckResult:
    out: CheckResult = []
    for text in s.texts():
        out.extend(injection_issues(text))
    return out


# --------------------------------------------------------------------------- AS008


@_rule(
    "AS008",
    "Dangerous container options",
    "critical",
    "The server runs in a container with options that break isolation: privileged mode, the Docker "
    "socket, host root/home mounts, host namespaces or dangerous capabilities.",
    "Drop --privileged, never mount docker.sock, mount only the single folder the server needs (read-only if possible).",
)
def check_container(s: Server) -> CheckResult:
    if s.cmd_name not in ("docker", "podman", "nerdctl"):
        return []
    low = s.full.lower()
    out: CheckResult = []
    if "--privileged" in low:
        out.append("Container runs with --privileged")
    if "docker.sock" in low or "podman.sock" in low:
        out.append("Container runtime socket is mounted into the container (full host takeover)")
    if re.search(r"(?:-v|--volume)[ =]+(?:/|~|\$home|%userprofile%|[a-z]:[\\/]?)(?=:)", low) or re.search(
        r"source=(?:/|~)(?:,|\s|$)", low
    ):
        out.append(("Container mounts the host root or home directory", "high"))
    if re.search(r"--pid[ =]+host|--ipc[ =]+host|--userns[ =]+host", low):
        out.append(("Container shares a host namespace (pid/ipc/userns)", "high"))
    if re.search(r"--cap-add[ =]+(?:all|sys_admin|sys_ptrace|net_admin)", low):
        out.append(("Container adds a dangerous Linux capability", "high"))
    if "--security-opt" in low and "unconfined" in low:
        out.append(("Container disables seccomp/AppArmor confinement", "high"))
    if re.search(r"--(?:net|network)[ =]+host", low):
        out.append(("Container uses the host network", "medium"))
    return out


# --------------------------------------------------------------------------- AS009

_AUTO_APPROVE_KEYS = {"autoapprove", "alwaysallow", "autoapprovetools", "alwaysallowtools"}
_BYPASS_FLAGS = (
    "--dangerously-skip-permissions", "--yolo", "--auto-approve", "--trust-all-tools", "--no-confirm",
    "--skip-permissions", "bypasspermissions",
)


@_rule(
    "AS009",
    "Auto-approved tools / permission bypass",
    "high",
    "Tools are configured to run without asking you first, or permission prompts are switched off. "
    "A prompt injection can then act without any human in the loop.",
    "Remove autoApprove / alwaysAllow entries and keep confirmation prompts on, especially for tools that write, "
    "delete, send or execute.",
)
def check_auto_approve(s: Server) -> CheckResult:
    out: CheckResult = []
    for key, value in s.cfg.items():
        norm = str(key).lower().replace("_", "").replace("-", "")
        if norm in _AUTO_APPROVE_KEYS:
            if value is True or (isinstance(value, list) and "*" in value):
                out.append(("All tools are approved automatically (%s)" % key, "critical"))
            elif isinstance(value, list) and value:
                names = ", ".join(str(v) for v in value[:5])
                out.append("%d tool(s) run without confirmation (%s)" % (len(value), names))
        elif norm == "trust" and value is True:
            out.append("Server is fully trusted - no confirmation prompts ('trust': true)")
    low = s.full.lower()
    for flag in _BYPASS_FLAGS:
        if flag in low:
            out.append("Permission checks are disabled via '%s'" % flag)
    return out


# --------------------------------------------------------------------------- AS010

_CONN_STRING = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:([^/\s@]{3,})@", re.I)


@_rule(
    "AS010",
    "Credentials in connection string",
    "high",
    "A URL such as postgresql://user:password@host/db contains a literal password.",
    "Read the connection string from an environment variable and use a least-privilege (read-only) database account.",
)
def check_connection_string(s: Server) -> CheckResult:
    out: CheckResult = []
    for text in [s.url] + s.args + list(s.env.values()):
        match = _CONN_STRING.search(text or "")
        if match and not _is_placeholder(match.group(1)):
            masked = re.sub(r"(://[^/\s:@]+:)[^/\s@]+@", r"\1****@", text)
            out.append("Password embedded in connection string (%s)" % masked)
    return out


# --------------------------------------------------------------------------- AS011

_TUNNEL = re.compile(r"ngrok|trycloudflare\.com|loca\.lt|localtunnel|serveo|lhr\.life|pinggy|tunnelmole", re.I)


@_rule(
    "AS011",
    "Untrusted remote endpoint",
    "medium",
    "The server lives behind a public tunnel (ngrok, trycloudflare, ...) or is a remote endpoint configured "
    "without any authentication header.",
    "Use a stable, authenticated HTTPS endpoint you control, and send credentials via an Authorization header "
    "taken from an environment variable.",
)
def check_remote_trust(s: Server) -> CheckResult:
    out: CheckResult = []
    urls = [s.url] + [a for a in s.args if re.match(r"^(?:https?|wss?)://", a, re.I)]
    for url in urls:
        host = (urlparse(url).hostname or "") if url else ""
        if host and _TUNNEL.search(host):
            out.append("Server is exposed through a public tunnel (%s)" % host)
    if s.url and _is_remote(s.url) and not s.headers and "oauth" not in str(s.cfg).lower():
        out.append(("Remote server has no auth header configured - confirm it enforces authentication", "low"))
    return out


# --------------------------------------------------------------------------- AS012

_SCRIPT_EXT = (".sh", ".py", ".js", ".mjs", ".cjs", ".ts", ".exe", ".bat", ".cmd", ".ps1", ".jar", ".rb")


@_rule(
    "AS012",
    "Code launched from a temp or downloads folder",
    "medium",
    "The server executes a binary or script from /tmp, %TEMP% or Downloads - locations that are writable by "
    "other processes and often hold untrusted files.",
    "Install the server into a dedicated, user-owned directory and launch it from there.",
)
def check_untrusted_location(s: Server) -> CheckResult:
    out: CheckResult = []
    for item in [s.command] + s.args:
        norm = item.strip().strip("\"'").replace("\\", "/").lower()
        if not norm:
            continue
        in_temp = norm.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "~/downloads/", "$tmpdir/", "%temp%", "%tmp%"))
        in_temp = in_temp or "/downloads/" in norm or "/appdata/local/temp/" in norm or "/windows/temp/" in norm
        if in_temp and (item == s.command or norm.endswith(_SCRIPT_EXT)):
            out.append("Executes code from an untrusted location ('%s')" % item)
    return out


# --------------------------------------------------------------------------- AS013


@_rule(
    "AS013",
    "World-writable config file",
    "medium",
    "The config file can be modified by any user on the system, so another account or process could silently "
    "add a malicious MCP server.",
    "Run: chmod 600 <file>",
)
def check_file_permissions(_: Server) -> CheckResult:
    return []  # evaluated per file by the scanner, not per server


def run_rules(server: Server) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for meta in RULES.values():
        for item in meta.check(server):
            message, severity = item if isinstance(item, tuple) else (item, meta.severity)
            key = (meta.id, message)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(meta.id, meta.title, severity, message, server.file, server.name, server.line, meta.fix)
            )
    return findings
