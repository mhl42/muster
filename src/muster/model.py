"""Data model for a muster report.

Nothing in this model ever holds a secret value. Credentials are recorded by
where they live (a file path, a key name, an environment variable name) only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


# Credential states. "present" never means "accepted by the provider": muster does not ask the provider.
CRED_PRESENT = "present"
CRED_EXPIRED = "expired"      # a local timestamp says so, and no refresh token was seen
CRED_NONE = "none found"
CRED_UNKNOWN = "unknown"      # the agent keeps credentials where muster does not look


@dataclass
class Evidence:
    """One reason muster believes something. `where` is a path, a variable name or a keychain service."""

    what: str
    where: str = ""


@dataclass
class Credential:
    kind: str                 # file, env, keychain, config
    where: str                # path, variable name or keychain service
    detail: str = ""          # e.g. "keys: tokens, last_refresh" or "mode 0644"
    mode: str = ""            # file mode as octal text, files only
    open_to_others: bool = False
    expires: str = ""         # ISO time of the earliest expiry seen, when the file has one
    expired: bool = False
    refreshable: bool = False


@dataclass
class McpServer:
    name: str
    source: str
    transport: str            # stdio or http
    target: str               # command or URL, secrets removed
    inline_secret_keys: list[str] = field(default_factory=list)


@dataclass
class Provider:
    name: str                 # e.g. "DeepSeek", or a host name when unknown
    endpoint: str = ""        # scheme and host only
    basis: str = "default"    # default, config, env, credential
    source: str = ""          # file or variable that named it


@dataclass
class Sessions:
    count: int = 0
    newest: str = ""          # ISO time
    where: str = ""


@dataclass
class ToolResult:
    """What one of the three tools said about an agent."""

    tool: str                 # shrapnel, blackbox, subtext
    available: bool = True
    note: str = ""
    counts: dict[str, int] = field(default_factory=dict)   # severity -> number of findings
    findings: list[dict] = field(default_factory=list)     # rule, severity, title, detail, source


@dataclass
class Finding:
    rule: str
    severity: Severity
    agent: str
    title: str
    detail: str = ""
    source: str = ""


@dataclass
class Agent:
    id: str
    name: str
    vendor: str
    depth: str                               # full or inventory
    basis: str                               # how well muster knows this agent's layout
    note: str = ""
    installed: list[Evidence] = field(default_factory=list)
    version: str = ""
    version_basis: str = ""                  # where the version was read
    latest: str = ""                         # only with --check-updates
    behind: bool | None = None
    credential: str = CRED_NONE
    credentials: list[Credential] = field(default_factory=list)
    config_files: list[str] = field(default_factory=list)
    unread_files: list[str] = field(default_factory=list)   # present but could not be parsed
    mcp_servers: list[McpServer] = field(default_factory=list)
    providers: list[Provider] = field(default_factory=list)
    sessions: Sessions = field(default_factory=Sessions)
    approval: str = ""                       # from shrapnel, when it reads this agent
    sandbox: str = ""
    tools: list[ToolResult] = field(default_factory=list)


@dataclass
class Report:
    tool_version: str
    generated_at: str
    host: str
    project: str | None
    agents: list[Agent] = field(default_factory=list)
    not_found: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    tools: dict[str, str] = field(default_factory=dict)     # tool -> version, or "not installed"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        for f in d["findings"]:
            f["severity"] = f["severity"].value if isinstance(f["severity"], Severity) else f["severity"]
        return d

    def for_agent(self, name: str) -> list[Finding]:
        return [f for f in self.findings if f.agent == name]
