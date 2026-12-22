"""Call the roll: run every detector over every harness and add the findings."""

from __future__ import annotations

import platform
import time
from dataclasses import dataclass
from typing import Callable
from datetime import datetime, timezone

from . import __version__, detect, tools, updates
from .context import Context
from .model import CRED_EXPIRED, CRED_PRESENT, Agent, Finding, McpServer, Report, Severity
from .parse import host_of, is_local_host, scrub_text
from .registry import HARNESSES, Harness
from .text import clean

RULES = {
    "MU001": "A credential sits in plain text in a config file",
    "MU002": "A credential file can be read by other users of this machine",
    "MU003": "A stored credential is past its expiry time and has no refresh token",
    "MU004": "The agent sends prompts to an endpoint other than its vendor's",
    "MU005": "The agent holds a credential and can act without asking",
    "MU006": "An MCP server is reached over plain HTTP",
    "MU007": "The installed version is behind the latest release",
    "MU008": "A config file is present and could not be read",
}


@dataclass
class Options:
    use_tools: bool = True
    sessions: int = 5            # newest sessions per agent handed to blackbox; 0 skips blackbox
    check_updates: bool = False  # the only network use
    run_version: bool = False    # run `<agent> --version` when the version is not on disk
    now: datetime | None = None


def _same_file(ctx: Context, theirs: str, mine: str) -> bool:
    """Whether shrapnel's name for a config file and muster's are the same file. muster shows a file by where a link
    points (`~/dotfiles/claude.json`), shrapnel by the link (`~/.claude.json`)."""
    theirs, mine = str(theirs).replace("\\", "/"), mine.replace("\\", "/")
    if theirs == mine:
        return True
    if theirs.startswith("~/"):
        return ctx.show(ctx.home / theirs[2:]) == mine
    return False


def _mcp_from_shrapnel(ctx: Context, profile, own: list[McpServer]) -> list[McpServer]:
    # shrapnel reads more places than muster (a project's settings, managed policy, plugins) and knows which servers
    # are switched off. For a server muster read itself, muster's own target is shown: it was taken from the entry,
    # where shrapnel 0.3.0 hands over a line it quoted for a shell, which no scrubber reads as well. For any other,
    # shrapnel's target goes through muster's scrubber too, so a shape one of the two misses is caught by the other.
    out = []
    for s in profile.mcp_servers:
        if not s.enabled:
            continue
        found = next((m for m in own if m.name == s.name and _same_file(ctx, s.source, m.source)), None)
        target = found.target if found is not None else scrub_text(s.target)[0]
        out.append(McpServer(name=s.name, source=s.source, transport=s.transport, target=target,
                             inline_secret_keys=list(s.inline_secret_keys)))
    return out


def _agent(ctx: Context, h: Harness, opts: Options, findings: list[Finding], shrapnel_profile,
           shrapnel_result=None, incomplete: list[str] | None = None) -> Agent | None:
    evidence, version, basis = detect.find_install(ctx, h, opts.run_version)
    if not evidence:
        return None
    detect.check_folders(ctx, h)        # a folder that may not be listed: the roll call names the agent as not read
    agent = Agent(id=h.id, name=h.name, vendor=h.vendor, depth=h.depth, basis=h.basis, note=h.note,
                  installed=evidence, version=version, version_basis=basis)
    parsed, agent.unread_files = detect.read_configs(ctx, h)
    agent.config_files = [ctx.show(p) for p in parsed]
    # shrapnel reports keys inside MCP server entries itself (SH002), so muster leaves those to it.
    plain = detect.find_plain_keys(ctx, parsed, skip_mcp=shrapnel_profile is not None)
    own = [(shown, key) for shown, key in plain if not detect._in_mcp(tuple(key.split(".")))]  # MCP keys are not the login
    agent.credential, agent.credentials, cred_keys = detect.find_credentials(ctx, h, parsed, own, opts.now)
    agent.providers = detect.find_providers(ctx, h, parsed, cred_keys)
    own_servers = agent.mcp_servers = detect.find_mcp(ctx, parsed, cut := {})
    for shown, n in cut.items():
        if incomplete is not None:
            incomplete.append(f"{h.name}: {n} argument{'s' if n != 1 else ''} or URL{'s' if n != 1 else ''} of MCP servers "
                              f"in {shown} {'were' if n != 1 else 'was'} past what muster reads in full, so a credential "
                              "there may be missing from this report")
    agent.sessions = detect.find_sessions(ctx, h)
    if shrapnel_profile is not None:
        agent.mcp_servers = _mcp_from_shrapnel(ctx, shrapnel_profile, own_servers) or agent.mcp_servers
        agent.approval = shrapnel_profile.approval
        agent.sandbox = shrapnel_profile.shell_sandbox
        agent.config_files = sorted(set(agent.config_files) | set(shrapnel_profile.config_files))

    def add(rule: str, severity: Severity, title: str, detail: str = "", source: str = "") -> None:
        findings.append(Finding(rule, severity, h.name, title, detail, source))

    open_files = {c.where for c in agent.credentials if c.open_to_others}
    for shown, key in plain:
        add("MU001", Severity.MEDIUM, f"Credential in plain text under `{key}`",
            "Anything that can read this file can use the credential, including every agent on this machine. "
            "Move it to an environment variable or the agent's own login.", shown)
    # shrapnel reports a credential in an MCP entry itself (SH002), for the agents it reads. Where it does, muster
    # says nothing more. Where it does not, because it is not installed, does not read this agent, or is a version
    # that does not look at command lines, muster reports what its own reading of the entry found.
    told = [(f["title"], str(f.get("source") or "")) for f in (shrapnel_result.findings if shrapnel_result else [])
            if f.get("rule") == "SH002"]
    for server in own_servers:
        # Matched by the server's name and, when shrapnel names one, its file: a server of the same name in another
        # file is not the same entry.
        if any(f"'{server.name}'" in title and (not source or _same_file(ctx, source, server.source))
               for title, source in told):
            continue
        for key in server.inline_secret_keys:
            # The walk above has already reported keys with a secret-sounding name, by their full path, which
            # ends in this server's name and this key.
            reported = f".{server.name}.{key}`"
            if not any(f.rule == "MU001" and f.agent == h.name and f.source == server.source
                       and f.title.endswith(reported) for f in findings):
                add("MU001", Severity.MEDIUM, f"Credential in plain text for MCP server '{server.name}' under `{key}`",
                    "Anything that can read this file can use the credential. It is not shown in this "
                    "report. Move it to an environment variable the config refers to.", server.source)
    for c in agent.credentials:
        if c.kind == "file" and c.where in open_files:
            add("MU002", Severity.MEDIUM, f"Credential file has mode {c.mode}",
                "Other users of this machine can read it. `chmod 600` closes it.", c.where)
        if c.expired and not c.refreshable:
            add("MU003", Severity.LOW, f"Credential expired on {c.expires[:10]} by its own timestamp",
                "No refresh token was seen beside it, so the agent will need a new login. "
                "A stale credential is also worth deleting.", c.where)
    for p in agent.providers:
        scheme, host = host_of(p.endpoint) if p.endpoint else ("", "")
        if host and scheme == "http" and not is_local_host(host):
            add("MU004", Severity.MEDIUM, f"Prompts go to {host} over plain HTTP",
                "Prompts, code and the provider key travel unencrypted.", p.source)
        elif host and h.provider and p.name != h.provider and p.basis in ("env", "config"):
            add("MU004", Severity.LOW, f"Prompts go to {p.name} ({host}), not {h.provider}",
                f"{h.name} is pointed at another endpoint. That is fine when you set it. "
                "It is also what a hostile config change would look like.", p.source)
    for server in agent.mcp_servers:
        scheme, host = host_of(server.target) if server.transport == "http" else ("", "")
        if scheme == "http" and host and not is_local_host(host):
            add("MU006", Severity.MEDIUM, f"MCP server '{server.name}' is reached over plain HTTP at {host}",
                "Tool calls, results and any token sent to it travel unencrypted.", server.source)
    for shown in agent.unread_files:
        add("MU008", Severity.INFO, "Config file could not be parsed",
            "muster skipped it, so anything set there is missing from this report.", shown)
    return agent


# What a progress listener is told: what is being read now, steps done, steps in all.
Progress = Callable[[str, int, int], None]


def run(ctx: Context, opts: Options | None = None, progress: Progress | None = None) -> Report:
    opts = opts or Options()
    findings: list[Finding] = []
    notes: list[str] = []
    incomplete: list[str] = []      # what could not be read. A report with any of these cannot vouch for the machine.
    versions = tools.versions() if opts.use_tools else {}
    have = {name for name, version in versions.items() if version not in ("not installed", tools.BROKEN)}
    incomplete += [f"{name} is installed and could not be loaded" for name, v in versions.items() if v == tools.BROKEN]
    use_shrapnel = "shrapnel" in have
    use_blackbox = "blackbox" in have and opts.sessions > 0
    use_subtext = "subtext" in have

    total = len(HARNESSES) + use_shrapnel + use_blackbox + use_subtext + opts.check_updates
    done = 0
    spent: list[tuple[str, float]] = []
    began = phase_began = time.monotonic()

    def say(text: str) -> None:
        if progress is not None:
            try:
                progress(text, done, total)
            except Exception:  # noqa: BLE001 - a broken progress display must not stop the roll call
                pass

    def phase_end(name: str) -> None:
        nonlocal phase_began
        now = time.monotonic()
        spent.append((name, now - phase_began))
        phase_began = now

    shrapnel_results, shrapnel_profiles, shrapnel_unread = {}, {}, []
    if use_shrapnel:
        say("shrapnel is reading agent settings")
        shrapnel_results, shrapnel_profiles, n, shrapnel_unread = tools.run_shrapnel(ctx)
        incomplete += n
        done += 1
        phase_end("shrapnel")

    agents: list[Agent] = []
    not_found: list[str] = []
    for h in HARNESSES:
        say(f"looking for {h.name}")
        try:
            agent = _agent(ctx, h, opts, findings, shrapnel_profiles.get(h.shrapnel) if h.shrapnel else None,
                           shrapnel_results.get(h.shrapnel) if h.shrapnel else None, incomplete)
        except Exception as exc:  # noqa: BLE001 - one agent that cannot be read must not end the roll call
            incomplete.append(f"{h.name} could not be read: {type(exc).__name__}")
            done += 1
            continue
        if agent is None:
            not_found.append(h.name)
        else:
            agents.append(agent)
        done += 1
    phase_end("agents")

    blackbox_results = {}
    if use_blackbox:
        say("blackbox is listing session logs")
        blackbox_results, n = tools.run_blackbox(ctx, opts.sessions, say)
        incomplete += n
        done += 1
        phase_end("blackbox")
    subtext_results = {}
    if use_subtext:
        say("subtext is reading instruction files")
        subtext_results, n, wrong = tools.run_subtext(ctx, say)
        notes += n
        incomplete += wrong
        done += 1
        phase_end("subtext")

    by_id = {h.id: h for h in HARNESSES}
    unread_here: set[str] = set()
    for agent in agents:
        h = by_id[agent.id]
        for shown in agent.unread_files:
            incomplete.append(f"{agent.name}: {shown} could not be parsed, so what it sets is not in this report")
            unread_here.add(shown)
        if h.shrapnel and h.shrapnel in shrapnel_results:
            result = shrapnel_results[h.shrapnel]
            agent.tools.append(result)
            unprompted = [f for f in result.findings if f["rule"] in tools.UNPROMPTED_RULES]
            if unprompted and agent.credential == CRED_PRESENT:
                findings.append(Finding(
                    "MU005", Severity.HIGH, agent.name, f"{agent.name} holds a credential and can act without asking",
                    "shrapnel found a setting that lets it act with no prompt (" + unprompted[0]["title"] + "). "
                    "With a live login, an injected instruction can spend that login.", unprompted[0]["source"]))
        if h.blackbox and h.blackbox in blackbox_results:
            result = blackbox_results[h.blackbox]           # its findings name full paths, the home folder included
            result.findings = [{**f, "title": ctx.show_text(f["title"]), "detail": ctx.show_text(f["detail"])}
                               for f in result.findings]
            agent.tools.append(result)
        if agent.name in subtext_results:
            agent.tools.append(subtext_results[agent.name])

    # shrapnel reads files muster does not: a project's settings, managed policy, plugins.
    for shown in shrapnel_unread:
        if shown not in unread_here:
            incomplete.append(f"shrapnel: {shown} could not be parsed, so what it sets is not in this report")
            unread_here.add(shown)

    if opts.check_updates:
        checked = unanswered = 0
        for agent in agents:
            registry, name = by_id[agent.id].package
            if not (agent.version and name):
                continue
            if agent.version_basis == "extension folder":
                continue    # an editor extension has its own version numbers, not those of the registry package
            say(f"asking the {registry} registry about {name}")
            agent.latest = updates.latest(registry, name)
            checked += 1
            unanswered += not agent.latest
            if agent.latest:
                agent.behind = detect._newer(agent.latest, agent.version)
                if agent.behind:
                    findings.append(Finding(
                        "MU007", Severity.LOW, agent.name, f"Version {agent.version} is behind {agent.latest}",
                        f"Read from the {registry} registry entry for {name}. Agent releases often carry security fixes."))
        notes.append(f"update check asked the public registries about {checked} package name{'s' if checked != 1 else ''}")
        if unanswered:
            # A note, and not something that could not be read: the machine was read in full, and being offline
            # is a normal state. It must not turn a `--fail-on` verdict into "not everything was read".
            notes.append(f"the update check got no answer for {unanswered} of {checked} package "
                         f"name{'s' if checked != 1 else ''}, so those versions are not compared")
        done += 1
        phase_end("update check")

    done = total
    say("done")
    notes.append(f"read in {time.monotonic() - began:.1f} s ("
                 + ", ".join(f"{name} {seconds:.1f}" for name, seconds in spent) + ")")

    findings.sort(key=lambda f: (-f.severity.rank, f.rule, f.agent, f.title))
    # Names, paths, values and the other tools' findings are text someone else wrote. From here on the report
    # holds no control or format character, so the terminal, the page and the JSON are all safe to show.
    return clean(Report(
        tool_version=__version__,
        generated_at=(opts.now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat(),
        host=platform.system(),
        project=ctx.project.name if ctx.project else None,
        agents=agents, not_found=not_found, findings=findings, tools=versions, notes=notes,
        # The tools may name a path in full. The home folder is shown as ~ here as everywhere else.
        incomplete=[ctx.show_text(line) for line in incomplete],
    ))


def credential_label(agent: Agent) -> str:
    """Short text for the credential column."""
    if agent.credential == CRED_PRESENT:
        kinds = []
        for c in agent.credentials:
            label = {"file": "file", "env": "env", "keychain": "keychain", "config": "plain text", "login": "login"}[c.kind]
            if c.expired and not c.refreshable:
                continue
            if label not in kinds:
                kinds.append(label)
        return "present (" + ", ".join(kinds) + ")"
    if agent.credential == CRED_EXPIRED:
        return "expired"
    return agent.credential
