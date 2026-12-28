"""Adapters for shrapnel, blackbox and subtext.

Each tool is optional. When one is not installed, muster says so and carries on with what it reads itself.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from .context import Context
from .model import ToolResult
from .registry import HARNESSES

SEVERITIES = ("critical", "high", "medium", "low", "info")
# shrapnel findings that mean the agent can act without asking its owner.
UNPROMPTED_RULES = {"SH001", "SH003", "SH006", "SH012"}
_MAX_FINDINGS = 40


BROKEN = "installed, could not be loaded"


def versions() -> dict[str, str]:
    out = {}
    for name in ("shrapnel", "blackbox", "subtext"):
        try:
            module = __import__(name)
            out[name] = getattr(module, "__version__", "installed")
        except ModuleNotFoundError as exc:
            # The tool itself is not there, or it is there and something it needs is not.
            out[name] = "not installed" if exc.name == name else BROKEN
        except Exception:  # noqa: BLE001 - a broken install must not stop the roll call
            out[name] = BROKEN
    return out


def _result(tool: str, findings: list[dict], note: str = "") -> ToolResult:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))
    return ToolResult(tool, True, note, {k: v for k, v in counts.items() if v}, findings[:_MAX_FINDINGS])


def run_shrapnel(ctx: Context) -> tuple[dict[str, ToolResult], dict[str, object], list[str], list[str]]:
    """(result per agent name, shrapnel profile per agent name, what went wrong, files shrapnel could not read)."""
    try:
        from shrapnel.context import ScanContext
        from shrapnel.scan import run
    except Exception as exc:  # noqa: BLE001
        return {}, {}, [f"shrapnel could not be loaded: {type(exc).__name__}"], []
    try:
        sctx = ScanContext(home=ctx.home, project=ctx.project, environ=dict(ctx.environ), platform=ctx.platform)
        report = run(sctx)
    except Exception as exc:  # noqa: BLE001
        return {}, {}, [f"shrapnel failed: {type(exc).__name__}"], []
    # Newer versions of shrapnel list the config files they could not parse. Older ones have no such list.
    # A path is shown as muster shows its own, with ~ and forward slashes on every system.
    unread = [ctx.show(path) if path else "" for path in (str(getattr(u, "path", "") or "") for u in getattr(report, "unreadable", None) or [])]
    profiles = {a.agent: a for a in report.agents}
    per: dict[str, list[dict]] = {name: [] for name in profiles}
    for f in report.findings:
        row = {"rule": f.rule, "severity": f.severity.value, "title": f.title, "detail": f.detail, "source": f.source}
        targets = list(profiles) if f.agent == "all agents" else [a.strip() for a in f.agent.split(",")]
        for name in targets:
            per.setdefault(name, []).append(row)
    return {name: _result("shrapnel", rows) for name, rows in per.items()}, profiles, [], [p for p in unread if p]


def run_blackbox(ctx: Context, limit: int, say: Callable[[str], None] = lambda text: None,
                 ) -> tuple[dict[str, ToolResult], list[str]]:
    """Findings from the newest `limit` sessions of each agent blackbox can read, and what went wrong."""
    try:
        from blackbox import sources
        from blackbox.analyse import analyse
    except Exception as exc:  # noqa: BLE001
        return {}, [f"blackbox could not be loaded: {type(exc).__name__}"]
    out: dict[str, ToolResult] = {}
    notes: list[str] = []
    try:
        # Newer versions of blackbox also say which agents' sessions could not be listed. With discover() alone
        # such an agent would simply have no sessions.
        discover_all = getattr(sources, "discover_all", None)
        if callable(discover_all):
            refs, listing = discover_all(ctx.home, dict(ctx.environ))
            notes += [f"blackbox {problem}" for problem in listing]
        else:
            refs = sources.discover(ctx.home, dict(ctx.environ))
    except Exception as exc:  # noqa: BLE001
        return {}, [f"blackbox could not list sessions: {type(exc).__name__}"]
    by_agent: dict[str, list] = {}
    for ref in refs:
        by_agent.setdefault(ref.agent, []).append(ref)
    for agent, agent_refs in by_agent.items():
        rows: list[dict] = []
        read = failed = skipped = unfollowed = unchecked = 0
        # Newer versions of blackbox list a project folder that is a link out of the agent's own as a session with a
        # problem and the current time. It is no session, so it takes none of the places of the newest ones. The same
        # goes for a chat database of Cursor's, listed when it, or the -wal file with its newest chats, was not read.
        listed = [r for r in agent_refs if (getattr(r, "extra", None) or {}).get("problem")]
        links = [r for r in listed if not r.extra.get("db")]
        if listed:
            agent_refs = [r for r in agent_refs if not (getattr(r, "extra", None) or {}).get("problem")]
        if len(listed) > len(links):
            notes.append(f"blackbox could not read all of {agent}'s chat database, so chats may be missing")
        if links:
            notes.append(f"blackbox did not read {len(links)} {agent} project folder{'s' if len(links) != 1 else ''} "
                         f"that {'are links' if len(links) != 1 else 'is a link'} out of the agent's own folder")
        chosen = agent_refs[:limit]
        for number, ref in enumerate(chosen, 1):
            say(f"blackbox is reading {agent} session {number} of {len(chosen)}")
            try:
                session = sources.parse(ref)
                skipped += int(getattr(session, "skipped_lines", 0) or 0)
                # Scripts that ran tools in a way blackbox could not follow: commands may be missing there.
                unfollowed += int(getattr(session, "unread_scripts", 0) or 0)
                if getattr(session, "problems", None) or (not session.events and _unread(ref, session)):
                    failed += 1         # blackbox says it could not read the log, or the log cannot be opened or parsed
                    continue
                if not session.events:
                    continue
                read += 1
                found = list(analyse(session))
                if getattr(session, "problems", None):
                    unchecked += 1      # newer versions say so when some events could not be checked against the rules
                for f in found:
                    rows.append({"rule": f.rule, "severity": f.severity.value, "title": f.title,
                                 "detail": f.evidence, "source": f"session {ref.id[:8]}"})
            except Exception:  # noqa: BLE001
                failed += 1
        note = f"newest {read} of {len(agent_refs)} sessions read"
        if failed:
            note += f", {failed} could not be read"
            notes.append(f"blackbox could not read {failed} of the newest {len(chosen)} {agent} "
                         f"session{'s' if len(chosen) != 1 else ''}")
        if skipped:
            notes.append(f"blackbox skipped {skipped} line{'s' if skipped != 1 else ''} it could not read in the "
                         f"newest {agent} sessions")
        if unfollowed:
            notes.append(f"blackbox could not follow {unfollowed} script{'s' if unfollowed != 1 else ''} in the "
                         f"newest {agent} sessions, so commands may be missing there")
        if unchecked:
            notes.append(f"blackbox could not check every event against its rules in {unchecked} of the newest "
                         f"{agent} sessions")
        out[agent] = _result("blackbox", rows, note)
    return out, notes


_LOG_BYTES = 4_000_000
_SQLITE = b"SQLite format 3\x00"


def _unread(ref, session) -> bool:
    """True when a session that gave no events is one that could not be opened or parsed.

    No events is not that by itself. Claude Code writes logs that hold a summary line or a file snapshot and
    nothing else, and a log may be empty: such a log was read, and there was nothing in it to check.
    """
    paths = [Path(p) for p in getattr(ref, "paths", None) or []]
    for path in paths:
        try:
            if path.is_dir():
                continue
            with path.open("rb") as f:
                head = f.read(_LOG_BYTES + 1)
        except OSError:
            return True                     # it is listed and cannot be opened
        skipped = getattr(session, "skipped_lines", None)
        if skipped is not None:
            if skipped:
                return True                 # blackbox counts the lines it could not parse, and it got nothing else
            continue
        if not _parses(head):               # a blackbox that does not say: look at the log itself
            return True
    return False


def _parses(head: bytes) -> bool:
    """True when the start of a log is nothing, JSON, or lines of which at least one is JSON."""
    if head.startswith(_SQLITE):
        return True
    if len(head) > _LOG_BYTES:
        head = head[:head.rfind(b"\n") + 1]             # the last line was cut short by the limit, not by the log
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text.strip():
        return True
    for piece in [text, *text.splitlines()]:
        if piece.strip():
            try:
                json.loads(piece)
                return True
            except (ValueError, RecursionError):
                continue
    return False


def _covered(prefix: str, user_paths: tuple[str, ...]) -> bool:
    return any(p.startswith(prefix) or prefix.startswith(p) for p in user_paths)


def run_subtext(ctx: Context, say: Callable[[str], None] = lambda text: None,
                ) -> tuple[dict[str, ToolResult], list[str], list[str]]:
    """Hidden-instruction findings in the instruction files each agent loads from the home folder.

    Returns (result per agent name, notes, what went wrong).
    """
    try:
        from subtext.files import USER_PATHS
        from subtext.scan import run
    except Exception as exc:  # noqa: BLE001
        return {}, [], [f"subtext could not be loaded: {type(exc).__name__}"]
    rows: list[dict] = []
    notes: list[str] = []
    unread: list[str] = []
    files = 0

    def collect(report, prefix: str) -> None:
        nonlocal files
        files += report.files_read
        # Newer versions of subtext list what they did not read, and why. "unreadable" is a file or folder
        # that should have been read, "failed" one that a rule gave up on. Files that are too large, or behind
        # a link, come back from subtext as findings of their own. Older versions have no such list.
        for entry in getattr(report, "not_read", None) or []:
            if len(entry) >= 2 and entry[1] in ("unreadable", "failed") and f"{prefix}{entry[0]}" not in unread:
                unread.append(f"{prefix}{entry[0]}")
        for f in report.findings:
            rows.append({"rule": f.rule, "severity": f.severity.value, "title": f.headline, "detail": f.detail,
                         "source": f"{prefix}{f.path}:{f.where}"})

    try:
        collect(run([], user=True, home=ctx.home), "")
        for h in HARNESSES:
            for prefix in h.instructions:
                root = ctx.home / prefix
                if root.exists() and not _covered(prefix, USER_PATHS):
                    shown = "~/" + (prefix.rstrip("/") + "/" if root.is_dir() else prefix.rsplit("/", 1)[0] + "/")
                    say(f"subtext is reading {shown}")
                    collect(run([root]), shown)
    except Exception as exc:  # noqa: BLE001
        return {}, [], [f"subtext failed: {type(exc).__name__}"]

    out: dict[str, ToolResult] = {}
    for h in HARNESSES:
        mine = [r for r in rows if any(r["source"].startswith("~/" + p) for p in h.instructions)]
        if mine or any((ctx.home / p).exists() for p in h.instructions):
            out[h.name] = _result("subtext", mine, "instruction files in the home folder")
    notes.append(f"subtext read {files} instruction files in the home folder")
    wrong = [f"subtext: {shown} could not be read, so what it holds was not checked" for shown in unread[:20]]
    if len(unread) > 20:
        wrong.append(f"subtext: {len(unread) - 20} more files or folders could not be read")
    return out, notes, wrong
