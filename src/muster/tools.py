"""Adapters for shrapnel, blackbox and subtext.

Each tool is optional. When one is not installed, muster says so and carries on with what it reads itself.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .context import Context
from .model import ToolResult
from .registry import HARNESSES

SEVERITIES = ("critical", "high", "medium", "low", "info")
# shrapnel findings that mean the agent can act without asking its owner.
UNPROMPTED_RULES = {"SH001", "SH003", "SH006", "SH012"}
_MAX_FINDINGS = 40


def versions() -> dict[str, str]:
    out = {}
    for name in ("shrapnel", "blackbox", "subtext"):
        try:
            module = __import__(name)
            out[name] = getattr(module, "__version__", "installed")
        except Exception:  # noqa: BLE001 - a broken install must not stop the roll call
            out[name] = "not installed"
    return out


def _result(tool: str, findings: list[dict], note: str = "") -> ToolResult:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))
    return ToolResult(tool, True, note, {k: v for k, v in counts.items() if v}, findings[:_MAX_FINDINGS])


def run_shrapnel(ctx: Context) -> tuple[dict[str, ToolResult], dict[str, object], list[str]]:
    """(result per agent name, shrapnel profile per agent name, notes)."""
    try:
        from shrapnel.context import ScanContext
        from shrapnel.scan import run
    except Exception:  # noqa: BLE001
        return {}, {}, []
    try:
        sctx = ScanContext(home=ctx.home, project=ctx.project, environ=dict(ctx.environ), platform=ctx.platform)
        report = run(sctx)
    except Exception as exc:  # noqa: BLE001
        return {}, {}, [f"shrapnel failed: {type(exc).__name__}"]
    profiles = {a.agent: a for a in report.agents}
    per: dict[str, list[dict]] = {name: [] for name in profiles}
    for f in report.findings:
        row = {"rule": f.rule, "severity": f.severity.value, "title": f.title, "detail": f.detail, "source": f.source}
        targets = list(profiles) if f.agent == "all agents" else [a.strip() for a in f.agent.split(",")]
        for name in targets:
            per.setdefault(name, []).append(row)
    return {name: _result("shrapnel", rows) for name, rows in per.items()}, profiles, []


def run_blackbox(ctx: Context, limit: int, say: Callable[[str], None] = lambda text: None,
                 ) -> tuple[dict[str, ToolResult], list[str]]:
    """Findings from the newest `limit` sessions of each agent blackbox can read."""
    try:
        from blackbox import sources
        from blackbox.analyse import analyse
    except Exception:  # noqa: BLE001
        return {}, []
    out: dict[str, ToolResult] = {}
    notes: list[str] = []
    try:
        refs = sources.discover(ctx.home, dict(ctx.environ))
    except Exception as exc:  # noqa: BLE001
        return {}, [f"blackbox could not list sessions: {type(exc).__name__}"]
    by_agent: dict[str, list] = {}
    for ref in refs:
        by_agent.setdefault(ref.agent, []).append(ref)
    for agent, agent_refs in by_agent.items():
        rows: list[dict] = []
        read = failed = 0
        chosen = agent_refs[:limit]
        for number, ref in enumerate(chosen, 1):
            say(f"blackbox is reading {agent} session {number} of {len(chosen)}")
            try:
                session = sources.parse(ref)
                if not session.events:
                    continue
                read += 1
                for f in analyse(session):
                    rows.append({"rule": f.rule, "severity": f.severity.value, "title": f.title,
                                 "detail": f.evidence, "source": f"session {ref.id[:8]}"})
            except Exception:  # noqa: BLE001
                failed += 1
        note = f"newest {read} of {len(agent_refs)} sessions read"
        if failed:
            note += f", {failed} could not be read"
        out[agent] = _result("blackbox", rows, note)
    return out, notes


def _covered(prefix: str, user_paths: tuple[str, ...]) -> bool:
    return any(p.startswith(prefix) or prefix.startswith(p) for p in user_paths)


def run_subtext(ctx: Context, say: Callable[[str], None] = lambda text: None,
                ) -> tuple[dict[str, ToolResult], list[str]]:
    """Hidden-instruction findings in the instruction files each agent loads from the home folder."""
    try:
        from subtext.files import USER_PATHS
        from subtext.scan import run
    except Exception:  # noqa: BLE001
        return {}, []
    rows: list[dict] = []
    notes: list[str] = []
    files = 0

    def collect(report, prefix: str) -> None:
        nonlocal files
        files += report.files_read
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
        return {}, [f"subtext failed: {type(exc).__name__}"]

    out: dict[str, ToolResult] = {}
    for h in HARNESSES:
        mine = [r for r in rows if any(r["source"].startswith("~/" + p) for p in h.instructions)]
        if mine or any((ctx.home / p).exists() for p in h.instructions):
            out[h.name] = _result("subtext", mine, "instruction files in the home folder")
    notes.append(f"subtext read {files} instruction files in the home folder")
    return out, notes
