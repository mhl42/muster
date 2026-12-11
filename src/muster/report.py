"""The terminal roll call and the JSON export."""

from __future__ import annotations

import textwrap

from .model import Agent, Report
from .scan import credential_label
from .tools import SEVERITIES

CAVEAT = ("\"present\" means a credential is stored on this machine. muster does not ask the provider "
          "whether it still works.")


def counts_text(counts: dict[str, int], clean: str = "clean") -> str:
    parts = [f"{counts[s]} {s}" for s in SEVERITIES if counts.get(s)]
    return ", ".join(parts) if parts else clean


def config_counts(report: Report, agent: Agent) -> dict[str, int]:
    """muster's own findings for this agent plus shrapnel's."""
    counts: dict[str, int] = {}
    for f in report.for_agent(agent.name):
        if f.rule != "MU007":
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    for t in agent.tools:
        if t.tool == "shrapnel":
            for sev, n in t.counts.items():
                counts[sev] = counts.get(sev, 0) + n
    counts.pop("info", None)
    return counts


def tool_cell(agent: Agent, tool: str, missing: str = "-") -> str:
    for t in agent.tools:
        if t.tool == tool:
            return counts_text({k: v for k, v in t.counts.items() if k != "info"})
    return missing


def tools_sentence(tools: dict[str, str]) -> str:
    """One line on the three optional tools, the same in the terminal and on the page."""
    if not tools:
        return "Optional tools: not used (--no-tools)."
    return "Optional tools: " + ", ".join(f"{name} {version}" for name, version in tools.items()) + "."


def version_cell(agent: Agent) -> str:
    if not agent.version:
        return "unknown"
    if agent.behind:
        return f"{agent.version} (latest {agent.latest})"
    if agent.latest:
        return f"{agent.version} (current)"
    return agent.version


def providers_cell(agent: Agent) -> str:
    return ", ".join(p.name for p in agent.providers) or "not set"


def history_cell(agent: Agent) -> str:
    cell = tool_cell(agent, "blackbox", "")
    if cell:
        return cell
    return f"{agent.sessions.count} logged" if agent.sessions.count else "-"


def _table(rows: list[list[str]], right: set[int]) -> str:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for r in rows:
        cells = [c.rjust(widths[i]) if i in right else c.ljust(widths[i]) for i, c in enumerate(r)]
        lines.append("  ".join(cells).rstrip())
    return "\n".join(lines)


def _wrap(text: str, indent: str) -> str:
    return textwrap.fill(text, width=100, initial_indent=indent, subsequent_indent=indent)


def render_text(report: Report, verbose: bool = False) -> str:
    n = len(report.agents)
    out = [f"muster {report.tool_version}: {n} agent{'s' if n != 1 else ''} found on this machine", ""]
    if not report.agents:
        out += ["No AI coding agents were found.", ""]
    else:
        rows = [["AGENT", "VERSION", "CREDENTIAL", "PROVIDER", "MCP", "CONFIG", "HISTORY", "FILES"]]
        for a in report.agents:
            rows.append([a.name, version_cell(a), credential_label(a), providers_cell(a), str(len(a.mcp_servers)),
                         counts_text(config_counts(report, a), "no findings"), history_cell(a),
                         tool_cell(a, "subtext")])
        out += [_table(rows, right={4}), ""]

    shown = [f for f in report.findings if verbose or f.severity.value != "info"]
    if shown:
        out.append("Findings")
        for f in shown:
            out.append(f"  {f.severity.value:<8} {f.rule}  {f.agent}: {f.title}" + (f"  [{f.source}]" if f.source else ""))
            if verbose and f.detail:
                out.append(_wrap(f.detail, " " * 18))
        out.append("")

    tool_lines = []
    for a in report.agents:
        for t in a.tools:
            total = sum(v for k, v in t.counts.items() if k != "info")
            if not total:
                continue
            tool_lines.append(f"  {t.tool:<8} {a.name}: {counts_text(t.counts)}" + (f" ({t.note})" if t.note else ""))
            if verbose:
                for f in t.findings:
                    tool_lines.append(f"    {f['severity']:<8} {f['rule']}  {f['title']}"
                                      + (f"  [{f['source']}]" if f.get("source") else ""))
    if tool_lines:
        out += ["From the other tools" + ("" if verbose else " (--verbose lists each finding)")] + tool_lines + [""]

    missing = [name for name, v in report.tools.items() if v == "not installed"]
    tools_line = tools_sentence(report.tools)
    if missing:
        tools_line += (" The CONFIG, HISTORY and FILES columns are thinner without them. "
                       "`pip install 'agent-muster[tools]'` adds them.")
    out += [_wrap(tools_line, ""), ""]
    if verbose:
        for a in report.agents:
            out.append(f"{a.name} ({a.vendor}; layout known from {a.basis})")
            for e in a.installed:
                out.append(f"  found      {e.what}: {e.where}")
            if a.version:
                out.append(f"  version    {a.version} from {a.version_basis}")
            for c in a.credentials:
                extra = "; ".join(x for x in (c.detail, f"mode {c.mode}" if c.mode else "",
                                              f"expires {c.expires}" if c.expires else "") if x)
                out.append(f"  credential {c.kind}: {c.where}" + (f" ({extra})" if extra else ""))
            for p in a.providers:
                out.append(f"  provider   {p.name}" + (f" at {p.endpoint}" if p.endpoint else "")
                           + f" ({p.basis}" + (f": {p.source}" if p.source else "") + ")")
            for s in a.mcp_servers:
                out.append(f"  mcp        {s.name}: {s.transport} {s.target}  [{s.source}]")
            if a.approval:
                out.append(f"  approval   {a.approval}")
            if a.sandbox:
                out.append(f"  sandbox    {a.sandbox}")
            if a.sessions.count:
                out.append(f"  sessions   {a.sessions.count} in {a.sessions.where}, newest {a.sessions.newest}")
            if a.note:
                out.append(f"  note       {a.note}")
            out.append("")
        out += [_wrap("Looked for and not found: " + ", ".join(report.not_found) + ".", ""), ""]
        for note in report.notes:
            out.append(note)
        if report.notes:
            out.append("")
    else:
        out += [f"{len(report.not_found)} other agents looked for and not found. --verbose lists them and shows "
                "the evidence behind each row.", ""]
    out.append(_wrap(CAVEAT, ""))
    return "\n".join(out) + "\n"
