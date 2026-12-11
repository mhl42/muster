"""The report as one self-contained HTML page.

The page shows text that other programs wrote: MCP server names, config paths, session findings. All of it is
escaped, the page carries no script at all, and its content security policy forbids every load except its own
inline stylesheet, named by hash.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape as e

from .logo import LOGO_SVG
from .model import Agent, Report
from .report import (CAVEAT, config_counts, counts_text, history_cell, providers_cell, tool_cell, tools_sentence,
                     version_cell)
from .scan import RULES, credential_label
from .tools import SEVERITIES

CSS = """
:root{--paper:#FAF6EE;--ink:#0E1116;--gold:#F5C518;--line:rgba(14,17,22,.16);--soft:rgba(14,17,22,.62);--wash:rgba(14,17,22,.045)}
@media (prefers-color-scheme:dark){:root{--paper:#0E1116;--ink:#FAF6EE;--line:rgba(250,246,238,.2);--soft:rgba(250,246,238,.66);--wash:rgba(250,246,238,.06)}}
*{box-sizing:border-box}
html{background:var(--paper);color:var(--ink);font:400 15px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-text-size-adjust:100%}
body{margin:0 auto;max-width:1180px;padding:40px 24px 72px}
header{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;margin-bottom:8px}
h1{margin:0 0 0 -16px;line-height:0}
.logo{display:block;height:84px;width:auto;color:var(--ink)}
.tag{font-size:11px;font-weight:500;letter-spacing:.22em;text-transform:uppercase;color:var(--soft)}
h2{font-size:19px;font-weight:700;letter-spacing:-.02em;margin:44px 0 12px}
h3{font-size:15px;font-weight:700;margin:0}
p{margin:8px 0;max-width:76ch}
.lead{font-size:17px;margin:14px 0 4px}
.soft{color:var(--soft)}
.small{font-size:13px}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
td.wrap{white-space:normal;min-width:240px}
tr:last-child td{border-bottom:0}
th{font-size:11px;font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:var(--soft);background:var(--wash)}
td.num,th.num{text-align:right}
a{color:inherit;text-underline-offset:3px}
code{font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.sev{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;padding:1px 7px;border-radius:99px;border:1px solid var(--ink)}
.sev.critical,.sev.high{background:var(--ink);color:var(--paper)}
.sev.low,.sev.info{border-style:dashed;font-weight:500}
.yes{font-weight:700}
details{border:1px solid var(--line);border-radius:10px;margin:10px 0;padding:0 16px}
summary{cursor:pointer;padding:13px 0;display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
details[open]{padding-bottom:14px}
dl{display:grid;grid-template-columns:130px 1fr;gap:6px 16px;margin:4px 0 0}
dt{font-size:11px;font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:var(--soft);padding-top:3px}
dd{margin:0;min-width:0;overflow-wrap:anywhere}
ul{margin:0;padding-left:18px}
li{margin:3px 0}
progress{display:block;width:min(420px,100%);height:8px;margin:18px 0 10px;accent-color:var(--ink)}
footer{margin-top:56px;padding-top:16px;border-top:1px solid var(--line)}
@media (max-width:640px){dl{grid-template-columns:1fr}body{padding:24px 14px 56px}}
"""

_STYLE_HASH = base64.b64encode(hashlib.sha256(CSS.encode("utf-8")).digest()).decode("ascii")
# The policy inside the page. A saved report has no server to send a header, so the page carries its own.
PAGE_CSP = f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; img-src data:; base-uri 'none'; form-action 'none'"
# The policy the local server sends. Browsers accept frame-ancestors only from a header.
CSP = PAGE_CSP + "; frame-ancestors 'none'"


def _sev(value: str) -> str:
    value = value if value in SEVERITIES else "info"
    return f'<span class="sev {value}">{value}</span>'


def _finding_rows(rows: list[tuple[str, str, str, str, str, str]]) -> str:
    """rows: severity, rule, agent, title, detail, source."""
    out = ['<div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Agent</th><th>Finding</th>'
           "<th>Where</th></tr></thead><tbody>"]
    for sev, rule, agent, title, detail, source in rows:
        out.append(f"<tr><td>{_sev(sev)}</td><td><code>{e(rule)}</code></td><td>{e(agent)}</td>"
                   f'<td class="wrap">{e(title)}' + (f'<br><span class="soft small">{e(detail)}</span>' if detail else "")
                   + f'</td><td class="wrap"><code>{e(source)}</code></td></tr>')
    out.append("</tbody></table></div>")
    return "".join(out)


def _agent_detail(report: Report, a: Agent) -> str:
    rows: list[tuple[str, str]] = []
    rows.append(("Found by", "<ul>" + "".join(f"<li>{e(x.what)}: <code>{e(x.where)}</code></li>" for x in a.installed) + "</ul>"))
    rows.append(("Version", e(version_cell(a)) + (f' <span class="soft">from {e(a.version_basis)}</span>' if a.version else
                                                 ' <span class="soft">not on disk; <code>--run-version</code> asks the agent</span>')))
    if a.credentials:
        items = []
        for c in a.credentials:
            extra = "; ".join(x for x in (c.detail, f"mode {c.mode}" if c.mode else "",
                                          f"expires {c.expires}" if c.expires else "",
                                          "refresh token beside it" if c.refreshable else "") if x)
            items.append(f"<li>{e(c.kind)}: <code>{e(c.where)}</code>" + (f' <span class="soft">{e(extra)}</span>' if extra else "") + "</li>")
        rows.append(("Credential", "<ul>" + "".join(items) + "</ul>"))
    else:
        rows.append(("Credential", e(a.credential)))
    if a.providers:
        rows.append(("Providers", "<ul>" + "".join(
            f"<li>{e(p.name)}" + (f" at <code>{e(p.endpoint)}</code>" if p.endpoint else "")
            + f' <span class="soft">{e(p.basis)}' + (f": {e(p.source)}" if p.source else "") + "</span></li>"
            for p in a.providers) + "</ul>"))
    if a.mcp_servers:
        rows.append(("MCP servers", "<ul>" + "".join(
            f"<li>{e(s.name)}: {e(s.transport)} <code>{e(s.target)}</code> <span class=\"soft\">{e(s.source)}</span></li>"
            for s in a.mcp_servers) + "</ul>"))
    if a.approval:
        rows.append(("Approval", e(a.approval)))
    if a.sandbox:
        rows.append(("Sandbox", e(a.sandbox)))
    if a.sessions.count:
        rows.append(("Sessions", f"{a.sessions.count} session files in <code>{e(a.sessions.where)}</code>, newest {e(a.sessions.newest)}"))
    if a.config_files:
        rows.append(("Config read", "<ul>" + "".join(f"<li><code>{e(p)}</code></li>" for p in a.config_files) + "</ul>"))
    if a.note:
        rows.append(("Note", e(a.note)))
    rows.append(("Layout from", e({"tools": "the same paths shrapnel and blackbox read", "docs": "vendor documentation, December 2026; the note says what it left out",
                                   "memory": "memory; the vendor docs do not give the path"}.get(a.basis, a.basis))))
    body = "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"

    mine = [(f.severity.value, f.rule, f.agent, f.title, f.detail, f.source) for f in report.for_agent(a.name)]
    if mine:
        body += '<p class="tag">muster</p>' + _finding_rows(mine)
    for t in a.tools:
        label = e(t.tool) + (f' <span class="soft">{e(t.note)}</span>' if t.note else "")
        if t.findings:
            body += f'<p class="tag">{label}</p>' + _finding_rows(
                [(f["severity"], f["rule"], a.name, f["title"], f.get("detail", ""), f.get("source", "")) for f in t.findings])
        else:
            body += f'<p class="tag">{label}</p><p class="soft small">No findings.</p>'
    summary = (f"<h3>{e(a.name)}</h3><span class=\"soft small\">{e(a.vendor)}</span>"
               f"<span class=\"small\">{e(counts_text(config_counts(report, a), 'no config findings'))}</span>")
    return f'<details id="{e(a.id)}"><summary>{summary}</summary>{body}</details>'


_THIN = {"shrapnel": "Config", "blackbox": "History", "subtext": "Files"}


def _thin_sentence(tools: dict[str, str]) -> str:
    """Which columns lose detail because an optional tool is not installed."""
    columns = [_THIN[name] for name, version in tools.items() if version == "not installed" and name in _THIN]
    if not columns:
        return " All three are optional." if tools else ""
    named = columns[0] if len(columns) == 1 else ", ".join(columns[:-1]) + " and " + columns[-1]
    return f" All three are optional. Without the missing ones the {named} column{'s are' if len(columns) > 1 else ' is'} thinner."


def _provider_matrix(report: Report) -> str:
    names: list[str] = []
    for a in report.agents:
        for p in a.providers:
            if p.name not in names:
                names.append(p.name)
    if not names:
        return ""
    out = ['<div class="scroll"><table><thead><tr><th>Agent</th>' + "".join(f"<th>{e(n)}</th>" for n in names)
           + "</tr></thead><tbody>"]
    for a in report.agents:
        cells = []
        for n in names:
            p = next((p for p in a.providers if p.name == n), None)
            cells.append(f'<td><span class="yes">{e(p.basis)}</span></td>' if p else '<td class="soft">·</td>')
        out.append(f'<tr><td><a href="#{e(a.id)}">{e(a.name)}</a></td>' + "".join(cells) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def render_wait(step: str, done: int, total: int, seconds: float) -> str:
    """The page shown while the machine is being read. It reloads itself each second; there is no script."""
    total = max(total, 1)
    done = max(0, min(done, total))
    return "\n".join([
        "<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{e(PAGE_CSP)}">',
        '<meta name="referrer" content="no-referrer">', '<meta http-equiv="refresh" content="1">',
        "<title>muster is reading</title>", f"<style>{CSS}</style></head><body>",
        f"<header><h1>{LOGO_SVG}</h1></header>",
        '<p class="lead">Calling the roll.</p>',
        f'<progress value="{done}" max="{total}">{done} of {total}</progress>',
        f'<p>{e(step[:1].upper() + step[1:]) if step else "Starting"}. Step {done} of {total}, {seconds:.0f} s so far.</p>',
        '<p class="soft small">This page reloads itself each second and shows the roll when the reading is done. '
        "Session logs and instruction files take the longest. Nothing is sent anywhere.</p>",
        "</body></html>"])


def render_html(report: Report, live: bool = False) -> str:
    n = len(report.agents)
    worst = next((s for s in SEVERITIES if any(f.severity.value == s for f in report.findings)), "")
    parts = [
        "<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{e(PAGE_CSP)}">',
        '<meta name="referrer" content="no-referrer">',
        "<title>muster</title>", f"<style>{CSS}</style></head><body>",
        f"<header><h1>{LOGO_SVG}</h1></header>",
        f'<p class="lead">{n} agent{"s" if n != 1 else ""} found on this machine'
        + (f", {len(report.findings)} findings, the worst {e(worst)}." if report.findings else ", no findings.") + "</p>",
        f'<p class="soft small">Read {e(report.generated_at)} on {e(report.host)} by muster {e(report.tool_version)}. '
        + ("Reload the page to read again. " if live else "") + "Nothing on this page was sent anywhere.</p>",
        f'<p class="soft small">{e(tools_sentence(report.tools))}{e(_thin_sentence(report.tools))}</p>',
    ]
    if report.agents:
        parts.append('<h2>The roll</h2><div class="scroll"><table><thead><tr><th>Agent</th><th>Version</th><th>Credential</th>'
                     '<th>Provider</th><th class="num">MCP</th><th>Config</th><th>History</th><th>Files</th></tr></thead><tbody>')
        for a in report.agents:
            parts.append(
                f'<tr><td><a href="#{e(a.id)}">{e(a.name)}</a></td><td>{e(version_cell(a))}</td>'
                f"<td>{e(credential_label(a))}</td><td>{e(providers_cell(a))}</td>"
                f'<td class="num">{len(a.mcp_servers)}</td><td>{e(counts_text(config_counts(report, a), "no findings"))}</td>'
                f"<td>{e(history_cell(a))}</td><td>{e(tool_cell(a, 'subtext'))}</td></tr>")
        parts.append("</tbody></table></div>")
        parts.append(f'<p class="soft small">{e(CAVEAT)} Config counts muster and shrapnel findings, History is blackbox on '
                     "the newest sessions, Files is subtext on the instruction files each agent loads.</p>")
        matrix = _provider_matrix(report)
        if matrix:
            parts.append("<h2>Who talks to whom</h2>" + matrix
                         + '<p class="soft small">Each cell says how muster knows: the agent\'s default, a config file, '
                         "an environment variable or a stored credential.</p>")
    if report.findings:
        parts.append("<h2>Findings</h2>" + _finding_rows(
            [(f.severity.value, f.rule, f.agent, f.title, f.detail, f.source) for f in report.findings]))
    if report.agents:
        parts.append("<h2>Each agent</h2>" + "".join(_agent_detail(report, a) for a in report.agents))
    parts.append('<h2>Not found</h2><p class="soft">' + e(", ".join(report.not_found) or "Every known agent was found.") + "</p>")
    missing = [name for name, v in report.tools.items() if v == "not installed"]
    parts.append("<footer class=\"soft small\">"
                 + (f"<p>Not installed: {e(', '.join(missing))}. They are optional. "
                    "<code>pip install 'agent-muster[tools]'</code> adds them.</p>" if missing else "")
                 + "".join(f"<p>{e(note)}</p>" for note in report.notes)
                 + "<p>Rules: " + "; ".join(f"<code>{e(k)}</code> {e(v)}" for k, v in RULES.items()) + ".</p>"
                 + "<p>muster reads files. It does not ask a provider whether a credential works, start an agent or an "
                 "MCP server, or change anything. Its limits are listed in LIMITS.md.</p></footer>")
    parts.append("</body></html>")
    return "\n".join(parts)
