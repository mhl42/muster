from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from conftest import SECRETS, WINDOWS
from muster.context import Context
from muster.model import CRED_EXPIRED, CRED_NONE, CRED_PRESENT, CRED_UNKNOWN
from muster.page import render_html
from muster.report import render_text
from muster.scan import Options, run

OFF = Options(use_tools=False)


@pytest.fixture
def report(ctx):
    return run(ctx, OFF)


def agent(report, name):
    return next(a for a in report.agents if a.name == name)


def rules(report, name):
    return sorted({f.rule for f in report.for_agent(name)})


def test_finds_the_agents_that_are_there_and_no_others(report):
    assert [a.name for a in report.agents] == [
        "Claude Code", "Codex", "opencode", "Pi", "Mini-Agent", "Deep Code", "Cline", "Goose", "Kiro", "Qwen Code"]
    assert "Cursor" in report.not_found and "Aider" in report.not_found


def test_version_comes_from_disk(report):
    codex = agent(report, "Codex")
    assert (codex.version, codex.version_basis) == ("0.170.0", "package.json")
    assert agent(report, "Cline").version == "3.10.0"          # the newer of two extension folders
    assert agent(report, "Claude Code").version == ""          # no binary, so no version, and muster says so


def test_a_common_binary_name_needs_the_right_package_behind_it(ctx, home):
    (home / ".pi").rename(home / ".pi-gone")
    assert "Pi" in run(ctx, OFF).not_found                     # the `pi` on PATH is pi-calculator


def test_credential_states(report):
    assert agent(report, "Codex").credential == CRED_PRESENT
    assert agent(report, "opencode").credential == CRED_PRESENT   # one entry is stale but has a refresh token
    assert agent(report, "Qwen Code").credential == CRED_EXPIRED
    assert agent(report, "Claude Code").credential == CRED_NONE
    assert agent(report, "Cline").credential == CRED_UNKNOWN      # editor secret storage is not read
    codex_file = agent(report, "Codex").credentials[0]
    assert codex_file.refreshable
    if WINDOWS:
        assert codex_file.mode == "" and not codex_file.open_to_others   # no file modes there, so none is claimed
    else:
        assert codex_file.mode == "0644" and codex_file.open_to_others
    assert "tokens" in codex_file.detail                          # key names, never values


def test_env_credentials_are_named_not_read(ctx, home):
    (home / ".aider.conf.yml").write_text("model: deepseek/deepseek-chat\n")
    aider = agent(run(ctx, OFF), "Aider")
    assert aider.credential == CRED_PRESENT
    assert [(c.kind, c.where) for c in aider.credentials] == [("env", "DEEPSEEK_API_KEY")]
    assert [p.name for p in aider.providers] == ["DeepSeek"]


def test_providers(report):
    names = lambda n: [p.name for p in agent(report, n).providers]  # noqa: E731
    assert names("Claude Code") == ["DeepSeek"]                   # the override replaces the default
    assert names("Codex") == ["DeepSeek"]
    assert names("opencode") == ["DeepSeek", "Anthropic", "MiniMax"]
    assert names("Pi") == ["DeepSeek"]
    assert names("Mini-Agent") == ["MiniMax"]
    assert names("Deep Code") == ["DeepSeek"]
    assert names("Goose") == ["Anthropic"]
    assert names("Qwen Code") == ["Alibaba (Qwen)"]
    assert agent(report, "Claude Code").providers[0].endpoint == "https://api.deepseek.com"


def test_mcp_servers(report):
    oc = {s.name: s for s in agent(report, "opencode").mcp_servers}
    assert set(oc) == {"gh", "<script>alert(1)</script>"}         # the disabled one is left out
    assert oc["gh"].target == "npx -y gh-server --token <redacted>"
    assert agent(report, "Codex").mcp_servers[0].target == "http://mcp.example.com/sse"   # query string dropped
    goose = agent(report, "Goose").mcp_servers
    assert [(s.name, s.transport) for s in goose] == [("tracker", "http")]
    assert agent(report, "Pi").mcp_servers[0].target == "npx fs"


def test_findings(report):
    assert rules(report, "Claude Code") == ["MU004"]
    assert rules(report, "Codex") == (["MU004", "MU006"] if WINDOWS else ["MU002", "MU004", "MU006"])
    assert rules(report, "opencode") == ["MU001"]
    assert rules(report, "Mini-Agent") == ["MU001"]
    assert rules(report, "Deep Code") == ["MU001"]
    assert rules(report, "Qwen Code") == ["MU003"]
    assert rules(report, "Goose") == ["MU001", "MU006"]
    assert rules(report, "Kiro") == ["MU008"]
    assert rules(report, "Pi") == []
    plain = [f for f in report.for_agent("opencode") if f.rule == "MU001"]
    assert any("provider.deepseek.options.apiKey" in f.title for f in plain)
    assert not any("MAX_THINKING_TOKENS" in f.title for f in report.findings)


def test_no_secret_value_reaches_any_output(report):
    outputs = {
        "json": json.dumps(report.to_dict()),
        "text": render_text(report, verbose=True),
        "html": render_html(report),
    }
    for kind, text in outputs.items():
        for name, secret in SECRETS.items():
            assert secret not in text, f"{name} leaked into the {kind} output"
    assert "token=abc" not in outputs["json"]


def test_reports_do_not_carry_the_home_path(report, home):
    outputs = json.dumps(report.to_dict()) + render_text(report, verbose=True) + render_html(report)
    # As the path is written, as JSON writes a Windows path, and with forward slashes.
    for spelling in (str(home), json.dumps(str(home))[1:-1], home.as_posix()):
        assert spelling not in outputs
    assert agent(report, "Codex").config_files == ["~/.codex/config.toml"]
    assert all(e.where.startswith("~/") for a in report.agents for e in a.installed)


def test_expired_only_when_the_file_says_so(ctx):
    long_ago = datetime(2020, 1, 1, tzinfo=timezone.utc)
    assert agent(run(ctx, Options(use_tools=False, now=long_ago)), "Qwen Code").credential == CRED_PRESENT


def test_another_home_leaves_this_shell_out(home, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRETS["env"])
    other = Context.from_env(home=home)
    assert other.environ == {} and not other.use_keychain
    assert agent(run(other, OFF), "Claude Code").credential == CRED_NONE


def test_keychain_is_asked_only_whether_an_item_exists(home):
    asked = []
    ctx = Context(home=home, environ={}, platform="darwin", keychain_has=lambda s: asked.append(s) or True,
                  app_dirs=[home / "Applications"])
    claude = agent(run(ctx, OFF), "Claude Code")
    assert asked[0] == "Claude Code-credentials"
    assert claude.credential == CRED_PRESENT and claude.credentials[0].kind == "keychain"


def test_mac_application_version(home):
    import plistlib
    bundle = home / "Applications" / "Cursor.app" / "Contents"
    bundle.mkdir(parents=True)
    (bundle / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "2.4.1"}))
    ctx = Context(home=home, environ={}, platform="darwin", use_keychain=False, app_dirs=[home / "Applications"])
    cursor = agent(run(ctx, OFF), "Cursor")
    assert (cursor.version, cursor.version_basis) == ("2.4.1", "Info.plist")


def test_update_check_is_off_unless_asked(ctx, monkeypatch):
    from muster import updates

    calls = []
    monkeypatch.setattr(updates, "latest", lambda registry, name: calls.append((registry, name)) or "0.176.0")
    run(ctx, OFF)
    assert calls == []
    report = run(ctx, Options(use_tools=False, check_updates=True))
    assert calls == [("npm", "@openai/codex")]                  # only agents with a version read from disk
    codex = agent(report, "Codex")
    assert codex.behind and "MU007" in rules(report, "Codex")


def test_with_the_three_tools(ctx):
    pytest.importorskip("shrapnel")
    pytest.importorskip("blackbox")
    pytest.importorskip("subtext")
    report = run(ctx, Options())
    assert set(report.tools) == {"shrapnel", "blackbox", "subtext"}
    codex = agent(report, "Codex")
    assert "shrapnel" in [t.tool for t in codex.tools]
    text = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    for secret in SECRETS.values():
        assert secret not in text


def test_text_report_shape(report):
    text = render_text(report)
    assert text.startswith("muster 0.3.0: 10 agents found on this machine")
    assert "does not ask the provider" in text
    line = next(l for l in text.splitlines() if l.startswith("Codex"))
    assert "0.170.0" in line and "present (file)" in line and "DeepSeek" in line


def test_layouts_confirmed_from_vendor_docs(ctx, home):
    def put(rel, data):
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data))

    put(".config/amp/settings.jsonc", '{\n  // amp\n  "amp.mcpServers": {"pw": {"command": "npx", "args": ["playwright-mcp"]}},\n}')
    put(".aws/amazonq/cli-agents/default.json", {"mcpServers": {"aws-docs": {"command": "uvx", "args": ["docs"]}}})
    put(".config/kilo/kilo.jsonc", {"mcp": {"ctx": {"type": "remote", "url": "https://mcp.example.com/mcp"}}})
    put(".config/devin/mcp_config.json", {"mcpServers": {"gh": {"serverUrl": "https://api.example.com/mcp"}}})
    put(".codewhale/mcp.json", {"mcpServers": {"fs": {"command": "fs-server"}}})
    put(".codewhale/sessions/one.json", "{}")
    put(".copilot/providers.json", {"deepseek": {"apiKey": SECRETS["deepcode"], "baseUrl": "https://api.deepseek.com"}})
    put(".copilot/mcp-config.json", {"mcpServers": {"notes": {"command": "notes-mcp"}}})
    put(".cline/data/settings/cline_mcp_settings.json", {"mcpServers": {"db": {"command": "db-mcp"}}})
    put(".cline/data/settings/providers.json", {"anthropic": {"apiKey": SECRETS["pi"]}})
    put(".kiro/secrets.json", {"client": SECRETS["qwen"]})
    put(".qwen/.env", f"DASHSCOPE_API_KEY={SECRETS['qwen']}\n")
    report = run(ctx, OFF)
    servers = lambda n: [s.name for s in agent(report, n).mcp_servers]  # noqa: E731
    assert servers("Amp") == ["pw"]
    assert servers("Amazon Q Developer CLI") == ["aws-docs"]
    assert servers("Kilo Code") == ["ctx"]
    assert servers("Windsurf (Devin Desktop)") == ["gh"]
    assert servers("CodeWhale") == ["fs"] and agent(report, "CodeWhale").sessions.count == 1
    assert servers("Copilot CLI") == ["notes"]
    assert "VS Code (Copilot)" in report.not_found                    # a shared file alone is not an install
    assert "MU001" in rules(report, "Copilot CLI")
    assert [p.name for p in agent(report, "Copilot CLI").providers] == ["DeepSeek"]
    cline = agent(report, "Cline")
    assert servers("Cline") == ["db"] and cline.credential == CRED_PRESENT
    assert agent(report, "Kiro").credential == CRED_PRESENT
    assert agent(report, "Qwen Code").credential == CRED_PRESENT      # the .env beside an expired OAuth file
    text = json.dumps(report.to_dict()) + render_text(report, verbose=True) + render_html(report)
    for secret in SECRETS.values():
        assert secret not in text


def test_progress_counts_up_to_the_total_and_never_stops_the_roll(ctx):
    seen = []
    report = run(ctx, OFF, lambda text, done, total: seen.append((text, done, total)))
    totals = {total for _, _, total in seen}
    assert len(totals) == 1 and seen[-1][1] == seen[-1][2] == totals.pop()
    assert [done for _, done, _ in seen] == sorted(done for _, done, _ in seen)
    assert any(text == "looking for Codex" for text, _, _ in seen)
    assert any(note.startswith("read in ") for note in report.notes)

    def broken(text, done, total):
        raise RuntimeError("display fell over")

    assert len(run(ctx, OFF, broken).agents) == len(report.agents)


def test_progress_line_shows_on_a_terminal_only(ctx, capsys):
    import io

    from muster.cli import _Ticker, main

    class Terminal(io.StringIO):
        def isatty(self):
            return True

    stream = Terminal()
    ticker = _Ticker(stream)
    ticker("looking for Codex", 3, 30)
    assert "muster: looking for Codex (3/30)" in stream.getvalue()
    ticker.clear()
    assert stream.getvalue().endswith("\r\x1b[2K")
    for silent in (_Ticker(io.StringIO()), _Ticker(Terminal(), quiet=True)):
        silent("looking for Codex", 3, 30)
        silent.clear()
        assert silent.stream.getvalue() == ""

    assert main(["--home", str(ctx.home), "--no-tools"]) == 0
    captured = capsys.readouterr()
    assert captured.err == "" and "Optional tools: not used (--no-tools)." in captured.out


def test_optional_tools_are_named_with_their_state(ctx):
    from muster.page import render_html
    from muster.report import render_text

    report = run(ctx, OFF)
    report.tools = {"shrapnel": "0.3.0", "blackbox": "not installed", "subtext": "not installed"}
    text, page = render_text(report), render_html(report)
    line = "Optional tools: shrapnel 0.3.0, blackbox not installed, subtext not installed."
    assert line in text.replace("\n", " ") and "agent-muster[tools]" in text
    assert line in page and "the History and Files columns are thinner" in page
