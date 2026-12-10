"""The edges of what muster can know, pinned.

Each test asserts a miss listed in LIMITS.md. When muster learns to see one, its test fails, and that is the
signal to move the line in LIMITS.md.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from muster.context import Context
from muster.model import CRED_NONE, CRED_PRESENT, CRED_UNKNOWN
from muster.scan import Options, run

OFF = Options(use_tools=False)
ROOT = Path(__file__).resolve().parent.parent


def agent(report, name):
    return next(a for a in report.agents if a.name == name)


def test_every_pinned_limit_has_its_test():
    named = re.findall(r"`(test_[a-z0-9_]+)`", (ROOT / "LIMITS.md").read_text(encoding="utf-8"))
    assert len(named) == 10 and len(set(named)) == 10
    for name in named:
        assert name in globals(), f"LIMITS.md names {name}, which is not in this file"


def test_a_dead_credential_still_reads_as_present(ctx, home):
    (home / ".codex" / "auth.json").write_text(json.dumps({"tokens": {"access_token": "revoked-long-ago"}}))
    assert agent(run(ctx, OFF), "Codex").credential == CRED_PRESENT


def test_a_program_outside_path_is_missed(ctx, home):
    tool = home / "tools" / "node_modules" / "@sourcegraph" / "amp"
    tool.mkdir(parents=True)
    (tool / "package.json").write_text(json.dumps({"name": "@sourcegraph/amp", "version": "1.0.0"}))
    assert "Amp" in run(ctx, OFF).not_found


def test_editor_logins_are_unknown(ctx):
    assert agent(run(ctx, OFF), "Cline").credential == CRED_UNKNOWN


def test_flow_style_yaml_is_skipped(ctx, home):
    (home / ".config" / "goose" / "config.yaml").write_text(
        "extensions: {tracker: {type: sse, uri: 'https://mcp.example.com/sse'}}\n")
    assert agent(run(ctx, OFF), "Goose").mcp_servers == []


def test_a_secret_under_a_dull_name_is_not_flagged(ctx, home):
    (home / ".deepcode" / "settings.json").write_text(json.dumps({"env": {"NOTE": "hunter2hunter2hunter2"}}))
    report = run(ctx, OFF)
    assert not report.for_agent("Deep Code")
    assert "hunter2" not in json.dumps(report.to_dict())          # missed, and still not printed


def test_a_short_bare_argument_is_shown(ctx, home):
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"db": {"command": "db-server", "args": ["hunter2"]}}}))
    assert agent(run(ctx, OFF), "Pi").mcp_servers[0].target == "db-server hunter2"


def test_long_bare_arguments_and_path_segments_are_redacted(ctx, home):
    token = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "db": {"command": "db-server", "args": [token]},
        "web": {"url": f"https://mcp.example.com/{token}/sse"}}}))
    targets = [s.target for s in agent(run(ctx, OFF), "Pi").mcp_servers]
    assert targets == ["db-server <redacted>", "https://mcp.example.com/<redacted>/sse"]


def test_a_bare_binary_has_no_version(ctx, home):
    binary = home / "npm" / "bin" / "goose"
    binary.write_text("#!/bin/sh\necho 1.2.3\n")
    os.chmod(binary, 0o755)
    goose = agent(run(ctx, OFF), "Goose")
    assert goose.version == ""
    assert agent(run(ctx, Options(use_tools=False, run_version=True)), "Goose").version == "1.2.3"


def test_another_home_knows_nothing_of_the_shell(home, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "set-in-this-shell-only")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.deepseek.com/v1")
    (home / ".aider.conf.yml").write_text("dark-mode: true\n")
    aider = agent(run(Context.from_env(home=home), OFF), "Aider")
    assert aider.credential == CRED_NONE and aider.providers == []


def test_a_local_proxy_hides_the_provider(ctx, home):
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://localhost:4000"}}))
    claude = agent(run(ctx, OFF), "Claude Code")
    assert [p.name for p in claude.providers] == ["local (localhost)"]


def test_project_config_is_not_read_for_inventory_agents(home):
    project = home / "code" / "app"
    (project / ".pi").mkdir(parents=True)
    (project / ".pi" / "mcp.json").write_text(json.dumps({"mcpServers": {"extra": {"command": "x"}}}))
    ctx = Context(home=home, environ={}, platform="linux", use_keychain=False, project=project)
    assert [s.name for s in agent(run(ctx, OFF), "Pi").mcp_servers] == ["files"]
