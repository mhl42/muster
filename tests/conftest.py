"""A made-up home folder with a dozen agents in it, some of them badly set up."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from muster.context import Context

# Every secret value planted in the fake home. None of them may ever appear in muster's output.
SECRETS = {
    "codex_access": "codex-access-token-value-9f2c41aa",
    "codex_refresh": "codex-refresh-token-value-77b1",
    "opencode_plain": "sk-opencodeplainkey0123456789abcdef",
    "opencode_arg": "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "opencode_oauth": "opencode-oauth-access-55aa91",
    "opencode_minimax": "minimax-stored-api-key-31337",
    "mini_agent": "mini-agent-plain-yaml-key-424242",
    "deepcode": "deepcode-settings-api-key-0001",
    "qwen": "qwen-expired-access-token-8888",
    "pi": "pi-auth-json-key-value-2468",
    "goose_header": "goose-bearer-secret-value-13579",
    "env": "env-var-secret-value-1122334455",
}


def _write(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _npm_binary(root: Path, package: str, version: str, name: str) -> None:
    pkg = root / "lib" / "node_modules" / package
    _write(pkg / "package.json", json.dumps({"name": package, "version": version, "bin": {name: "bin/cli.js"}}))
    script = _write(pkg / "bin" / "cli.js", "#!/usr/bin/env node\n", 0o755)
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "bin" / name).symlink_to(script)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    past_ms = int((time.time() - 86400) * 1000)

    # Claude Code, pointed at DeepSeek through its settings.
    _write(h / ".claude" / "settings.json", json.dumps({
        "env": {"ANTHROPIC_BASE_URL": "https://api.deepseek.com/anthropic", "MAX_THINKING_TOKENS": "31999"},
        "permissions": {"allow": ["Read"]}}))

    # Codex: a provider override, an MCP server over plain HTTP, a login file other users can read.
    _write(h / ".codex" / "config.toml",
           'model_provider = "deepseek"\n\n[model_providers.deepseek]\nbase_url = "https://api.deepseek.com/v1"\n'
           'env_key = "DEEPSEEK_API_KEY"\n\n[mcp_servers.docs]\nurl = "http://mcp.example.com/sse?token=abc"\n')
    _write(h / ".codex" / "auth.json", json.dumps({
        "OPENAI_API_KEY": None, "last_refresh": "2026-12-01T10:00:00Z",
        "tokens": {"access_token": SECRETS["codex_access"], "refresh_token": SECRETS["codex_refresh"]}}), 0o644)
    _write(h / ".codex" / "sessions" / "2026" / "12" / "rollout-2026-12-01T10-00-00-0f0f0f0f-1111-2222-3333-444444444444.jsonl", "")

    # opencode: JSONC config with a key in plain text, a token on a command line, a stale OAuth entry.
    _write(h / ".config" / "opencode" / "opencode.jsonc", """{
  // providers
  "model": "deepseek/deepseek-chat",
  "provider": {"deepseek": {"options": {"apiKey": "%s", "baseURL": "https://api.deepseek.com"}}},
  "mcp": {
    "gh": {"type": "local", "command": ["npx", "-y", "gh-server", "--token", "%s"]},
    "<script>alert(1)</script>": {"type": "remote", "url": "https://mcp.example.com/mcp"},
    "off": {"type": "local", "command": ["nope"], "enabled": false},
  },
}""" % (SECRETS["opencode_plain"], SECRETS["opencode_arg"]))
    _write(h / ".local" / "share" / "opencode" / "auth.json", json.dumps({
        "anthropic": {"type": "oauth", "access": SECRETS["opencode_oauth"], "refresh": "r", "expires": past_ms},
        "minimax": {"type": "api", "key": SECRETS["opencode_minimax"]}}))

    # Pi.
    _write(h / ".pi" / "agent" / "auth.json", json.dumps({"deepseek": {"key": SECRETS["pi"]}}))
    _write(h / ".pi" / "agent" / "mcp.json", json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["fs"]}}}))

    # MiniMax Mini-Agent: key in plain YAML.
    _write(h / ".mini-agent" / "config" / "config.yaml",
           f'api_key: "{SECRETS["mini_agent"]}"\napi_base: https://api.minimax.io\nmodel: MiniMax-M2\n', 0o644)

    # Deep Code.
    _write(h / ".deepcode" / "settings.json", json.dumps({
        "env": {"MODEL": "deepseek-chat", "BASE_URL": "https://api.deepseek.com", "API_KEY": SECRETS["deepcode"]}}))

    # Qwen Code: an expired login with no refresh token.
    _write(h / ".qwen" / "oauth_creds.json", json.dumps({"access_token": SECRETS["qwen"], "expiry_date": past_ms}))

    # Goose: YAML extensions.
    _write(h / ".config" / "goose" / "config.yaml",
           "GOOSE_PROVIDER: anthropic\nextensions:\n  developer:\n    type: builtin\n    enabled: true\n"
           "  tracker:\n    type: sse\n    uri: http://tracker.internal.example.org/sse\n    headers:\n"
           f"      Authorization: {SECRETS['goose_header']}\n    enabled: true\n")

    # Cline, as an editor extension.
    (h / ".vscode" / "extensions" / "saoudrizwan.claude-dev-3.2.1").mkdir(parents=True)
    (h / ".vscode" / "extensions" / "saoudrizwan.claude-dev-3.10.0").mkdir(parents=True)

    # A config file that is not valid.
    _write(h / ".kiro" / "settings" / "mcp.json", "{not json")

    # Programs on PATH: Codex from npm, and a `pi` that is some other program.
    _npm_binary(h / "npm", "@openai/codex", "0.170.0", "codex")
    _npm_binary(h / "other", "pi-calculator", "3.1.4", "pi")
    return h


@pytest.fixture
def ctx(home: Path) -> Context:
    environ = {"PATH": os.pathsep.join([str(home / "npm" / "bin"), str(home / "other" / "bin")]),
               "DEEPSEEK_API_KEY": SECRETS["env"]}
    return Context(home=home, environ=environ, platform="linux", use_keychain=False)
