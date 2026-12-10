"""The harness registry: where each AI coding agent keeps its things.

One entry per agent. Adding an agent is mostly adding data here. Paths use
these tokens, expanded by paths.expand():

  ~          the home folder
  {root}     the agent's own folder: `home_env` when that variable is set, otherwise the first marker
  {config}   $XDG_CONFIG_HOME or ~/.config
  {data}     $XDG_DATA_HOME or ~/.local/share
  {appdata}  ~/Library/Application Support on macOS, ~/.config on Linux
  {editor}   every VS Code family editor's user folder (one path per editor)

`basis` says how well muster knows the layout:
  tools   the same paths are read by shrapnel or blackbox, which have tests against real files
  docs    checked against the vendor's documentation in December 2026
  memory  not yet checked against documentation or a real install
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Harness:
    id: str
    name: str
    vendor: str
    depth: str = "inventory"
    basis: str = "memory"
    note: str = ""
    binaries: tuple[str, ...] = ()
    strict_binary: bool = False          # the binary name is common, so it only counts with the right package behind it
    markers: tuple[str, ...] = ()        # files or folders whose presence means the agent was installed or used
    home_env: str = ""
    apps: tuple[str, ...] = ()           # macOS application bundle names
    extensions: tuple[str, ...] = ()     # editor extension ids
    configs: tuple[str, ...] = ()
    creds: tuple[str, ...] = ()
    cred_keys_are_providers: bool = False
    login_keys: tuple[tuple[str, str], ...] = ()   # (config file, key): a non-empty value means someone signed in
    keychain: tuple[str, ...] = ()       # macOS keychain service names
    env_keys: tuple[str, ...] = ()
    login_elsewhere: str = ""            # where the sign-in lives when muster cannot look
    sessions: tuple[tuple[str, str], ...] = ()     # (folder, glob)
    package: tuple[str, str] = ("", "")  # (registry, name): npm or pypi
    provider: str = ""                   # the provider used unless configured otherwise; empty for bring-your-own
    base_env: tuple[str, ...] = ()       # variables that point the agent at another endpoint
    provider_env: tuple[tuple[str, str], ...] = () # (variable, provider it switches to)
    shrapnel: str = ""                   # this agent's name in shrapnel
    blackbox: str = ""                   # this agent's name in blackbox
    instructions: tuple[str, ...] = ()   # home-relative prefixes of instruction files, to place subtext findings


_EDITOR_SECRETS = "the editor's secret storage"
_APP_STORAGE = "the application's own storage"

HARNESSES: tuple[Harness, ...] = (
    Harness(
        id="claude-code", name="Claude Code", vendor="Anthropic", depth="full", basis="tools",
        binaries=("claude",), markers=("~/.claude", "~/.claude.json"), home_env="CLAUDE_CONFIG_DIR",
        configs=("{root}/settings.json", "{root}/settings.local.json", "~/.claude.json"),
        creds=("{root}/.credentials.json",), keychain=("Claude Code-credentials",),
        env_keys=("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"),
        sessions=(("{root}/projects", "**/*.jsonl"),),
        package=("npm", "@anthropic-ai/claude-code"), provider="Anthropic", base_env=("ANTHROPIC_BASE_URL",),
        provider_env=(("CLAUDE_CODE_USE_BEDROCK", "Amazon Bedrock"), ("CLAUDE_CODE_USE_VERTEX", "Google Vertex AI")),
        shrapnel="Claude Code", blackbox="Claude Code", instructions=(".claude/",),
    ),
    Harness(
        id="codex", name="Codex", vendor="OpenAI", depth="full", basis="tools",
        binaries=("codex",), markers=("~/.codex",), home_env="CODEX_HOME",
        configs=("{root}/config.toml",), creds=("{root}/auth.json",),
        env_keys=("OPENAI_API_KEY", "CODEX_API_KEY"),
        sessions=(("{root}/sessions", "**/rollout-*.jsonl"),),
        package=("npm", "@openai/codex"), provider="OpenAI", base_env=("OPENAI_BASE_URL",),
        shrapnel="Codex", blackbox="Codex", instructions=(".codex/",),
    ),
    Harness(
        id="gemini-cli", name="Gemini CLI", vendor="Google", depth="full", basis="tools",
        note="Shares ~/.gemini with Antigravity.",
        binaries=("gemini",), markers=("~/.gemini/settings.json", "~/.gemini/oauth_creds.json", "~/.gemini/tmp"),
        configs=("~/.gemini/settings.json",), creds=("~/.gemini/oauth_creds.json",),
        env_keys=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        sessions=(("~/.gemini/tmp", "*/chats/session-*.json*"),),
        package=("npm", "@google/gemini-cli"), provider="Google", base_env=("GOOGLE_GEMINI_BASE_URL",),
        provider_env=(("GOOGLE_GENAI_USE_VERTEXAI", "Google Vertex AI"),),
        shrapnel="Gemini CLI", blackbox="Gemini CLI", instructions=(".gemini/GEMINI.md", ".gemini/commands", ".gemini/extensions"),
    ),
    Harness(
        id="antigravity", name="Antigravity", vendor="Google", basis="docs",
        note="IDE and the agy CLI. Two MCP config paths are in circulation; muster reads both.",
        binaries=("agy", "antigravity"), apps=("Antigravity.app",),
        markers=("~/.gemini/antigravity", "~/.gemini/antigravity-cli", "~/.gemini/config/mcp_config.json"),
        configs=("~/.gemini/config/mcp_config.json", "~/.gemini/antigravity/mcp_config.json",
                 "~/.gemini/antigravity-cli/settings.json"),
        creds=("~/.gemini/antigravity/mcp_oauth_tokens.json",),
        login_elsewhere="a Google sign-in muster does not look for; the file listed holds MCP server tokens",
        provider="Google",
        instructions=(".gemini/skills", ".gemini/antigravity/skills", ".gemini/antigravity-cli/skills"),
    ),
    Harness(
        id="cursor", name="Cursor", vendor="Anysphere", depth="full", basis="tools",
        binaries=("cursor", "cursor-agent"), apps=("Cursor.app",), markers=("~/.cursor", "{appdata}/Cursor"),
        configs=("~/.cursor/mcp.json", "~/.cursor/cli-config.json"),
        login_elsewhere=_APP_STORAGE,
        sessions=(("~/.cursor/projects", "*/agent-transcripts/**/*.jsonl"),
                  ("{appdata}/Cursor/User/globalStorage", "state.vscdb")),
        provider="Cursor", shrapnel="Cursor", blackbox="Cursor", instructions=(".cursor/",),
    ),
    Harness(
        id="vscode-copilot", name="VS Code (Copilot)", vendor="Microsoft / GitHub",
        binaries=("code",), apps=("Visual Studio Code.app",), extensions=("github.copilot", "github.copilot-chat"),
        markers=("{appdata}/Code/User",), configs=("{appdata}/Code/User/mcp.json",),
        login_elsewhere=_EDITOR_SECRETS, provider="GitHub Copilot", shrapnel="VS Code (Copilot)",
    ),
    Harness(
        id="copilot-cli", name="Copilot CLI", vendor="GitHub",
        binaries=("copilot",), strict_binary=True, markers=("~/.copilot",),
        configs=("~/.copilot/config.json", "~/.copilot/mcp-config.json"),
        login_keys=(("~/.copilot/config.json", "logged_in_users"), ("~/.copilot/config.json", "last_logged_in_user")),
        env_keys=("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
        sessions=(("~/.copilot/session-state", "*"),),
        package=("npm", "@github/copilot"), provider="GitHub Copilot",
    ),
    Harness(
        id="opencode", name="opencode", vendor="Anomaly", basis="docs",
        binaries=("opencode",), markers=("{config}/opencode", "{data}/opencode"),
        configs=("{config}/opencode/opencode.json", "{config}/opencode/opencode.jsonc", "{config}/opencode/config.json"),
        creds=("{data}/opencode/auth.json",), cred_keys_are_providers=True,
        sessions=(("{data}/opencode/storage/session", "**/*.json"), ("{data}/opencode", "*.db")),
        package=("npm", "opencode-ai"),
        instructions=(".config/opencode/AGENTS.md", ".config/opencode/skills", ".config/opencode/agents",
                      ".config/opencode/commands", ".config/opencode/agent", ".config/opencode/command"),
    ),
    Harness(
        id="pi", name="Pi", vendor="Earendil Works", basis="docs",
        binaries=("pi",), strict_binary=True, markers=("~/.pi/agent",), home_env="PI_CODING_AGENT_DIR",
        configs=("{root}/settings.json", "{root}/mcp.json", "{root}/models.json"),
        creds=("{root}/auth.json",), cred_keys_are_providers=True,
        sessions=(("{root}/sessions", "**/*.jsonl"),),
        package=("npm", "@earendil-works/pi-coding-agent"),
        instructions=(".pi/agent/AGENTS.md", ".pi/agent/SYSTEM.md", ".pi/agent/APPEND_SYSTEM.md", ".pi/agent/skills",
                      ".pi/agent/prompts"),
    ),
    Harness(
        id="minimax-code", name="MiniMax Code", vendor="MiniMax", basis="docs",
        note="Where mcode keeps its login token is not documented.",
        binaries=("mcode",), markers=("~/.minimax", "~/.minimax-code"), home_env="MINIMAX_DATA_DIR",
        configs=("{root}/config.yaml",), env_keys=("MCODE_PROVIDER_API_KEY", "MINIMAX_API_KEY"),
        login_elsewhere="a browser login whose token location is not documented",
        package=("npm", "@minimax-ai/code"), provider="MiniMax",
    ),
    Harness(
        id="mini-agent", name="Mini-Agent", vendor="MiniMax", basis="docs",
        binaries=("mini-agent",), markers=("~/.mini-agent",),
        configs=("~/.mini-agent/config/config.yaml",), env_keys=("MINIMAX_API_KEY",), provider="MiniMax",
    ),
    Harness(
        id="deepcode", name="Deep Code", vendor="Vegamo (community)", basis="docs",
        note="Not made by DeepSeek. DeepSeek publishes no harness of its own.",
        binaries=("deepcode",), markers=("~/.deepcode",), configs=("~/.deepcode/settings.json",),
        package=("npm", "@vegamo/deepcode-cli"), provider="DeepSeek", instructions=(".deepcode/skills",),
    ),
    Harness(
        id="codewhale", name="CodeWhale", vendor="CodeWhale (community)",
        note="Was DeepSeek-TUI. Not affiliated with DeepSeek. Config path is a guess.",
        binaries=("codewhale", "codew", "deepseek-tui"), markers=("~/.codewhale", "~/.deepseek"),
        configs=("~/.codewhale/config.toml", "~/.deepseek/config.toml"), env_keys=("DEEPSEEK_API_KEY",),
        package=("npm", "codewhale"), provider="DeepSeek",
    ),
    Harness(
        id="cline", name="Cline", vendor="Cline Bot", extensions=("saoudrizwan.claude-dev",),
        configs=("{editor}/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",),
        sessions=(("{editor}/globalStorage/saoudrizwan.claude-dev/tasks", "*"),), login_elsewhere=_EDITOR_SECRETS,
    ),
    Harness(
        id="roo-code", name="Roo Code", vendor="Roo Code", extensions=("rooveterinaryinc.roo-cline",),
        configs=("{editor}/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",),
        sessions=(("{editor}/globalStorage/rooveterinaryinc.roo-cline/tasks", "*"),), login_elsewhere=_EDITOR_SECRETS,
    ),
    Harness(
        id="kilo-code", name="Kilo Code", vendor="Kilo Code", extensions=("kilocode.kilo-code",),
        configs=("{editor}/globalStorage/kilocode.kilo-code/settings/mcp_settings.json",),
        sessions=(("{editor}/globalStorage/kilocode.kilo-code/tasks", "*"),), login_elsewhere=_EDITOR_SECRETS,
    ),
    Harness(
        id="windsurf", name="Windsurf", vendor="Cognition",
        binaries=("windsurf",), apps=("Windsurf.app",), markers=("~/.codeium/windsurf",),
        configs=("~/.codeium/windsurf/mcp_config.json",), login_elsewhere=_APP_STORAGE, provider="Windsurf",
        instructions=(".codeium/windsurf/",),
    ),
    Harness(
        id="goose", name="Goose", vendor="Block",
        binaries=("goose",), markers=("{config}/goose", "{data}/goose"),
        configs=("{config}/goose/config.yaml",), creds=("{config}/goose/secrets.yaml",), keychain=("goose",),
        sessions=(("{data}/goose/sessions", "*"),), instructions=(".config/goose/",),
    ),
    Harness(
        id="aider", name="Aider", vendor="Aider AI",
        note="Aider writes its chat history into each repository, so muster does not count sessions.",
        binaries=("aider",), markers=("~/.aider.conf.yml", "~/.aider"), configs=("~/.aider.conf.yml",),
        env_keys=("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY"),
        package=("pypi", "aider-chat"),
    ),
    Harness(
        id="kiro", name="Kiro", vendor="Amazon",
        binaries=("kiro", "kiro-cli"), apps=("Kiro.app",), markers=("~/.kiro",),
        configs=("~/.kiro/settings/mcp.json",), login_elsewhere=_APP_STORAGE, provider="Amazon (Kiro)",
        instructions=(".kiro/steering",),
    ),
    Harness(
        id="amp", name="Amp", vendor="Sourcegraph",
        binaries=("amp",), strict_binary=True, markers=("{config}/amp", "{data}/amp"),
        configs=("{config}/amp/settings.json",), creds=("{data}/amp/secrets.json",), env_keys=("AMP_API_KEY",),
        package=("npm", "@sourcegraph/amp"), provider="Amp",
    ),
    Harness(
        id="amazon-q", name="Amazon Q Developer CLI", vendor="Amazon",
        binaries=("qchat",), markers=("~/.aws/amazonq",), configs=("~/.aws/amazonq/mcp.json",),
        login_elsewhere="the AWS sign-in cache", provider="Amazon Q",
    ),
    Harness(
        id="qwen-code", name="Qwen Code", vendor="Alibaba",
        binaries=("qwen",), markers=("~/.qwen",), configs=("~/.qwen/settings.json",),
        creds=("~/.qwen/oauth_creds.json",), env_keys=("DASHSCOPE_API_KEY",),
        package=("npm", "@qwen-code/qwen-code"), provider="Alibaba (Qwen)",
    ),
    Harness(
        id="crush", name="Crush", vendor="Charm",
        binaries=("crush",), markers=("{config}/crush", "{data}/crush"),
        configs=("{config}/crush/crush.json",), creds=("{data}/crush/crush.json",),
        package=("npm", "@charmland/crush"),
    ),
    Harness(
        id="droid", name="Droid", vendor="Factory",
        binaries=("droid",), markers=("~/.factory",),
        configs=("~/.factory/settings.json", "~/.factory/mcp.json", "~/.factory/config.json"),
        env_keys=("FACTORY_API_KEY",), login_elsewhere="a login whose location muster has not confirmed",
        provider="Factory",
    ),
    Harness(
        id="continue", name="Continue", vendor="Continue",
        binaries=("cn",), strict_binary=True, extensions=("continue.continue",), markers=("~/.continue",),
        configs=("~/.continue/config.yaml", "~/.continue/config.json"),
        sessions=(("~/.continue/sessions", "*.json"),), package=("npm", "@continuedev/cli"),
    ),
    Harness(
        id="zed", name="Zed", vendor="Zed Industries",
        binaries=("zed",), apps=("Zed.app",), markers=("{config}/zed",), configs=("{config}/zed/settings.json",),
        login_elsewhere="the system keychain",
    ),
    Harness(
        id="openclaw", name="OpenClaw", vendor="OpenClaw",
        binaries=("openclaw",), markers=("~/.openclaw",), configs=("~/.openclaw/openclaw.json",),
        package=("npm", "openclaw"),
    ),
    Harness(
        id="claude-desktop", name="Claude Desktop", vendor="Anthropic",
        apps=("Claude.app",), markers=("{appdata}/Claude/claude_desktop_config.json",),
        configs=("{appdata}/Claude/claude_desktop_config.json",), login_elsewhere=_APP_STORAGE, provider="Anthropic",
    ),
    Harness(
        id="augment", name="Augment Code", vendor="Augment",
        binaries=("auggie",), extensions=("augment.vscode-augment",), markers=("~/.augment",),
        configs=("~/.augment/settings.json",), login_elsewhere="a login whose location muster has not confirmed",
        package=("npm", "@augmentcode/auggie"), provider="Augment",
    ),
)

BY_ID = {h.id: h for h in HARNESSES}

# Hosts muster can name. Anything else is shown by host name.
PROVIDER_HOSTS: tuple[tuple[str, str], ...] = (
    ("anthropic.com", "Anthropic"), ("openai.com", "OpenAI"), ("chatgpt.com", "OpenAI"),
    ("deepseek.com", "DeepSeek"), ("minimax.io", "MiniMax"), ("minimaxi.com", "MiniMax"), ("minimax.chat", "MiniMax"),
    ("googleapis.com", "Google"), ("openrouter.ai", "OpenRouter"), ("groq.com", "Groq"), ("mistral.ai", "Mistral"),
    ("x.ai", "xAI"), ("moonshot.ai", "Moonshot"), ("moonshot.cn", "Moonshot"), ("z.ai", "Z.ai"),
    ("bigmodel.cn", "Zhipu"), ("dashscope.aliyuncs.com", "Alibaba (Qwen)"), ("amazonaws.com", "Amazon Bedrock"),
    ("azure.com", "Azure OpenAI"), ("together.xyz", "Together"), ("fireworks.ai", "Fireworks"),
    ("cerebras.ai", "Cerebras"), ("githubcopilot.com", "GitHub Copilot"), ("ollama.com", "Ollama"),
)

# Provider names as they appear as keys in opencode and Pi credential files, and as provider settings.
PROVIDER_IDS: dict[str, str] = {
    "anthropic": "Anthropic", "openai": "OpenAI", "deepseek": "DeepSeek", "minimax": "MiniMax", "google": "Google",
    "gemini": "Google", "openrouter": "OpenRouter", "groq": "Groq", "mistral": "Mistral", "xai": "xAI",
    "github-copilot": "GitHub Copilot", "copilot": "GitHub Copilot", "amazon-bedrock": "Amazon Bedrock",
    "bedrock": "Amazon Bedrock", "azure": "Azure OpenAI", "ollama": "Ollama (local)", "opencode": "opencode Zen",
    "moonshot": "Moonshot", "zai": "Z.ai", "qwen": "Alibaba (Qwen)", "vertex": "Google Vertex AI",
    "google-vertex": "Google Vertex AI", "lmstudio": "LM Studio (local)", "cerebras": "Cerebras",
    "together": "Together", "fireworks": "Fireworks",
}

# Environment variables that are a provider key, for agents that take whichever key is set.
PROVIDER_ENV: dict[str, str] = {
    "ANTHROPIC_API_KEY": "Anthropic", "OPENAI_API_KEY": "OpenAI", "DEEPSEEK_API_KEY": "DeepSeek",
    "MINIMAX_API_KEY": "MiniMax", "GEMINI_API_KEY": "Google", "GOOGLE_API_KEY": "Google",
    "OPENROUTER_API_KEY": "OpenRouter", "GROQ_API_KEY": "Groq", "MISTRAL_API_KEY": "Mistral", "XAI_API_KEY": "xAI",
}

EDITORS = ("Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium", "Antigravity", "Kiro")
EXTENSION_DIRS = ("~/.vscode/extensions", "~/.vscode-insiders/extensions", "~/.cursor/extensions",
                  "~/.windsurf/extensions", "~/.vscode-oss/extensions", "~/.vscode-server/extensions",
                  "~/.antigravity/extensions", "~/.kiro/extensions")
