<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/muster-logo-dark.svg">
    <img src="assets/muster-logo-light.svg" alt="muster &middot; agent roll call" width="520">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/mhl42/muster/actions/workflows/ci.yml"><img src="https://github.com/mhl42/muster/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-0E1116" alt="Python 3.11 or later">
  <img src="https://img.shields.io/badge/dependencies-0-0E1116" alt="No dependencies">
  <img src="https://img.shields.io/badge/network%20requests-0%20by%20default-0E1116" alt="No network requests by default">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-F5C518" alt="MIT licence"></a>
</p>

# muster

**A roll call of the AI coding agents on your machine: which are installed, which hold a credential, which version, where their prompts go, and how they are set up.**

Most developer machines now carry several agents. Each has its own config folder, its own login, its own list of MCP servers and its own idea of when to ask before acting. Nobody remembers all of it. muster reads the lot and puts it on one screen.

- **One row per agent.** Thirty agents are looked for, from Claude Code and Codex to Pi, opencode, Antigravity, MiniMax Code and the DeepSeek community tools.
- **Read only, local only.** It changes nothing, starts no agent and no MCP server, and makes no network request unless you ask for an update check.
- **Names, not values.** Credentials are reported by where they live: a file path, a key name, a variable name. No secret value reaches a report.
- **Honest about what it cannot know.** "Credential present" means stored here, not accepted by the provider. [LIMITS.md](LIMITS.md) lists the rest, and tests pin each limit.
- **Standard library only.** Python 3.11 or later. It calls [shrapnel](https://github.com/mhl42/shrapnel), [blackbox](https://github.com/mhl42/blackbox) and [subtext](https://github.com/mhl42/subtext) when they are installed, and works without them.

## Contributors

muster is built by these people.

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/christianvari"><img src="https://github.com/christianvari.png?size=160" width="80" height="80" alt=""><br><b>Christian Vari</b></a><br>
      <a href="https://github.com/mhl42/muster/commits?author=christianvari">@christianvari</a>
    </td>
    <td align="center">
      <a href="https://github.com/MarioPoneder"><img src="https://github.com/MarioPoneder.png?size=160" width="80" height="80" alt=""><br><b>Mario Poneder</b></a><br>
      <a href="https://github.com/mhl42/muster/commits?author=MarioPoneder">@MarioPoneder</a>
    </td>
    <td align="center">
      <a href="https://github.com/stbeyer"><img src="https://github.com/stbeyer.png?size=160" width="80" height="80" alt=""><br><b>Stefan Beyer</b></a><br>
      <a href="https://github.com/mhl42/muster/commits?author=stbeyer">@stbeyer</a>
    </td>
  </tr>
</table>

The [contributors page](https://github.com/mhl42/muster/graphs/contributors) has every commit.

## Quick start

```bash
pipx install "agent-muster[tools] @ git+https://github.com/mhl42/muster"
muster            # the roll call in your terminal
muster serve      # the same, as a local page with drill-downs
```

Don't panic at the first run. Most machines have more agents on them than their owner expects.

## Dependencies

muster needs Python 3.11 or later and nothing else. It has no required packages.

Three tools are optional. muster calls each one when it is installed and carries on without it when it is not:

| Optional tool | What it adds | Without it |
|---|---|---|
| [shrapnel](https://github.com/mhl42/shrapnel) | Config findings: what each agent may do without asking | Config shows muster's own findings only |
| [blackbox](https://github.com/mhl42/blackbox) | History: what the newest sessions did | History shows a count of logged sessions |
| [subtext](https://github.com/mhl42/subtext) | Files: hidden instructions in the files agents load | Files shows `-` |

The `[tools]` extra in the install line above brings all three. They are listed in `pyproject.toml` under `[project.optional-dependencies]`, as git addresses, because none of them is on PyPI yet. Leave `[tools]` out to install muster alone, or pass `--no-tools` to skip them for one run.

Every report says which of the three it used and at which version: a line under the terminal table, and a line under the heading of the page.

## While it reads

A reading takes from under a second to a minute or more. The session logs blackbox reads and the instruction files subtext reads take the longest; `--sessions 0` or `--no-tools` make it quick.

- In a terminal, one line on standard error says what is being read and how far it has got. It is wiped when the report prints. It does not appear in a pipe, a file or a CI log, and `--quiet` turns it off.
- The local page shows a progress bar and the current step, and reloads itself each second until the roll is ready. This uses a plain refresh tag. The page still has no script.
- `--verbose` and the page footer end with the time each part took.

## What it looks like

From a made-up home folder with ten agents, several of them badly set up:

```text
muster 0.2.0: 10 agents found on this machine

AGENT        VERSION  CREDENTIAL                  PROVIDER                      MCP  CONFIG                   HISTORY  FILES
Claude Code  unknown  none found                  DeepSeek                        0  4 low                    -        clean
Codex        0.170.0  present (file)              DeepSeek                        1  1 high, 2 medium, 3 low  clean    clean
opencode     unknown  present (file, plain text)  DeepSeek, Anthropic, MiniMax    2  2 medium                 -        -
Pi           unknown  present (file)              DeepSeek                        1  no findings              -        -
Mini-Agent   unknown  present (plain text)        MiniMax                         0  1 medium                 -        -
Deep Code    unknown  present (plain text)        DeepSeek                        0  1 medium                 -        -
Cline        3.10.0   unknown                     not set                         0  no findings              -        -
Goose        unknown  none found                  Anthropic                       1  2 medium                 -        clean
Kiro         unknown  unknown                     Amazon (Kiro)                   0  1 file not read          -        -
Qwen Code    unknown  expired                     Alibaba (Qwen)                  0  1 low                    -        -

Not read. This report is incomplete, and a clean row may not be a clean agent:
  Kiro: ~/.kiro/settings/mcp.json could not be parsed, so what it sets is not in this report

Findings
  medium   MU001  Deep Code: Credential in plain text under `env.API_KEY`  [~/.deepcode/settings.json]
  medium   MU001  Goose: Credential in plain text under `extensions.tracker.headers.Authorization`  [~/.config/goose/config.yaml]
  medium   MU001  Mini-Agent: Credential in plain text under `api_key`  [~/.mini-agent/config/config.yaml]
  medium   MU001  opencode: Credential in plain text under `mcp.gh.command[4]`  [~/.config/opencode/opencode.jsonc]
  medium   MU001  opencode: Credential in plain text under `provider.deepseek.options.apiKey`  [~/.config/opencode/opencode.jsonc]
  medium   MU002  Codex: Credential file has mode 0644  [~/.codex/auth.json]
  medium   MU006  Codex: MCP server 'docs' is reached over plain HTTP at mcp.example.com  [~/.codex/config.toml]
  medium   MU006  Goose: MCP server 'tracker' is reached over plain HTTP at tracker.internal.example.org  [~/.config/goose/config.yaml]
  low      MU003  Qwen Code: Credential expired on 2026-12-09 by its own timestamp  [~/.qwen/oauth_creds.json]
  low      MU004  Claude Code: Prompts go to DeepSeek (api.deepseek.com), not Anthropic  [~/.claude/settings.json (env.ANTHROPIC_BASE_URL)]
  low      MU004  Codex: Prompts go to DeepSeek (api.deepseek.com), not OpenAI  [~/.codex/config.toml (model_providers.deepseek.base_url)]

From the other tools (--verbose lists each finding)
  shrapnel Claude Code: 3 low
  shrapnel Codex: 1 high, 2 low

Optional tools: shrapnel 0.4.0, blackbox 0.2.0, subtext 0.3.0.

20 other agents looked for and not found. --verbose lists them and shows the evidence behind each row.

"present" means a credential is stored on this machine. muster does not ask the provider whether it
still works.
```

`muster --verbose` adds the evidence behind each row: what was found where, each credential's location and file mode, each provider and how muster knows it, each MCP server.

Names and values come from files other programs wrote. Control characters (escape sequences, a line break inside a name), format characters (bidirectional overrides, zero-width characters, tag characters) and lone surrogates are spelled out, as `<U+001B>`, in the terminal, the page and the JSON. Letters are kept, look-alikes included. Output sent to a pipe or a file is UTF-8, on Windows too, unless `PYTHONIOENCODING` says otherwise.

When something could not be read, the report says so under the table: a config file that does not parse, an agent whose folder may not be entered, one of the three tools raising, a session log blackbox could not read. The row of an agent with an unparsed file says `1 file not read` where it would have said `no findings`. With `--fail-on`, such a report exits 2, and standard error says `exit status 2: 1 thing could not be read`; a mistyped option also exits 2, and says `usage error`.

## The columns

| Column | Where it comes from |
| --- | --- |
| Version | Package metadata on disk: an npm `package.json` (found through the `.cmd` launcher on Windows), a Python `dist-info`, an install path, a `versions` folder, an editor extension folder, a macOS `Info.plist`. Not by running the agent, unless you pass `--run-version` |
| Credential | Whether a login file exists, its key names, expiry time and file mode; which provider variables are set; on macOS, whether a keychain item exists (muster asks for the item, never the password) |
| Provider | The agent's default, replaced by any endpoint set in config or environment. An agent pointed at another vendor's API shows that vendor |
| MCP | Servers in the agent's user-level config |
| Config | muster's own findings plus shrapnel's blast radius findings |
| History | blackbox findings from the newest sessions, for the agents blackbox reads. For others, a count of session files |
| Files | subtext findings in the instruction files the agent loads from your home folder |

## The local page

```bash
muster serve
```

This starts a page on `127.0.0.1` and opens it. It shows the roll, a table of which agent talks to which provider, every finding, and a drill-down per agent. Reload to read the machine again.

A security tool that opens a web server owes you an account of it:

- It listens on `127.0.0.1` only, on a port the system picks.
- Nothing is shown without a random token, made new at every start. The token moves from the address into an `HttpOnly`, `SameSite=Strict` cookie on first load.
- It answers only when the `Host` header is this machine and this port, which stops DNS rebinding.
- It answers `GET` and `HEAD`. There is no action that changes anything.
- What another page loads from it in the background (an image, a script, a frame, a fetch) is refused, even with the cookie, in browsers that say who asked, as current ones do. A cookie belongs to a host and not to a port, so a page served from another port of this machine carries it. Following a link to the page is answered as before.
- The page has no script at all. Its content security policy is `default-src 'none'` plus its own stylesheet, named by hash.
- Everything shown is escaped. Session logs, MCP server names and config values are text other programs wrote, and the page treats them that way.

`muster report -o roll.html` writes the same page as a file you can keep or hand over. `--format json` gives the data.

## Rules

muster's own rules. shrapnel, blackbox and subtext keep theirs.

| Rule | Severity | Finding |
| --- | --- | --- |
| MU001 | medium | A credential sits in plain text in a config file |
| MU002 | medium | A credential file can be read by other users of this machine |
| MU003 | low | A stored credential is past its expiry time and has no refresh token |
| MU004 | low, or medium over plain HTTP | The agent sends prompts to an endpoint other than its vendor's |
| MU005 | high | The agent holds a credential and can act without asking (needs shrapnel) |
| MU006 | medium | An MCP server is reached over plain HTTP |
| MU007 | low | The installed version is behind the latest release (needs `--check-updates`) |
| MU008 | info | A config file is present and could not be read. It is also named under "Not read" in every report |

## Which agents

`muster agents` prints the list. Each entry says how well muster knows the layout.

| Depth | Agents | What you get |
| --- | --- | --- |
| Full | Claude Code, Codex, Gemini CLI, Cursor | Every column, with shrapnel and blackbox results |
| Inventory, layout from documentation | Antigravity, Pi, opencode, MiniMax Code, Mini-Agent, Deep Code, CodeWhale, VS Code with Copilot, Copilot CLI, Cline, Kilo Code, Windsurf (Devin Desktop), Goose, Aider, Kiro, Amp, Amazon Q Developer CLI, Qwen Code, Crush, Droid, Continue, OpenClaw, Claude Desktop, Augment Code | Found, version, credential, provider, MCP servers, muster's rules |
| Inventory, layout from memory | Roo Code, Zed | The same. Their docs name the config file and not its folder |

"From documentation" means the vendor's pages were read in December 2026. Documentation is often silent on where a login or a session log is kept. Where it was, the agent's note says so, and `muster --verbose` prints the note.

A note on MiniMax and DeepSeek. MiniMax ships two harnesses of its own. DeepSeek ships none: the tools that carry its name are community projects. Both are far more often a provider behind another agent, which is why the Provider column exists.

Adding an agent is one entry in [`src/muster/registry.py`](src/muster/registry.py). Corrections to paths are very welcome. Five entries have been checked against a real install, on Windows: Claude Code, Codex, Cursor, VS Code with Copilot and opencode. The rest have not.

## Everyday use

```bash
muster                         # the roll call
muster --verbose               # with evidence and every finding
muster --check-updates         # also compare versions with npm and PyPI
muster serve                   # the local page
muster report -o roll.html     # the page as a file
muster report --format json    # the data
muster --home /mnt/laptop/home # read another home folder, such as a disk image, from any system
muster --fail-on medium        # exit 1 on a muster finding at or above medium, 2 if something could not be read
muster rules                   # list the rules
```

`--check-updates` is the only time muster uses the network. It sends the public package name of each agent it found to the npm or PyPI registry and reads back a version number.

## What it will not do

- It will not tell you a credential works. It does not call a provider.
- It will not change a file, fix a setting, rotate a key or log an agent out.
- It will not start an agent or an MCP server. `--run-version` is the one exception, it is off by default, and it runs `<agent> --version`.
- It will not find an agent it has no registry entry for.
- It does not replace shrapnel, blackbox or subtext. It shows their counts and points you to them.

## Development

```bash
git clone https://github.com/mhl42/muster && cd muster
python -m venv .venv && .venv/bin/pip install -e '.[dev,tools]'
.venv/bin/python -m pytest -q
```

The tests build a home folder with ten agents in a temporary directory. They check, among other things, that twelve planted secrets never appear in any output and that every limit in LIMITS.md still holds.

## About

muster is made by [Mostly Harmless](https://mhl42.ai), an AI security consultancy. It sits beside [shrapnel](https://github.com/mhl42/shrapnel) (what an agent could reach), [blackbox](https://github.com/mhl42/blackbox) (what an agent did) and [subtext](https://github.com/mhl42/subtext) (what an agent was told). MIT licence.
