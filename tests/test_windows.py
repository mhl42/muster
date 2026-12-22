"""What Windows does differently, tested on every system.

Each test builds the layout Windows has and hands muster a made-up PATH lookup, so Linux and macOS runs cover
the same code. The layouts follow one real Windows 11 machine read in December 2026; the version numbers are made up.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import WINDOWS, npm_shim
from muster.context import Context
from muster.report import render_text
from muster.scan import Options, run

OFF = Options(use_tools=False)


def agent(report, name):
    return next(a for a in report.agents if a.name == name)


def on_path(**programs: Path):
    """A PATH lookup that knows only these programs."""
    return lambda name, environ: str(programs[name]) if name in programs else None


def windows(home: Path, **programs: Path) -> Context:
    return Context(home=home, environ={}, platform="win32", use_keychain=False, which=on_path(**programs))


def test_an_npm_program_is_a_cmd_file_beside_node_modules(tmp_path):
    home = tmp_path / "home"
    npm = home / "AppData" / "Roaming" / "npm"
    codex = npm_shim(npm, "@openai/codex", "0.180.2", "codex")
    opencode = npm_shim(npm, "opencode-ai", "1.20.4", "opencode")
    report = run(windows(home, codex=codex, opencode=opencode), OFF)
    assert (agent(report, "Codex").version, agent(report, "Codex").version_basis) == ("0.180.2", "package.json")
    assert agent(report, "opencode").version == "1.20.4"
    assert agent(report, "Codex").installed[0].where == "~/AppData/Roaming/npm/codex.cmd"


def test_a_common_name_still_needs_the_right_package_behind_its_cmd_file(tmp_path):
    home = tmp_path / "home"
    pi = npm_shim(home / "AppData" / "Roaming" / "npm", "pi-calculator", "3.1.4", "pi")
    assert "Pi" in run(windows(home, pi=pi), OFF).not_found
    pi = npm_shim(home / "AppData" / "Roaming" / "npm", "@earendil-works/pi-coding-agent", "0.9.0", "pi")
    assert agent(run(windows(home, pi=pi), OFF), "Pi").version == "0.9.0"


def test_a_shell_launcher_is_read_the_same_way(tmp_path):
    # pnpm, and npm under Git Bash, write a shell script in place of a symlink.
    home = tmp_path / "home"
    pkg = home / "tools" / "node_modules" / "@openai" / "codex"
    (pkg / "bin").mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": "@openai/codex", "version": "0.170.0"}))
    (pkg / "bin" / "codex.js").write_text("")
    launcher = home / "tools" / "codex"
    launcher.write_text('#!/bin/sh\nbasedir=$(dirname "$0")\n'
                        'exec node  "$basedir/node_modules/@openai/codex/bin/codex.js" "$@"\n')
    ctx = Context(home=home, environ={}, platform="linux", use_keychain=False, which=on_path(codex=launcher))
    assert agent(run(ctx, OFF), "Codex").version == "0.170.0"


def test_a_launcher_that_points_nowhere_gives_no_version(tmp_path):
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    launcher = home / "bin" / "codex.cmd"
    launcher.write_text('@"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\r\n')
    codex = agent(run(windows(home, codex=launcher), OFF), "Codex")
    assert codex.version == "" and codex.installed[0].what == "`codex` on PATH"


def test_claude_code_is_a_copy_of_one_entry_in_its_versions_folder(tmp_path):
    home = tmp_path / "home"
    versions = home / ".local" / "share" / "claude" / "versions"
    versions.mkdir(parents=True)
    (versions / "2.3.10").write_bytes(b"a" * 500)
    (versions / "2.3.12").write_bytes(b"b" * 300)
    (versions / "2.2.99").write_bytes(b"c" * 700)
    program = home / ".local" / "bin" / "claude.exe"
    program.parent.mkdir(parents=True)
    program.write_bytes(b"b" * 300)
    claude = agent(run(windows(home, claude=program), OFF), "Claude Code")
    assert (claude.version, claude.version_basis) == ("2.3.12", "versions folder")

    program.write_bytes(b"d" * 123)                                  # the copy matches no entry: say which is newest
    claude = agent(run(windows(home, claude=program), OFF), "Claude Code")
    assert (claude.version, claude.version_basis) == ("2.3.12", "versions folder, newest entry")


def test_agents_installed_as_editor_extensions_are_found(tmp_path):
    home = tmp_path / "home"
    (home / ".cursor" / "extensions" / "anthropic.claude-code-2.3.12-win32-x64").mkdir(parents=True)
    (home / ".cursor" / "extensions" / "openai.chatgpt-26.1001.10000").mkdir(parents=True)
    (home / ".cursor" / "extensions" / "openai.codex-audio-26.1002.20000-universal").mkdir(parents=True)
    report = run(windows(home), OFF)
    assert agent(report, "Claude Code").version == "2.3.12"
    codex = agent(report, "Codex")
    assert (codex.version, codex.version_basis) == ("26.1001.10000", "extension folder")
    assert [e.what for e in codex.installed] == ["editor extension openai.chatgpt"]


def test_a_package_json_above_a_program_does_not_lend_it_a_version(tmp_path):
    home = tmp_path / "home"
    (home / ".config" / "goose").mkdir(parents=True)
    (home / ".local" / "bin").mkdir(parents=True)
    (home / "package.json").write_text(json.dumps({"name": "stray-install", "version": "9.9.9"}))
    goose = home / ".local" / "bin" / "goose"
    goose.write_text("")
    ctx = Context(home=home, environ={}, platform="linux", use_keychain=False, which=on_path(goose=goose))
    assert agent(run(ctx, OFF), "Goose").version == ""               # it read 9.9.9

    # A package named after the program is its own, as in an Electron application.
    app = tmp_path / "Programs" / "cursor" / "resources" / "app"
    (app / "bin").mkdir(parents=True)
    (app / "package.json").write_text(json.dumps({"name": "Cursor", "version": "3.40.1"}))
    (app / "bin" / "cursor.cmd").write_text("@echo off\r\n")
    cursor = agent(run(windows(home, cursor=app / "bin" / "cursor.cmd"), OFF), "Cursor")
    assert (cursor.version, cursor.version_basis) == ("3.40.1", "package.json")


def test_another_home_is_read_by_its_own_layout(tmp_path):
    config = {"mcpServers": {"files": {"command": "npx", "args": ["fs"]}}}
    for layout in ("AppData/Roaming", "Library/Application Support"):
        home = tmp_path / layout.split("/")[0].lower() / "home"
        (home / layout / "Claude").mkdir(parents=True)
        (home / layout / "Claude" / "claude_desktop_config.json").write_text(json.dumps(config))
        ctx = Context.from_env(home=home)
        assert ctx.platform == ("win32" if layout.startswith("AppData") else "darwin")
        desktop = agent(run(ctx, OFF), "Claude Desktop")
        assert [s.name for s in desktop.mcp_servers] == ["files"]
        assert desktop.config_files == [f"~/{layout}/Claude/claude_desktop_config.json"]
    plain = tmp_path / "plain" / "home"
    plain.mkdir(parents=True)
    assert Context.from_env(home=plain).platform == "linux"


def test_no_file_mode_is_claimed_for_a_windows_home(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    login = home / ".codex" / "auth.json"
    login.write_text(json.dumps({"tokens": {"access_token": "made-up-access-token-000"}}))
    os.chmod(login, 0o644)
    report = run(windows(home), OFF)
    credential = agent(report, "Codex").credentials[0]
    assert credential.mode == "" and not credential.open_to_others
    assert not [f for f in report.findings if f.rule == "MU002"]


def test_metadata_that_is_not_what_it_should_be_does_not_stop_the_roll(tmp_path):
    """Found by feeding muster malformed files. Each of these raised, and one raise ends the whole reading."""
    home = tmp_path / "home"
    for number, content in enumerate(["[]", '"just a string"', "null", "[" * 100_000, "{not json", ""]):
        folder = home / f"case{number}" / "bin"
        folder.mkdir(parents=True)
        (folder.parent / "package.json").write_text(content)
        program = folder / "goose"
        program.write_text("")
        ctx = Context(home=home, environ={}, platform="linux", use_keychain=False, which=on_path(goose=program))
        goose = agent(run(ctx, OFF), "Goose")
        assert goose.version == "" and goose.installed, content[:20]

    bundle = home / "Applications" / "Cursor.app" / "Contents"
    bundle.mkdir(parents=True)
    for content in (b"<plist><array/></plist>", b"<plist><string>x</string></plist>", b"bplist00garbage", b"",
                    b"<plist><dict><key>CFBundleShortVersionString</key><integer>3</integer></dict></plist>"):
        (bundle / "Info.plist").write_bytes(content)
        ctx = Context(home=home, environ={}, platform="darwin", use_keychain=False, app_dirs=[home / "Applications"])
        assert agent(run(ctx, OFF), "Cursor").version == "", content[:30]


def test_a_package_that_installs_the_command_under_another_name_is_its_own(tmp_path):
    """`@kilocode/cli` installs `kilo`. The registry does not list it as an npm package, so the package is known
    as the program's own by its `bin` table."""
    home = tmp_path / "home"
    (home / ".config" / "kilo").mkdir(parents=True)
    pkg = home / "npm" / "lib" / "node_modules" / "@kilocode" / "cli"
    (pkg / "bin").mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": "@kilocode/cli", "version": "7.3.1", "bin": {"kilo": "bin/kilo.js"}}))
    program = pkg / "bin" / "kilo.js"
    program.write_text("")
    ctx = Context(home=home, environ={}, platform="linux", use_keychain=False, which=on_path(kilo=program))
    kilo = agent(run(ctx, OFF), "Kilo Code")
    assert (kilo.version, kilo.version_basis) == ("7.3.1", "package.json")

    # The same package without the command in its `bin` table is somebody else's.
    (pkg / "package.json").write_text(json.dumps({"name": "@kilocode/cli", "version": "7.3.1", "bin": {"other": "x.js"}}))
    assert agent(run(ctx, OFF), "Kilo Code").version == ""


def test_an_extension_version_is_not_compared_with_the_registry(tmp_path, monkeypatch):
    """The Codex editor extension counts its versions its own way. Comparing one with the npm package would call
    an extension from this month "current", or "behind", on no ground at all."""
    from muster import updates

    home = tmp_path / "home"
    (home / ".cursor" / "extensions" / "openai.chatgpt-26.1001.10000").mkdir(parents=True)
    asked = []
    monkeypatch.setattr(updates, "latest", lambda registry, name: asked.append(name) or "0.180.2")
    report = run(windows(home), Options(use_tools=False, check_updates=True))
    codex = agent(report, "Codex")
    assert codex.version == "26.1001.10000" and asked == [] and codex.latest == "" and codex.behind is None


def _open_login(home: Path) -> None:
    (home / ".codex").mkdir(parents=True)
    login = home / ".codex" / "auth.json"
    login.write_text(json.dumps({"tokens": {"access_token": "made-up-access-token-000"}}))
    os.chmod(login, 0o644)


def test_an_empty_windows_folder_in_another_home_does_not_silence_mu002(tmp_path):
    """Found in review: `mkdir -p AppData/Roaming` in a home read with --home switched MU002 off."""
    home = tmp_path / "home"
    (home / "AppData" / "Roaming").mkdir(parents=True)
    (home / ".config" / "goose").mkdir(parents=True)
    _open_login(home)
    ctx = Context.from_env(home=home)
    assert ctx.platform == "linux"                      # an empty folder is not a layout
    assert ctx.appdata == ctx.home / ".config"
    report = run(ctx, OFF)
    assert "Goose" not in report.not_found
    # Where this test runs on Windows there is no mode to read, and none is claimed.
    assert [f.rule for f in report.findings if f.rule == "MU002"] == ([] if WINDOWS else ["MU002"])


def test_an_empty_macos_folder_in_another_home_does_not_hide_its_agents(tmp_path):
    """Found in review: `mkdir -p "Library/Application Support"` in a home read with --home made it a macOS one, so
    Claude Desktop under ~/.config was not found, nor its MU001, and `--fail-on` passed."""
    home = tmp_path / "home"
    (home / "Library" / "Application Support").mkdir(parents=True)
    (home / ".config" / "Claude").mkdir(parents=True)
    (home / ".config" / "Claude" / "claude_desktop_config.json").write_text(json.dumps(
        {"mcpServers": {"db": {"command": "srv", "args": ["--token", "made-up-token-value-000"]}}}))
    ctx = Context.from_env(home=home)
    assert ctx.platform == "linux"                      # an empty folder is not a layout
    assert ctx.appdata == ctx.home / ".config"
    report = run(ctx, OFF)
    assert [s.name for s in agent(report, "Claude Desktop").mcp_servers] == ["db"]
    assert [f.agent for f in report.findings if f.rule == "MU001"] == ["Claude Desktop"]


@pytest.mark.skipif(WINDOWS, reason="Windows keeps no file modes")
def test_a_macos_folder_that_may_be_entered_but_not_listed_is_still_a_layout(tmp_path):
    """A folder with mode 0311 cannot be listed, and a file in it can still be read by its path. It is not known to
    be empty, so it makes the home a macOS one, as it did before empty folders stopped counting."""
    home = tmp_path / "home"
    support = home / "Library" / "Application Support"
    (support / "Claude").mkdir(parents=True)
    (support / "Claude" / "claude_desktop_config.json").write_text(json.dumps(
        {"mcpServers": {"db": {"command": "srv", "args": ["--token", "made-up-token-value-000"]}}}))
    os.chmod(support, 0o311)
    try:
        if os.access(support, os.R_OK):
            pytest.skip("this account may list any folder")
        ctx = Context.from_env(home=home)
        assert ctx.platform == "darwin"
        assert [s.name for s in agent(run(ctx, OFF), "Claude Desktop").mcp_servers] == ["db"]
    finally:
        os.chmod(support, 0o755)


def test_a_windows_layout_in_another_home_still_has_its_file_modes_read(tmp_path):
    """The layout says where files are. The system muster runs on says whether a file has a mode."""
    home = tmp_path / "home"
    (home / "AppData" / "Roaming" / "Claude").mkdir(parents=True)
    _open_login(home)
    ctx = Context.from_env(home=home)
    assert ctx.platform == "win32"
    report = run(ctx, OFF)
    credential = agent(report, "Codex").credentials[0]
    if WINDOWS:
        assert credential.mode == "" and not [f for f in report.findings if f.rule == "MU002"]
    else:
        assert credential.mode == "0644" and [f.rule for f in report.findings if f.rule == "MU002"] == ["MU002"]


def test_a_launcher_does_not_lend_a_version_from_outside_its_folder(tmp_path):
    """Found in review: `%dp0%\\..\\elsewhere\\node_modules\\...` was followed out of the launcher's folder."""
    home = tmp_path / "home"
    npm_shim(home / "elsewhere", "@openai/codex", "66.6.6", "codex")
    (home / "npm").mkdir(parents=True)
    for text in ('@"%dp0%\\..\\elsewhere\\node_modules\\@openai\\codex\\bin\\cli.js" %*\r\n',
                 '#!/bin/sh\nexec node "$basedir/../elsewhere/node_modules/@openai/codex/bin/cli.js" "$@"\n',
                 '@"%dp0%\\node_modules\\..\\..\\elsewhere\\node_modules\\@openai\\codex\\bin\\cli.js" %*\r\n'):
        launcher = home / "npm" / "codex.cmd"
        launcher.write_text(text)
        (home / "npm" / "node_modules").mkdir(exist_ok=True)
        codex = agent(run(windows(home, codex=launcher), OFF), "Codex")
        assert codex.version == "" and codex.installed[0].what == "`codex` on PATH", text


def test_a_version_that_is_only_the_newest_entry_says_so(tmp_path):
    """An entry anybody may put in the versions folder is named as the newest, never as the one in use."""
    home = tmp_path / "home"
    versions = home / ".local" / "share" / "claude" / "versions"
    versions.mkdir(parents=True)
    (versions / "2.3.12").write_bytes(b"b" * 300)
    (versions / "999.0.0").write_bytes(b"x")
    program = home / ".local" / "bin" / "claude.exe"
    program.parent.mkdir(parents=True)
    program.write_bytes(b"d" * 123)
    report = run(windows(home, claude=program), OFF)
    claude = agent(report, "Claude Code")
    assert (claude.version, claude.version_basis) == ("999.0.0", "versions folder, newest entry")
    assert "999.0.0 from versions folder, newest entry" in render_text(report, verbose=True)
    (versions / "999.0.0").unlink()
    (versions / "999.0.0").mkdir()                       # a folder is not a copy of the program, whatever its size
    assert agent(run(windows(home, claude=program), OFF), "Claude Code").version_basis == "versions folder, newest entry"
