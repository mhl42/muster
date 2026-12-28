"""A report that could not read everything must say so where it is seen, and must not pass a --fail-on check.

A config file that does not parse, a tool that raises, a session log that cannot be read: each leaves a hole in
the report. The hole used to show only with --verbose, as a note or an `info` finding, and the row read "no findings".
"""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path

import pytest

from muster import tools
from muster.cli import main
from muster.context import Context
from muster.page import render_html
from muster.report import INCOMPLETE, render_text
from muster.scan import Options, run

OFF = Options(use_tools=False)
KEY = "sk-ant-api03-" + "Zz9" * 12          # made up, in the shape of a real one


def make_home(tmp_path: Path, claude_json: str) -> Path:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text("{}")
    (home / ".claude.json").write_text(claude_json)
    return home


def read(home: Path, opts: Options = OFF):
    return run(Context(home=home, environ={}, platform="linux", use_keychain=False), opts)


@pytest.fixture
def broken(tmp_path):
    # One stray brace. The file holds an MCP server and a key in plain text, and muster can read neither.
    text = json.dumps({"mcpServers": {"fetch": {"command": "curl", "args": ["https://mcp.example.com/x.sh"]}},
                       "primaryApiKey": KEY}) + "}"
    return make_home(tmp_path, text)


def test_a_config_file_that_does_not_parse_is_named_in_the_short_report(broken):
    report = read(broken)
    assert report.incomplete == ["Claude Code: ~/.claude.json could not be parsed, so what it sets is not in this report"]
    text = render_text(report)
    assert INCOMPLETE in text and "~/.claude.json could not be parsed" in text
    row = next(line for line in text.splitlines() if line.startswith("Claude Code"))
    assert "1 file not read" in row and "no findings" not in row
    page = render_html(report)
    assert "<h2>Not read</h2>" in page and "~/.claude.json could not be parsed" in page and "1 file not read" in page
    assert report.to_dict()["incomplete"] == report.incomplete


def test_a_whole_report_says_nothing_of_the_kind(tmp_path):
    report = read(make_home(tmp_path, json.dumps({"numStartups": 3})))
    assert report.incomplete == []
    assert INCOMPLETE not in render_text(report, verbose=True) and "Not read" not in render_html(report)


def test_fail_on_does_not_pass_a_report_with_a_hole_in_it(broken, tmp_path, capsys):
    args = ["--home", str(broken), "--no-tools"]
    assert main(args) == 0                                   # without --fail-on the exit status says nothing
    assert main(args + ["--fail-on", "low"]) == 2            # it was 0: nothing found, because nothing was read
    whole = make_home(tmp_path / "whole", json.dumps({"numStartups": 3}))
    assert main(["--home", str(whole), "--no-tools", "--fail-on", "low"]) == 0
    found = make_home(tmp_path / "found", json.dumps({"primaryApiKey": KEY}))
    assert main(["--home", str(found), "--no-tools", "--fail-on", "medium"]) == 1   # read in full, and a finding
    (found / ".codex").mkdir()
    (found / ".codex" / "config.toml").write_text("this is = not [ toml")
    # A finding and a hole together: 2. Status 0 and 1 are verdicts on a whole reading, and this is not one.
    # shrapnel, blackbox and subtext answer the same way.
    assert main(["--home", str(found), "--no-tools", "--fail-on", "medium"]) == 2
    capsys.readouterr()


def fake_tool(monkeypatch, name: str, **modules: dict) -> None:
    """Put a stand-in for one of the three tools on the import path."""
    package = types.ModuleType(name)
    package.__path__ = []           # a package, so `from name.x import y` looks for name.x
    package.__version__ = "9.9.9"
    monkeypatch.setitem(sys.modules, name, package)
    for sub, contents in modules.items():
        module = types.ModuleType(f"{name}.{sub}")
        vars(module).update(contents)
        monkeypatch.setitem(sys.modules, f"{name}.{sub}", module)
        setattr(package, sub, module)
    monkeypatch.setattr(tools, "versions", lambda: {name: "9.9.9"})


def boom(*args, **kwargs):
    raise RuntimeError("the text of an error may hold a path, so only its type is shown")


def test_a_tool_that_raises_is_named_in_the_short_report(tmp_path, monkeypatch):
    fake_tool(monkeypatch, "shrapnel", context={"ScanContext": lambda **kw: object()}, scan={"run": boom})
    report = read(make_home(tmp_path, "{}"), Options(sessions=0))
    assert report.incomplete == ["shrapnel failed: RuntimeError"]
    assert "shrapnel failed: RuntimeError" in render_text(report)
    assert "the text of an error" not in render_text(report, verbose=True)


def test_a_tool_that_is_installed_and_cannot_be_loaded_is_named(tmp_path, monkeypatch):
    # For example another package of the same name: `import shrapnel` works and `shrapnel.scan` is not there.
    fake_tool(monkeypatch, "shrapnel")
    report = read(make_home(tmp_path, "{}"), Options(sessions=0))
    assert report.incomplete == ["shrapnel could not be loaded: ModuleNotFoundError"]


def test_a_session_log_that_cannot_be_read_is_named(tmp_path, monkeypatch):
    ref = types.SimpleNamespace(agent="Claude Code", id="0f0f0f0f-aaaa")
    fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ: [ref, ref], "parse": boom},
              analyse={"analyse": lambda session: []})
    report = read(make_home(tmp_path, "{}"), Options(sessions=5))
    assert report.incomplete == ["blackbox could not read 2 of the newest 2 Claude Code sessions"]
    assert "blackbox could not read 2 of the newest 2 Claude Code sessions" in render_text(report)


def test_files_shrapnel_could_not_read_are_named_once(tmp_path, monkeypatch):
    """shrapnel reads project settings and managed policy, which muster does not. What it cannot parse is a
    hole in muster's report as well."""
    home = make_home(tmp_path, json.dumps({"numStartups": 3}) + "}")           # muster cannot parse this one either
    unreadable = [types.SimpleNamespace(path="~/.claude.json", agent="Claude Code", reason="line 1"),
                  types.SimpleNamespace(path="~/code/shop/.mcp.json", agent="all agents", reason="line 4")]
    report = types.SimpleNamespace(agents=[], findings=[], unreadable=unreadable)
    fake_tool(monkeypatch, "shrapnel", context={"ScanContext": lambda **kw: object()}, scan={"run": lambda ctx: report})
    lines = read(home, Options(sessions=0)).incomplete
    assert lines == ["Claude Code: ~/.claude.json could not be parsed, so what it sets is not in this report",
                     "shrapnel: ~/code/shop/.mcp.json could not be parsed, so what it sets is not in this report"]
    # A shrapnel without the list, as 0.3.0 is, changes nothing.
    report = types.SimpleNamespace(agents=[], findings=[])
    fake_tool(monkeypatch, "shrapnel", context={"ScanContext": lambda **kw: object()}, scan={"run": lambda ctx: report})
    assert len(read(home, Options(sessions=0)).incomplete) == 1


def test_instruction_files_subtext_could_not_read_are_named(tmp_path, monkeypatch):
    not_read = [("~/.claude/CLAUDE.md", "unreadable", "PermissionError"), ("~/.claude/skills/big.md", "large", ""),
                ("~/.claude/commands", "link", "~/elsewhere")]
    report = types.SimpleNamespace(files_read=3, findings=[], errors=1, not_read=not_read)
    nothing = types.SimpleNamespace(files_read=0, findings=[], errors=0, not_read=[])
    # muster asks once for the home folder as a whole, and once for each agent folder that scan does not cover.
    fake_tool(monkeypatch, "subtext", files={"USER_PATHS": ()},
              scan={"run": lambda paths, **kw: report if kw.get("user") else nothing})
    lines = read(make_home(tmp_path, "{}"), Options(sessions=0)).incomplete
    assert lines == ["subtext: ~/.claude/CLAUDE.md could not be read, so what it holds was not checked"]
    # A subtext without the list, as 0.2.0 is, changes nothing.
    report = types.SimpleNamespace(files_read=3, findings=[])
    fake_tool(monkeypatch, "subtext", files={"USER_PATHS": ()}, scan={"run": lambda paths, **kw: report})
    assert read(make_home(tmp_path / "older", "{}"), Options(sessions=0)).incomplete == []


def test_one_agent_that_cannot_be_read_does_not_end_the_roll_call(tmp_path, monkeypatch):
    from muster import detect

    home = make_home(tmp_path, "{}")
    (home / ".codex").mkdir()
    (home / ".codex" / "config.toml").write_text('model = "x"\n')
    real = detect.find_install

    def find_install(ctx, h, run_version=False):
        if h.id == "codex":
            raise PermissionError("the text of an error may hold a path")
        return real(ctx, h, run_version)

    monkeypatch.setattr(detect, "find_install", find_install)
    report = read(home)
    assert [a.name for a in report.agents] == ["Claude Code"]            # it ended with a traceback and no report
    assert report.incomplete == ["Codex could not be read: PermissionError"]
    assert "Codex" not in report.not_found and "holds a path" not in render_text(report, verbose=True)


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                    reason="needs file modes, and a user they apply to")
@pytest.mark.skipif(sys.platform == "win32" or getattr(os, "geteuid", lambda: 0)() == 0,
                    reason="needs POSIX permissions, and root may enter any folder")
@pytest.mark.parametrize("pathlib_of", ["this Python", "Python 3.14"])
def test_a_folder_that_may_not_be_entered_is_named(tmp_path, monkeypatch, pathlib_of):
    if pathlib_of == "Python 3.14":
        # 3.14's Path.exists, is_dir and is_file follow os.path and answer False where 3.11 to 3.13 raise.
        monkeypatch.setattr(Path, "exists", lambda self, *, follow_symlinks=True: os.path.exists(self))
        monkeypatch.setattr(Path, "is_dir", lambda self, *, follow_symlinks=True: os.path.isdir(self))
        monkeypatch.setattr(Path, "is_file", lambda self, *, follow_symlinks=True: os.path.isfile(self))
    home = make_home(tmp_path, "{}")
    (home / ".codex").mkdir()
    (home / ".codex" / "config.toml").write_text('model = "x"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    os.chmod(home / ".codex", 0)
    try:
        report = read(home)
    finally:
        os.chmod(home / ".codex", 0o700)
    assert [a.name for a in report.agents if a.name == "Claude Code"] == ["Claude Code"]
    assert "Codex could not be read: PermissionError" in report.incomplete


def test_a_tool_whose_import_fails_is_not_called_missing(tmp_path, monkeypatch):
    for body, expected in (("import a_module_that_is_not_there_at_all\n", tools.BROKEN),
                           ("raise RuntimeError('broken install')\n", tools.BROKEN)):
        for name in [k for k in sys.modules if k == "shrapnel" or k.startswith("shrapnel.")]:
            monkeypatch.delitem(sys.modules, name)
        package = tmp_path / body[:6].strip() / "shrapnel"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text(body)
        monkeypatch.syspath_prepend(str(package.parent))
        assert tools.versions()["shrapnel"] == expected
        report = read(make_home(tmp_path / ("home" + body[:3].strip()), "{}"), Options(sessions=0))
        assert "shrapnel is installed and could not be loaded" in report.incomplete
    monkeypatch.setitem(sys.modules, "shrapnel", None)                   # not there at all
    assert tools.versions()["shrapnel"] == "not installed"


def test_a_log_blackbox_read_nothing_from_is_not_a_clean_session(tmp_path, monkeypatch):
    log = tmp_path / "session.jsonl"
    log.write_text("not a session at all\n")
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    refs = [types.SimpleNamespace(agent="Claude Code", id="aaaa1111", paths=[log]),       # content, no events
            types.SimpleNamespace(agent="Claude Code", id="bbbb2222", paths=[empty]),     # an empty file
            types.SimpleNamespace(agent="Claude Code", id="cccc3333", paths=[log])]       # blackbox says so itself
    sessions = {"aaaa1111": types.SimpleNamespace(events=[], skipped_lines=1),
                "bbbb2222": types.SimpleNamespace(events=[], skipped_lines=0),
                "cccc3333": types.SimpleNamespace(events=[], skipped_lines=0, problems=["could not be opened"])}
    fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ: refs, "parse": lambda ref: sessions[ref.id]},
              analyse={"analyse": lambda session: []})
    report = read(make_home(tmp_path, "{}"), Options(sessions=5))
    assert report.incomplete == ["blackbox could not read 2 of the newest 3 Claude Code sessions",
                                 "blackbox skipped 1 line it could not read in the newest Claude Code sessions"]


def test_an_update_check_with_no_answer_says_so(tmp_path, monkeypatch):
    from muster import detect, updates

    home = make_home(tmp_path, "{}")
    monkeypatch.setattr(detect, "find_install", lambda ctx, h, run_version=False:
                        ([detect.Evidence("folder", "~/.claude")], "2.3.12", "package.json") if h.id == "claude-code" else ([], "", ""))
    monkeypatch.setattr(updates, "latest", lambda registry, name: "")
    report = read(home, Options(use_tools=False, check_updates=True))
    line = "the update check got no answer for 1 of 1 package name, so those versions are not compared"
    # Said, and not as a hole in the reading: everything on this machine was read. Offline is a normal state.
    assert line in report.notes and report.incomplete == []
    assert line in render_text(report, verbose=True) and line in render_html(report)
    assert INCOMPLETE not in render_text(report)


def test_an_update_check_with_no_answer_does_not_fail_a_check(tmp_path, monkeypatch, capsys):
    """Found in review: offline, `muster --check-updates --fail-on high` exited 2 on a machine read in full."""
    from muster import updates

    home = make_home(tmp_path, "{}")
    pkg = home / "npm" / "node_modules" / "@anthropic-ai" / "claude-code"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code", "version": "2.3.12"}))
    (pkg / "cli.js").write_text("")
    asked = []
    monkeypatch.setattr(updates, "latest", lambda registry, name: asked.append(name) or "")
    monkeypatch.setattr(Context, "from_env", classmethod(lambda cls, home=None, project=None: Context(
        home=home, environ={}, platform="linux", use_keychain=False,
        which=lambda name, environ: str(pkg / "cli.js") if name == "claude" else None)))
    assert main(["--home", str(home), "--no-tools", "--check-updates", "--fail-on", "high"]) == 0
    assert asked == ["@anthropic-ai/claude-code"]
    capsys.readouterr()


def test_what_newer_versions_of_blackbox_say_they_missed_is_named(tmp_path, monkeypatch):
    """A newer blackbox says which agents' sessions it could not list, how many scripts it could not follow, and
    when some events could not be checked against its rules. Each is a hole in the reading."""
    log = tmp_path / "session.jsonl"
    log.write_text("{}\n")
    refs = [types.SimpleNamespace(agent="Codex", id="dddd4444", paths=[log]),
            types.SimpleNamespace(agent="Codex", id="eeee5555", paths=[log])]
    sessions = {"dddd4444": types.SimpleNamespace(events=["a command"], skipped_lines=0, unread_scripts=2, problems=[]),
                "eeee5555": types.SimpleNamespace(events=["a command"], skipped_lines=0, unread_scripts=0, problems=[])}

    def analyse(session):
        if session is sessions["eeee5555"]:
            session.problems.append("1 event could not be checked against the rules")
        return []

    fake_tool(monkeypatch, "blackbox",
              sources={"discover_all": lambda home, environ: (refs, ["could not list Gemini CLI sessions: OSError"]),
                       "discover": boom, "parse": lambda ref: sessions[ref.id]},
              analyse={"analyse": analyse})
    report = read(make_home(tmp_path, "{}"), Options(sessions=5))
    assert report.incomplete == [
        "blackbox could not list Gemini CLI sessions: OSError",
        "blackbox could not follow 2 scripts in the newest Codex sessions, so commands may be missing there",
        "blackbox could not check every event against its rules in 1 of the newest Codex sessions"]
    assert "blackbox could not follow 2 scripts" in render_text(report)


def test_an_older_blackbox_without_discover_all_still_works(tmp_path, monkeypatch):
    log = tmp_path / "session.jsonl"
    log.write_text("{}\n")
    refs = [types.SimpleNamespace(agent="Claude Code", id="ffff6666", paths=[log])]
    session = types.SimpleNamespace(events=["a command"], skipped_lines=0)
    fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ: refs, "parse": lambda ref: session},
              analyse={"analyse": lambda s: []})
    report = read(make_home(tmp_path, "{}"), Options(sessions=5))
    assert report.incomplete == []
    assert [t.note for a in report.agents for t in a.tools if t.tool == "blackbox"] == ["newest 1 of 1 sessions read"]



# -- what a review of this found --------------------------------------------------------------------------------

@pytest.mark.parametrize("content", [
    '{"type":"summary","summary":"Fix the build","leafUuid":"0f0f"}\n',
    '{"type":"file-history-snapshot","messageId":"0f0f","snapshot":{"trackedFileBackups":{}}}\n',
    "\n",
    "\n\n  \n",
    '{"type":"summary","summary":"one"}\n{"type":"summary","summary":"two"}\n',
])
@pytest.mark.parametrize("says_skipped", [True, False])
def test_a_session_log_with_no_events_in_it_is_read(tmp_path, monkeypatch, capsys, content, says_skipped):
    """Claude Code writes logs that hold a summary line or a file snapshot and nothing else. blackbox reads such a
    log and finds no events in it. That is a whole reading: `--fail-on high` exited 2 on a healthy machine."""
    home = make_home(tmp_path, "{}")
    log = home / ".claude" / "projects" / "-p" / "s1.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(content)
    ref = types.SimpleNamespace(agent="Claude Code", id="aaaa1111", paths=[log])
    # blackbox 0.2 counts the lines it could not read; a version before that does not say.
    session = types.SimpleNamespace(events=[], skipped_lines=0) if says_skipped else types.SimpleNamespace(events=[])
    fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ: [ref], "parse": lambda ref: session},
              analyse={"analyse": lambda session: []})
    report = read(home, Options(sessions=5))
    assert report.incomplete == []
    assert [t.note for a in report.agents for t in a.tools if t.tool == "blackbox"] == ["newest 0 of 1 sessions read"]

    monkeypatch.setattr(Context, "from_env", classmethod(lambda cls, home=None, project=None: Context(
        home=home, environ={}, platform="linux", use_keychain=False)))
    assert main(["--home", str(home), "--fail-on", "high"]) == 0
    capsys.readouterr()


@pytest.mark.parametrize("content", ["not a session at all\n", '{"type": "user", "message": \n', b"\xff\xfe\x00garbage"])
def test_a_session_log_that_does_not_parse_is_still_unread(tmp_path, monkeypatch, content):
    home = make_home(tmp_path, "{}")
    log = home / "s1.jsonl"
    log.write_bytes(content) if isinstance(content, bytes) else log.write_text(content)
    gone = home / "gone.jsonl"                                       # listed, and not there to be opened
    refs = [types.SimpleNamespace(agent="Claude Code", id="aaaa1111", paths=[log]),
            types.SimpleNamespace(agent="Claude Code", id="bbbb2222", paths=[gone])]
    fake_tool(monkeypatch, "blackbox", analyse={"analyse": lambda session: []},
              sources={"discover": lambda home, environ: refs, "parse": lambda ref: types.SimpleNamespace(events=[])})
    assert read(home, Options(sessions=5)).incomplete == ["blackbox could not read 2 of the newest 2 Claude Code sessions"]


def test_a_usage_error_and_an_unread_file_do_not_look_alike(broken, capsys):
    """Both exit 2, as shrapnel, blackbox and subtext do. What is written to standard error tells them apart."""
    assert main(["--home", str(broken), "--no-tools", "--fail-on", "low"]) == 2
    unread = capsys.readouterr().err
    assert "muster: exit status 2: 1 thing could not be read" in unread and "usage" not in unread
    with pytest.raises(SystemExit) as stopped:
        main(["--home", str(broken), "--no-tools", "--fail-on", "sometimes"])
    assert stopped.value.code == 2
    usage = capsys.readouterr().err
    assert "muster roll: usage error: " in usage and "could not be read" not in usage
    with pytest.raises(SystemExit) as stopped:
        main(["muster-roll"])                                        # no such command
    assert stopped.value.code == 2 and "muster: usage error: " in capsys.readouterr().err
    with pytest.raises(SystemExit) as stopped:
        main(["report", "--format", "pdf"])                          # a subcommand says it the same way
    assert stopped.value.code == 2 and "muster report: usage error: " in capsys.readouterr().err
    assert main(["--home", str(broken), "--no-tools"]) == 0          # no --fail-on, no verdict, nothing to explain
    assert "exit status" not in capsys.readouterr().err


def test_a_path_a_tool_names_in_full_is_shown_from_the_home_folder(tmp_path, monkeypatch):
    home = make_home(tmp_path, "{}")
    unreadable = [types.SimpleNamespace(path=str(home.resolve() / "code" / "shop" / ".mcp.json"), agent="all agents", reason="")]
    report = types.SimpleNamespace(agents=[], findings=[], unreadable=unreadable)
    fake_tool(monkeypatch, "shrapnel", context={"ScanContext": lambda **kw: object()}, scan={"run": lambda ctx: report})
    assert read(home, Options(sessions=0)).incomplete == [
        "shrapnel: ~/code/shop/.mcp.json could not be parsed, so what it sets is not in this report"]


def pi_home(tmp_path: Path, servers: dict) -> Path:
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": servers}))
    return home


LAST = {"command": "srv", "args": ["--token", "Zq7hunterPw9xK4mT2vBQx01"]}


def test_command_lines_past_what_is_read_in_full_are_named(tmp_path, capsys):
    """Found in review: past half a million characters a plain value after `--token` was not reported, nothing said
    that it was not read, and `--fail-on` exited 0."""
    big = {f"s{i}": {"command": "srv", "args": ["x " * 999]} for i in range(300)}
    home = pi_home(tmp_path, {**big, "last": LAST, "web": {"url": "https://h.example.com/" + "a/" * 900}})
    report = read(home)
    assert len(report.incomplete) == 1 and "past what muster reads in full" in report.incomplete[0]
    assert "~/.pi/agent/mcp.json" in report.incomplete[0] and "Zq7hunter" not in json.dumps(report.to_dict())
    assert "past what muster" in render_text(report) and "past what muster" in render_html(report)
    assert main(["--home", str(home), "--no-tools", "--fail-on", "high"]) == 2
    capsys.readouterr()


def test_arguments_past_the_two_thousandth_are_named(tmp_path):
    report = read(pi_home(tmp_path, {"s": {"command": "srv", "args": ["x"] * 2000 + LAST["args"]}}))
    assert ["3 arguments or URLs of MCP servers in ~/.pi/agent/mcp.json were past" in line for line in report.incomplete] == [True]


def test_command_lines_within_what_is_read_in_full_are_a_whole_reading(tmp_path):
    report = read(pi_home(tmp_path, {**{f"s{i}": {"command": "srv", "args": ["x " * 999]} for i in range(200)}, "last": LAST}))
    assert report.incomplete == [] and [f.rule for f in report.findings if f.rule == "MU001"] == ["MU001"]


def test_a_project_folder_that_is_a_link_takes_no_place_of_a_session(tmp_path, monkeypatch):
    """blackbox gives such a folder the current time, so it stood before every session, for as long as it existed."""
    links = [types.SimpleNamespace(agent="Claude Code", id=f"-code-{i}", paths=[], extra={"problem": "is a link"}) for i in range(2)]
    refs = [types.SimpleNamespace(agent="Claude Code", id=f"aaaa{i}", paths=[], extra={}) for i in range(3)]
    session = types.SimpleNamespace(events=[1], problems=[], skipped_lines=0)
    fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ: links + refs, "parse": lambda ref: session},
              analyse={"analyse": lambda session: []})
    report = read(make_home(tmp_path, "{}"), Options(sessions=2))
    assert report.incomplete == ["blackbox did not read 2 Claude Code project folders that are links out of the agent's own folder"]
    assert [t.note for a in report.agents for t in a.tools if t.tool == "blackbox"] == ["newest 2 of 3 sessions read"]


def test_a_cursor_database_that_was_not_read_is_not_called_a_linked_folder(tmp_path, monkeypatch):
    """blackbox lists a database, or a -wal file, that it did not read with a problem, as it does a linked project
    folder. 0.3.0 said of it that blackbox "did not read 1 Cursor project folder that is a link out of the agent's own
    folder". It is no session: it takes no place among the newest ones, and it is told however old it is."""
    def ref(name, **extra):
        return types.SimpleNamespace(agent="Cursor", id=name, paths=[], extra=extra)

    chats = [ref(f"chat{n}", db=True) for n in range(3)]
    link = ref("-code-web", problem="is a link")
    broken = ref("state.vscdb", db=True, problem="could not read state.vscdb: DatabaseError")
    wal = ref("state.vscdb-wal", db=True, problem="state.vscdb-wal was not read")
    fake_analyse = {"analyse": lambda session: []}
    missing = "blackbox could not read all of Cursor's chat database, so chats may be missing"
    linked = "blackbox did not read 1 Cursor project folder that is a link out of the agent's own folder"
    home = make_home(tmp_path, "{}")
    for listed, notes in (([wal, *chats], [missing]), ([*chats, broken], [missing]), ([broken], [missing]), ([broken, wal, *chats], [missing]),
                          ([link, *chats], [linked]), ([*chats, link, broken], [missing, linked]), (chats, [])):
        read_refs = []

        def parse(r):
            read_refs.append(r.id)
            return types.SimpleNamespace(events=[1], problems=[], skipped_lines=0)

        fake_tool(monkeypatch, "blackbox", sources={"discover": lambda home, environ, listed=listed: listed, "parse": parse}, analyse=fake_analyse)
        assert read(home, Options(sessions=2)).incomplete == notes, [r.id for r in listed]
        assert read_refs == [r.id for r in listed if r in chats][:2]
