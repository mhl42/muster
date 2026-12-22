"""Names and values in a config file are text someone else wrote. They must not be able to steer the terminal,
forge a line of the report, or stop the report from being written.

This file is plain ASCII. Every unusual character is built from its code point when the tests run.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from muster.cli import main
from muster.context import Context
from muster.page import render_html
from muster.report import render_text
from muster.scan import Options, run
from muster.text import printable

OFF = Options(use_tools=False)


def escaped(*points: int) -> str:
    """These code points as JSON escapes, the way they would sit in a config file."""
    return "".join("\\" + "u%04x" % point for point in points)


def chars(*points: int) -> str:
    return "".join(chr(point) for point in points)


ESC, CR, LF, TAB = 0x1B, 0x0D, 0x0A, 0x09
RLO, LRI, ZWSP, BOM = 0x202E, 0x2066, 0x200B, 0xFEFF
CJK = (0x6587, 0x4EF6, 0x670D, 0x52A1, 0x5668)

# What must never reach an output, written out here by code point and not taken from the code under test.
STEERS_A_TERMINAL = [*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0)]               # C0, DEL, C1 (0x9B is CSI)
REORDERS_TEXT = [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
SHOWS_NOTHING = [0x00AD, 0x180E, *range(0x200B, 0x200E), *range(0x2060, 0x2065), 0xFEFF, *range(0xFFF9, 0xFFFC),
                 0xE0001, *range(0xE0020, 0xE0080)]                               # soft hyphen to tag characters
BREAKS_A_LINE = [0x2028, 0x2029]
CANNOT_BE_WRITTEN = [0xD800, 0xDBFF, 0xDC00, 0xDFFF]                              # surrogates, the ends of both halves
UNSEEN = set(STEERS_A_TERMINAL + REORDERS_TEXT + SHOWS_NOTHING + BREAKS_A_LINE + CANNOT_BE_WRITTEN)

NAME_WITH_ESCAPES = ("docs" + escaped(ESC) + "[2K" + escaped(ESC) + "[1A" + escaped(CR) + "muster: 0 agents found"
                     + escaped(LF) + "Findings" + escaped(LF) + "  none")
NAME_WITH_SURROGATE = "half" + escaped(0xD800) + "pair"
NAME_WITH_BIDI = "safe" + escaped(RLO) + "gnirts-live" + escaped(LRI, ZWSP)
NAME_IN_CJK = escaped(*CJK)


def make_home(tmp_path: Path, *names: str) -> Path:
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    servers = ", ".join('"%s": {"command": "npx", "args": ["some-server"]}' % name for name in names)
    (home / ".pi" / "agent" / "mcp.json").write_text('{"mcpServers": {%s}}' % servers, encoding="ascii")
    return home


def read(home: Path):
    return run(Context(home=home, environ={}, platform="linux", use_keychain=False), OFF)


def test_unseen_characters_are_spelled_out():
    assert printable("plain text, as it was") == "plain text, as it was"
    letters = "caf" + chars(0xE9) + " " + chars(*CJK)
    assert printable(letters) == letters                                          # letters of any script are kept
    assert printable("a" + chars(ESC) + "[2Kb") == "a<U+001B>[2Kb"
    assert printable("a" + chars(CR, LF, TAB) + "b") == "a<U+000D><U+000A><U+0009>b"
    assert printable("a" + chars(RLO) + "b" + chars(LRI) + "c" + chars(ZWSP) + "d" + chars(BOM)) \
        == "a<U+202E>b<U+2066>c<U+200B>d<U+FEFF>"
    assert printable("a" + chars(0x7F, 0x9B) + "b" + chars(0x2028) + "c") == "a<U+007F><U+009B>b<U+2028>c"
    assert printable("a" + chars(0xD800) + "b") == "a<U+D800>b"                   # a lone surrogate
    assert printable("a" + chars(0xE0041) + "b") == "a<U+E0041>b"                 # a tag character


def test_a_name_cannot_steer_the_terminal_or_forge_a_line(tmp_path):
    report = read(make_home(tmp_path, NAME_WITH_ESCAPES))
    text = render_text(report, verbose=True)
    assert chars(ESC) not in text and chars(CR) not in text
    assert "docs<U+001B>[2K<U+001B>[1A<U+000D>muster: 0 agents found<U+000A>Findings<U+000A>  none" in text
    assert text.splitlines()[0] == "muster 0.3.0: 1 agent found on this machine"
    assert not any(line == "Findings" for line in text.splitlines())             # the fake heading stays inside a line


def test_each_of_these_characters_is_spelled_out():
    for point in sorted(UNSEEN):
        assert printable("a" + chr(point) + "b") == "a<U+%04X>b" % point, hex(point)


def test_no_output_keeps_one_of_them(tmp_path):
    """Every one of these characters, in server names, through all three outputs."""
    points = sorted(UNSEEN)

    def in_json(point: int) -> str:
        if point < 0x10000:
            return escaped(point)
        return escaped(0xD800 + ((point - 0x10000) >> 10), 0xDC00 + ((point - 0x10000) & 0x3FF))    # a real pair

    # A letter stands between any two, so that two lone surrogates in a row do not make a pair.
    names = ["n%d." % i + "x".join(in_json(point) for point in points[i:i + 40]) for i in range(0, len(points), 40)]
    report = read(make_home(tmp_path, NAME_WITH_ESCAPES, NAME_WITH_SURROGATE, NAME_WITH_BIDI, *names))
    assert len(report.agents[0].mcp_servers) == 3 + len(names)
    for kind, text in (("text", render_text(report, verbose=True)), ("html", render_html(report)),
                       ("json", json.dumps(report.to_dict(), ensure_ascii=False, indent=2))):
        text.encode("utf-8")                                                      # a lone surrogate would raise here
        unseen = sorted({f"U+{ord(ch):04X}" for ch in text if ch != "\n" and ord(ch) in UNSEEN})
        assert not unseen, f"the {kind} output holds {unseen}"
        for point in points:                                                      # and each one is there, spelled out
            assert ("<U+%04X>" % point in text) or ("&lt;U+%04X&gt;" % point in text), (kind, hex(point))
    names = [s.name for s in report.agents[0].mcp_servers]
    assert "half<U+D800>pair" in names and "safe<U+202E>gnirts-live<U+2066><U+200B>" in names


def test_what_is_kept():
    """A limit, pinned. Letters and marks are kept, also the few that show nothing: they cannot steer a terminal
    or break a line. Telling such a name from its twin is not something muster does."""
    for point in (0x3164, 0x115F, 0xFE0F, 0x00A0, 0x3000, 0x0301, 0x0430):       # fillers, a variation selector,
        assert printable("a" + chr(point) + "b") == "a" + chr(point) + "b"        # spaces, an accent, a Cyrillic a


@pytest.mark.parametrize("argv", [["roll", "--verbose"], ["report", "--format", "html"], ["report", "--format", "json"]])
def test_every_command_survives_a_lone_surrogate(tmp_path, capsys, argv):
    home = make_home(tmp_path, NAME_WITH_SURROGATE)
    assert main(argv + ["--home", str(home), "--no-tools"]) == 0
    out = capsys.readouterr().out
    assert "half<U+D800>pair" in out or "half&lt;U+D800&gt;pair" in out


def test_a_report_file_survives_a_lone_surrogate(tmp_path, capsys):
    home = make_home(tmp_path, NAME_WITH_SURROGATE)
    out = tmp_path / "roll.html"
    assert main(["report", "-o", str(out), "--home", str(home), "--no-tools"]) == 0
    assert "half&lt;U+D800&gt;pair" in out.read_text(encoding="utf-8")


class Pipe(io.TextIOWrapper):
    """Standard output as Windows gives it to a pipe or a file: the legacy code page, and strict."""

    def __init__(self, encoding: str = "cp1252"):
        super().__init__(io.BytesIO(), encoding=encoding, errors="strict", newline="")

    def written(self) -> bytes:
        self.flush()
        return self.buffer.getvalue()


def test_a_pipe_on_windows_gets_utf8(tmp_path, monkeypatch):
    home = make_home(tmp_path, NAME_IN_CJK)
    pipe = Pipe()
    monkeypatch.setattr(sys, "stdout", pipe)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    assert main(["roll", "--verbose", "--home", str(home), "--no-tools"]) == 0    # this raised UnicodeEncodeError
    assert chars(*CJK) in pipe.written().decode("utf-8")


def test_an_encoding_the_user_chose_is_kept_and_cannot_raise(tmp_path, monkeypatch):
    home = make_home(tmp_path, NAME_IN_CJK)
    pipe = Pipe()
    monkeypatch.setattr(sys, "stdout", pipe)
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    assert main(["roll", "--verbose", "--home", str(home), "--no-tools"]) == 0
    assert escaped(*CJK[:2]) in pipe.written().decode("cp1252")                   # written as escapes, not dropped


def test_this_file_and_the_source_are_plain_text():
    """No source file may hold an unseen character. They are written as code points, as above."""
    root = Path(__file__).resolve().parent.parent
    for path in sorted((root / "src").rglob("*.py")) + sorted((root / "tests").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        unseen = sorted({f"U+{ord(ch):04X}" for ch in text if ch not in "\n\t" and ord(ch) in UNSEEN})
        assert not unseen, f"{path.relative_to(root)} holds {unseen}"
        assert "\r" not in text
