"""Spellings of a credential on an MCP command line that LIMITS.md gives as hidden, and that were printed. One section
for each, with the neighbours that must read as they did."""

from __future__ import annotations

import json

import pytest

from muster.context import Context
from muster.page import render_html
from muster.parse import REDACTED, scrub_argv
from muster.report import render_text
from muster.scan import Options, run

PAD = "kkiGA6YEC3cK" + "+MeCUAGd7Nzvm" + "/Ue4XkYN7tWvdN" + "="     # base64 with its padding: no known shape
HEAD, TAIL = "Xk9mP2vQ7wLs", "tailLEAK8Qz"                         # a value with an `=` in the middle of it
GH = "ghp_" + "aB3" * 12


# -- 1: an `=` inside the credential ---------------------------------------------------------------------------------

# (command line, the positions MU001 should name)
WITH_AN_EQUALS_SIGN = [
    (["srv", "--config", json.dumps({"host": "db", "token": PAD})], [2]),
    (["srv", "--config", json.dumps({"password": PAD})], [2]),
    (["srv", json.dumps({"api_key": HEAD + "=" + TAIL}, separators=(",", ":"))], [1]),
    (["srv", "{'secret': '" + HEAD + "=" + TAIL + "', 'n': 1}"], [1]),
    (["srv", '{"db": {"host": "x", "password": ' + HEAD + "=" + TAIL + "}}"], [1]),     # a value without quotes
    (["srv", "--token:" + PAD], [1]),
    (["srv.exe", "/token:" + PAD], [1]),
    (["srv", "--key:" + PAD], []),                              # a common word: hidden, reported on the stricter test
    (["srv", "--pw:" + HEAD + "=" + TAIL], [1]),
    (["srv", "--note", "send Bearer " + PAD + " with each call"], [2]),
    (["wrapper", "srv --token " + PAD + " --port 80"], [1]),    # a command line that is not the entry's own
    (["srv", "--note", "the token is " + GH + ", and mode=1"], [2]),
]


@pytest.mark.parametrize("argv, reported", WITH_AN_EQUALS_SIGN, ids=[" ".join(a)[:60] for a, _ in WITH_AN_EQUALS_SIGN])
def test_a_credential_with_an_equals_sign_in_it_is_hidden(argv, reported):
    """The text before the first `=` of an argument was taken for a name and printed, whenever a secret-sounding
    word stood anywhere in it. Base64 ends in `=` more often than not."""
    out, hits = scrub_argv(argv)
    for value in (PAD[:-1], HEAD, TAIL, GH):
        assert value not in " ".join(out), out
    assert hits == reported, (out, hits)


def test_what_an_equals_sign_in_a_value_leaves_alone():
    # A name and its value: the value runs to the end of the argument, as before.
    assert scrub_argv(["srv", "API_TOKEN=two words here"]) == (["srv", "API_TOKEN=" + REDACTED], [])
    assert scrub_argv(["srv", "--password=" + HEAD + "," + TAIL])[0] == ["srv", "--password=" + REDACTED]
    assert scrub_argv(["srv", "-Dpassword=" + HEAD])[0] == ["srv", "-Dpassword=" + REDACTED]
    assert scrub_argv(["srv", "https://h.example.com/x?token=" + HEAD + "=" + TAIL])[0] == ["srv", "https://h.example.com/x"]
    # No credential, and an `=` all the same.
    for argv in (["srv", "tokenizer=cl100k_base"], ["srv", "--tokenizer:a=b"], ["srv", "--query", "a=b=c"],
                 ["docker", "run", "-e", "JAVA_OPTS=-Dx=y", "img"], ["srv", "BASE64_FLAGS=="], ["srv", "/x:y=z"],
                 ["srv", "--config", '{"tokenizer": "cl100k_base", "filter": "a=b"}'],
                 ["srv", "--config", '{"name": "a=b", "mode": "x=y=z"}'], ["srv", "--header", "Accept: a=b"]):
        assert scrub_argv(argv) == (argv, []), argv
    # A pointer under a secret-sounding name is still shown when an `=` comes after it, and nothing is reported.
    out, hits = scrub_argv(["srv", "--config", '{"token": "${API_TOKEN}", "filter": "a=b"}'])
    assert '{"token": "${API_TOKEN}", "filter": "a=' in out[2] and hits == []


def test_a_credential_with_an_equals_sign_in_it_reaches_no_output(tmp_path):
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    servers = {"blob": {"command": "srv", "args": ["--config", json.dumps({"host": "db", "token": PAD})]},
               "colon": {"command": "srv", "args": ["--token:" + PAD]},
               "text": {"command": "srv", "args": ["--note", "send Bearer " + PAD + " with each call"]}}
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    report = run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(use_tools=False))
    for text in (json.dumps(report.to_dict()), render_text(report, verbose=True), render_html(report)):
        assert PAD[:-1] not in text
    assert sorted(f.title for f in report.findings if f.rule == "MU001") == [
        "Credential in plain text for MCP server 'blob' under `args[1]`",
        "Credential in plain text for MCP server 'colon' under `args[0]`",
        "Credential in plain text for MCP server 'text' under `args[1]`"]
