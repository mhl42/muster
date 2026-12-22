"""Spellings of a credential on an MCP command line that LIMITS.md gives as hidden, and that were printed. One section
for each, with the neighbours that must read as they did."""

from __future__ import annotations

import json
import time

import pytest

from muster.context import Context
from muster.page import render_html
from muster.parse import REDACTED, scrub_argv
from muster.report import render_text
from muster.scan import Options, run

PAD = "kkiGA6YEC3cK" + "+MeCUAGd7Nzvm" + "/Ue4XkYN7tWvdN" + "="     # base64 with its padding: no known shape
HEAD, TAIL = "Xk9mP2vQ7wLs", "tailLEAK8Qz"                         # a value with an `=` in the middle of it
GH = "ghp_" + "aB3" * 12
V = "Zq7hunterPw9xK"                       # no known shape, and short: only its place says it is a credential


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


# -- 2: a database address whose user has an `@` in it, or has no user ---------------------------------------------

ADDRESSES = [
    ["srv", "--dsn", f"admin@myserver:{V}@tcp(myserver.example.com:3306)/app"],     # as a managed database names a user
    ["srv", "--dsn", f":{V}@tcp(db.example.com:3306)/app"],
    ["srv", f"--dsn=admin@myserver:{V}@tcp(db:3306)/app?parseTime=true"],
    ["srv", f"--dsn=:{V}@unix(/tmp/mysql.sock)/app"],
    ["env", f"MYSQL_DSN=app@pool@cluster:{V}@tcp4(10.0.0.5:3306)/app", "srv"],
    ["sh", "-c", f"srv --dsn 'admin@myserver:{V}@tcp(db:3306)/app'"],
    ["sh", "-c", f"srv --dsn ':{V}@udp(db:9000)/app'"],
    ["srv", "--config", json.dumps({"dsn": f":{V}@tcp(db:3306)/app"})],
    ["srv", "--config", json.dumps({"dsn": f"admin@myserver:{V}@tcp(db:3306)/app"})],
    ["srv", f"root:first1pw@tcp(a:3306)/a,admin@myserver:{V}@tcp(b:3306)/b"],
    ["srv", "--opts", f"a=b;dsn=:{V}@tcp(db:3306)/app"],
]


@pytest.mark.parametrize("argv", ADDRESSES, ids=[" ".join(a)[:60] for a in ADDRESSES])
def test_the_password_of_a_database_address_is_hidden_whatever_its_user(argv):
    """`user:password@tcp(host)/db` was read when the user was made of letters, digits, `_`, `.` and `-`, and at
    least one of them. `admin@myserver:password@tcp(...)` and `:password@tcp(...)` were printed."""
    out, hits = scrub_argv(argv)
    assert V not in " ".join(out) and "first1pw" not in " ".join(out), out
    assert len(hits) == 1, (out, hits)


def test_what_the_address_patterns_leave_alone():
    assert scrub_argv(["srv", "--dsn", f"admin@myserver:{V}@tcp(db:3306)/app"])[0][2] == f"admin@myserver:{REDACTED}@tcp(db:3306)/app"
    assert scrub_argv(["srv", "--dsn", f":{V}@tcp(db:3306)/app"])[0][2] == f":{REDACTED}@tcp(db:3306)/app"
    for argv in (["srv", "user@tcp(db:3306)/app"], ["srv", "--dsn", "@tcp(db:3306)/app"], ["srv", "alice@example.com@tcp(db:3306)/app"],
                 ["srv", "--dsn", "admin@myserver:${DB_PASSWORD}@tcp(db:3306)/app"], ["srv", "--dsn", ":${DB_PASSWORD}@tcp(db:3306)/app"],
                 ["srv", "git@github.com:org/repo.git"], ["srv", "--remote", "deploy@host.example.com:/srv/app"],
                 ["srv", "--to", "a@example.com,b@example.com"], ["srv", "--note", "mail alice@example.com (tcp(1) is fine)"],
                 ["srv", "--bind", "admin@host:3306", "--upstream", "tcp(db:3306)"], ["srv", f"x=:{V}@tcp"]):
        assert scrub_argv(argv) == (argv, []), argv


@pytest.mark.parametrize("pointer", ["${DB_PASS}", "${DB_PASS:-}", "${env:DB_PASS}", "{env:DB_PASS}", "$env:DB_PASS",
                                     "${input:db}", "${env:DB_TOKEN}", "{{ db_pass }}"])
def test_a_pointer_in_the_password_place_of_an_address_is_shown_whole_whatever_the_user(pointer):
    """As after `root:`, a pointer is shown whole and not reported. After a user with an `@` in it, or after no user,
    `env:DB_PASS}` inside `${env:DB_PASS}` was read as a user and a password: cut in half, hidden and reported."""
    for user in ("root", "admin@myserver", "", "+", "@", "a@b@c"):
        for tail in ("", "?parseTime=true"):
            argv = ["srv", "--dsn", f"{user}:{pointer}@tcp(db:3306)/app{tail}"]
            assert scrub_argv(argv) == (argv, []), argv


def test_an_address_in_braces_keeps_its_password_hidden():
    out, hits = scrub_argv(["srv", "{root:" + V + "@tcp(db:3306)/app}"])
    assert out[1] == "{root:" + REDACTED + "@tcp(db:3306)/app}" and hits == [1]
    # A pointer, then a second address, after a user no pattern reads: the pointer is shown whole, the rest hidden.
    out, hits = scrub_argv(["srv", "u" * 65 + ":${env:DB_PASS}@tcp(a)/a,root:" + V + "@tcp(b:3306)/b"])
    assert out[1] == "u" * 65 + ":${env:DB_PASS}" + REDACTED + "@tcp(b:3306)/b" and hits == [1]
    # A password that only starts like a pointer is hidden and reported, as before.
    for password in ("$env:DB_PASS_" + V + "-x", "${env:A}" + V, "$env:PASSabc@" + V, "{env:A}@" + V):
        for user in ("tenant/admin", "u" * 65):
            out, hits = scrub_argv(["srv", "--dsn", f"{user}:{password}@tcp(db:3306)/app"])
            assert V not in out[2] and hits == [2], (out, hits)


@pytest.mark.parametrize("unit", [",a@b:c", " :a", '":a', ",:a", ",a:b", "@", "a@", ":", "@:", "a@" * 40 + ":"])
def test_the_address_patterns_do_not_slow_down_on_a_long_run(unit):
    for size in (500, 1000, 2000):
        text = (unit * size)[:size - 8] + "x@tcp(h)"
        began = time.monotonic()
        scrub_argv(["srv", text, "sh", "-c", text])
        assert time.monotonic() - began < 0.5, (unit, size)     # a few milliseconds here; the margin is for a busy machine


# -- 3: a Windows-style flag that is a common word ------------------------------------------------------------------

T = "tok_9f8e7d6c5b4a3f2e1d0c"             # long, with letters and digits: reported after a common word


@pytest.mark.parametrize("argv, reported", [
    (["srv.exe", "/key", V], []), (["srv.exe", "/key", T], [2]), (["srv.exe", "/pw", V], []), (["srv.exe", "/creds", V], []),
    (["srv.exe", "/license", V], []), (["srv.exe", "/KEY", V], []), (["srv.exe", "/pass", V], []), (["srv.exe", "/key", V, "x"], []),
    (["srv.exe", "/pw:" + V], []), (["srv.exe", "/key:" + T], [1]), (["srv.exe", "/creds:" + V + "=x"], []),
    (["cmd", "/c", "srv.exe /key " + V], []), (["cmd", "/c", "srv.exe /license " + T], [2]),
    (["srv.exe", "/key", "use token=" + T], [2]), (["srv.exe", "/pw:use Bearer " + T], [1]),   # reported as before
], ids=lambda a: " ".join(a) if isinstance(a, list) and a and isinstance(a[0], str) else None)
def test_a_windows_style_flag_that_is_a_common_word_hides_its_value(argv, reported):
    """`--key VALUE`, `--pw VALUE` and `/token VALUE` were hidden, and `/key VALUE`, `/pw VALUE`, `/creds VALUE`,
    `/license VALUE` and `/pw:VALUE` were printed: the names that are common words want a dash in front of them."""
    out, hits = scrub_argv(argv)
    assert V not in " ".join(out) and T not in " ".join(out), out
    assert hits == reported, (out, hits)


@pytest.mark.parametrize("flag", ["/key", "/KEY", "/pw", "/creds", "/license", "/token"])
def test_a_windows_style_flag_with_an_equals_sign_hides_its_value(flag):
    out, hits = scrub_argv(["srv.exe", f"{flag}={T}"])
    assert out == ["srv.exe", f"{flag}={REDACTED}"] and hits == [1]
    assert scrub_argv(["srv", f"{flag}=${{KEY}}"]) == (["srv", f"{flag}=${{KEY}}"], [])


def test_a_mount_written_with_an_equals_sign_reads_as_two_paths():
    for argv in (["srv", "/key=/mnt/key"], ["srv", "/creds=./creds"], ["srv", "/keyboard=us"]):
        assert scrub_argv(argv) == (argv, []), argv


def test_a_slash_that_starts_a_path_or_another_switch_is_left_alone():
    for argv in (["cmd", "/c", "echo hello"], ["cmd", "/k", "srv --port 80"], ["srv", "/key/file", "next"], ["srv", "/keys", "next"],
                 ["srv", "/keyboard", "us"], ["srv", "/passive", "next"], ["srv", "/p", "next"], ["srv", "/etc/ssl/key.pem", "next"],
                 ["srv", "/home/me/creds", "next"], ["msbuild", "/p:Configuration=Release", "/t:Build"], ["srv", "/out:C:\\tmp\\a=b"],
                 ["srv", "/key", "${KEY}"], ["srv", "/pw:${DB_PW}"], ["/key", "next"], ["srv", "/key", "--verbose", "next"]):
        assert scrub_argv(argv) == (argv, []), argv
    # A folder named after a common word, and a path after it, read as folders and paths.
    for argv in (["cp", "/creds", "/backup"], ["docker", "run", "-v", "/creds:/creds:ro", "img"], ["srv", "/license", "/out"],
                 ["docker", "run", "--volume=/key:/key", "img"], ["sh", "-c", "docker run -v /pw:/pw img"],
                 ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/pass", "/data"], ["cp", "/creds", "./backup"],
                 ["cp", "/creds", "../backup"], ["cp", "/creds", "~/backup"], ["docker", "run", "-v", "/key:./key", "img"]):
        assert scrub_argv(argv) == (argv, []), argv
    # A word with a slash further in may be base64, and stays hidden after such a word.
    assert scrub_argv(["srv.exe", "/key", "kkiGA6YEC3cK/MeCUAGd7Nzvm"])[0][2] == REDACTED
    # A name the rules knew as it is written is read as before: a count after `/tokens:` stays hidden.
    assert scrub_argv(["srv.exe", "/tokens:5", "/tokens", "5"]) == (["srv.exe", f"/tokens:{REDACTED}", "/tokens", REDACTED], [])


# -- 4: NAME=value with a space in the value, under a name that is not one of the strongest ----------------------

WORDS = ["korrekt1a", "Pferd1batt", "Stapel1xx", "zange1Qq"]      # a passphrase of four made-up words


@pytest.mark.parametrize("argv", [
    ["docker", "run", "-e", "PASSPHRASE=" + " ".join(WORDS), "img"], ["docker", "run", "-e", "MYSQL_PWD=" + " ".join(WORDS[:2]), "img"],
    ["env", "OPENAI_KEY=" + " ".join(WORDS), "srv"], ["env", "GITHUB_AUTH=" + " ".join(WORDS), "srv"], ["srv", "DB_PW=" + " ".join(WORDS)],
    ["srv", "MY_CREDS=" + "\t".join(WORDS)], ["srv", "$env:PASSPHRASE=" + " ".join(WORDS)],
    ["srv", "PASSPHRASE=${A} " + " ".join(WORDS[1:])],
], ids=lambda a: " ".join(a)[:60])
def test_a_value_with_spaces_under_any_secret_sounding_name_is_hidden_whole(argv):
    """`DB_PASSWORD=a b c` lost its whole value. Under a name such as `PASSPHRASE` or `MYSQL_PWD` the argument was
    cut into words, and every word after the first was printed."""
    out, hits = scrub_argv(argv)
    for word in WORDS[1:]:
        assert word not in " ".join(out), out
    assert hits == [], (out, hits)          # words with spaces between them: hidden, and not reported


def test_a_value_with_spaces_is_still_reported_for_what_a_word_of_it_was_reported_for():
    assert scrub_argv(["docker", "run", "-e", f"PASSPHRASE={T} and more", "img"]) == (
        ["docker", "run", "-e", f"PASSPHRASE={REDACTED}", "img"], [3])
    assert scrub_argv(["srv", f'auth="a\\" token="{T}"'])[1] == [1]


def test_a_command_line_a_pointer_and_the_names_that_are_not_secret_are_still_cut_into_words():
    assert scrub_argv(["sh", "-c", "PASSPHRASE=abc srv --port 80"])[0][2] == f"PASSPHRASE={REDACTED} srv --port 80"
    assert scrub_argv(["sh", "-c", "LICENSE=MIT make all"])[0][2] == f"LICENSE={REDACTED} make all"
    assert scrub_argv(["srv", "PASSPHRASE=abc"])[0] == ["srv", f"PASSPHRASE={REDACTED}"]
    assert scrub_argv(["srv", "BASIC_AUTH=Bearer ${TOKEN}"])[0] == ["srv", f"BASIC_AUTH={REDACTED} ${{TOKEN}}"]   # as before
    for argv in (["docker", "run", "-e", "AUTHOR=Alice Smith", "img"], ["docker", "run", "-e", "KEY=ctrl shift k", "img"],
                 ["docker", "run", "-e", "MONKEY=two words", "img"], ["docker", "run", "-e", "KEY_FILE=/etc/ssl/my key.pem", "img"],
                 ["docker", "run", "-e", "TOKENIZER_NAME=a b", "img"], ["srv", "FLAGS=-O2 -g"]):
        assert scrub_argv(argv) == (argv, []), argv


# -- 5: a quote with a backslash before it, inside a quoted value ---------------------------------------------------

AFTER = "Pferd9battX"


@pytest.mark.parametrize("argv", [
    ["srv", "--config", json.dumps({"password": "korrekt9Q" + '"' + AFTER})],
    ["srv", "--config", json.dumps({"host": "db", "token": 'a"' + AFTER, "port": 5432})],
    ["srv", json.dumps({"api_key": AFTER + '"' + AFTER}, separators=(",", ":"))],
    ["srv", "--config", json.dumps({"key": 'x"' + AFTER})],                       # a common word, in quotes
    ["srv", "--opts", 'mode=1 password="ab\\" ' + AFTER + ' x"'], ["srv", "--opts", "mode=1 secret='ab\\' " + AFTER + " x'"],
    ["sh", "-c", "srv --config '" + json.dumps({"password": 'a"' + AFTER}) + "'"],
], ids=lambda a: " ".join(a)[:60])
def test_a_quote_with_a_backslash_before_it_does_not_end_a_value(argv):
    """`{"password": "abc\"def"}` ended the value at the quote with the backslash before it, and printed `def`."""
    out, _ = scrub_argv(argv)
    assert AFTER not in " ".join(out), out


def test_what_a_backslash_before_a_quote_leaves_alone():
    # A Windows path ends in a backslash. There the quote after it ends the value, and what follows is read as before.
    out, hits = scrub_argv(["srv", "--opts", 'mode=1 password="C:\\dir\\" token="' + T + '"'])
    assert out[2] == f'mode=1 password="{REDACTED}" token="{REDACTED}"' and hits == [2]
    out, hits = scrub_argv(["srv", "--opts", 'mode=1 pwd="C:\\dir\\" verify="no"'])
    assert out[2] == f'mode=1 pwd="{REDACTED}" verify="no"' and hits == []
    for argv in (["srv", "--config", '{"say": "a \\"quoted\\" word"}'], ["srv", "--config", '{"tokenizer": "a\\"b", "x": "y"}'],
                 ["srv", "--config", '{"password": "${DB_PASSWORD}", "note": "say \\"hi\\""}'], ["srv", "--title", 'He said \\"hi\\"'],
                 ["srv", "--config", '{"path": "C:\\\\tools\\\\mcp\\\\"}'], ["sh", "-c", 'echo "a\\"b" c']):
        assert scrub_argv(argv) == (argv, []), argv


@pytest.mark.parametrize("unit", ['"password": "\\"', '"password": "\\', '"key": "a\\" ', "password='\\'", "\\"])
def test_a_run_of_backslashes_and_quotes_does_not_slow_a_value_down(unit):
    for size in (500, 1000, 2000):
        text = ('"password": "' + unit * size)[:size]
        began = time.monotonic()
        scrub_argv(["srv", text, "sh", "-c", text])
        assert time.monotonic() - began < 0.5, (unit, size)     # a few milliseconds here; the margin is for a busy machine


# -- 6: the key of a storage account in a connection string ---------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["srv", "--connection-string", f"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={PAD};EndpointSuffix=core.example.net"],
    ["srv", f"--connection-string=AccountName=acct;AccountKey={PAD}"], ["srv", f"AccountName=acct;AccountKey={PAD}"],
    ["srv", "--cs", f"AccountEndpoint=https://x.example.com:443/;AccountKey={PAD};"], ["srv", "--cs", f"AccountKey={PAD}"],
    ["srv", "--cs", f"accountname=acct;accountkey={T}"], ["srv", "--cs", json.dumps({"cs": f"AccountName=acct;AccountKey={PAD}"})],
    ["docker", "run", "-e", f"AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={PAD};X=y", "img"],
    ["sh", "-c", f'srv --cs "AccountName=acct;AccountKey={PAD}"'], ["srv", "--opts", f"mode=1 account_key={T}"],
], ids=lambda a: " ".join(a)[:60])
def test_the_account_key_of_a_connection_string_is_hidden_and_reported(argv):
    """`SharedAccessKey=` in a connection string was hidden and reported, and `AccountKey=` was printed."""
    out, hits = scrub_argv(argv)
    assert PAD.rstrip("=") not in " ".join(out) and T not in " ".join(out), out
    assert len(hits) == 1, (out, hits)


def test_what_only_names_an_account_key_is_shown():
    for argv in (["srv", "--cs", "AccountName=acct;Mode=x"], ["srv", "--cs", "Mode=x;AccountKeyVault=prod;AccountKeyName=main"],
                 ["srv", "--cs", "AccountName=acct;AccountKey=${AZURE_KEY}"]):
        assert scrub_argv(argv) == (argv, []), argv


@pytest.mark.parametrize("name", ["AccountKey", "password"])
def test_a_quoted_value_with_text_before_and_after_it_is_reported(name):
    out, hits = scrub_argv(["srv", f"x {name}='{T}' y"])
    assert T not in out[1] and hits == [1]
