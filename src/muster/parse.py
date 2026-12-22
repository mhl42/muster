"""Readers for the config formats agents use, and the walk that pulls facts out of them.

Config and credential files are parsed in memory to learn key names, endpoints and expiry times.
Values that look like secrets are dropped where they are read: nothing here returns one.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Iterator

MAX_BYTES = 4_000_000
REDACTED = "<redacted>"

SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|BEARER|COOKIE|AUTHORIZATION"
    r"|ACCOUNT[_-]?KEY$)",      # `AccountKey=` in an Azure connection string. `AccountKeyName` names a key and is not one
    re.IGNORECASE,
)
# Key names that match the pattern above and never hold a secret.
_NOT_SECRET = re.compile(r"(max|min|num|count|limit|budget|usage|input|output|cache|thinking|reasoning)[_-]?tokens?$"
                         r"|token[_-]?(limit|count|budget|usage|type)s?$|_env$|envvar$|env[_-]?(key|var)$"
                         r"|api[_-]?key[_-]?(helper|env|name|source|command)$|tokenizer", re.IGNORECASE)
_SHAPES = (r"sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
           r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
           r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SECRET_VALUE = re.compile("^(" + _SHAPES + ")")
# The same shapes inside a longer string, such as `Bearer sk-...`. A shape that follows a letter, a digit or
# one of `_-./` is part of a longer word (`my-sk-learn-...`) and is left alone.
SECRET_INSIDE = re.compile(r"(?<![A-Za-z0-9_\-./])(" + _SHAPES + ")")
# A long run of letters and digits with nothing else in it. Hidden as a likely token, and not reported as one.
TOKEN_LIKE = re.compile(r"^(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}$")
# A value that points at a secret kept somewhere else.
INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{(env|file):[^}]+\}$|^env:[A-Za-z_]\w*$"
                      r"|^<[^>]*>$|^(your|my)[-_ ]|^x{4,}$|^\*+$|^(changeme|todo|none|null)$", re.IGNORECASE)
BASE_URL_KEY = re.compile(r"(base[_-]?url|api[_-]?base|api[_-]?url|endpoint|api[_-]?host)$", re.IGNORECASE)
EXPIRY_KEY = re.compile(r"^(expires?|expires?[_-]?at|expiry|expiry[_-]?date|expiration|exp)$", re.IGNORECASE)
REFRESH_KEY = re.compile(r"^refresh$|refresh[_-]?token", re.IGNORECASE)
# Subtrees that describe MCP servers. Their URLs are tools, not model providers.
MCP_KEYS = ("mcpServers", "mcp_servers", "mcp", "servers", "context_servers", "extensions")


def looks_like_inline_secret(key: str, value: object) -> bool:
    """True when a config entry holds a literal credential value."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if not v or INDIRECT.match(v):
        return False
    if SECRET_VALUE.match(v) or SECRET_INSIDE.search(v):
        return True
    return bool(SECRET_NAME.search(key) and not _NOT_SECRET.search(key) and len(v) >= 12 and " " not in v
                and not v.startswith(("http://", "https://", "/", "~", "./")))


# -- command lines and URLs ----------------------------------------------------------------------------------------
#
# An MCP server entry is shown as the command or URL it runs. Both are text the user wrote, and both are places
# people put credentials: `--token VALUE`, `--header "Authorization: Bearer VALUE"`, `KEY=VALUE` in a shell string,
# a key in a query string.
#
# Three questions are kept apart here, because mixing them is how a value gets shown that should not be:
#
#   Is this a place where a credential belongs?  Then the whole value is hidden, whatever it looks like.
#   Is the value a pointer to a credential kept somewhere else, such as `${TOKEN}`?  Only then is it shown there.
#   Does the hidden value look like a real credential?  Only then is it reported as one (MU001).
#
# A placeholder such as `<your key>` or `changeme` is hidden like anything else in such a place. It is only not
# reported. Everything below returns two things: the text that is safe to show, and whether a credential was
# taken out of it.

MAX_ARGUMENT = 2000     # an argument longer than this is shown as its length and not taken apart

_HEADER_FLAG = re.compile(r"^(-H|--header|--headers|--http-header|--add-header|--extra-header)$")
_USER_FLAG = re.compile(r"^(-u|--user|--proxy-user)$")
# Flags that take a credential and have none of the SECRET_NAME words in them. They are common words, so what
# follows one is hidden, and reported only when it looks very much like a credential.
_SECRET_FLAG = re.compile(r"^--?(auth|key|pat|pass|sig|signature|jwt)$", re.IGNORECASE)
_MORE_SECRET_NAMES = re.compile(r"pwd|passphrase", re.IGNORECASE)
# Short or common words a name may end in: `--pw`, `--db-pw`, `--creds`, `--license`, `--license-key`. What follows
# is hidden, and reported only on the stricter test used after `--key`.
_WEAK_WORD = re.compile(r"(?:^|[_\-.])(?:pw|creds?|licen[sc]e(?:[_\-.]?key)?)$", re.IGNORECASE)
_NOT_A_SECRET_NAME = re.compile(r"tokeni[sz]", re.IGNORECASE)        # tokenizer, tokenise
# A name that ends in a key word after another word: `OPENAI_KEY`, `--signing-key`. It may also be `--sort-key`, so
# what follows is hidden and reported only on the stricter test used after `--key`.
_KEY_WORD = re.compile(r"[A-Za-z0-9][_\-.](?:key|Key|KEY|pat|PAT)$|[a-z0-9]Key$")   # case matters: `--monkey` is not one
# `auth` inside a name: `--github-auth`, `GITHUB_AUTH`, `--proxy-auth`. shrapnel 0.3.0 hid what followed such a name,
# and muster showed shrapnel's target for the agents it reads. `author` and `authority` are not one.
_AUTH_WORD = re.compile(r"auth(?!or)", re.IGNORECASE)
# `author`, `authors`, `authority`. `authorization`, `authorize` and `authorised` are not these.
_AUTHOR_WORD = re.compile(r"author(?!i[sz])", re.IGNORECASE)
# A flag and nothing else: two dashes, then words of letters. When one stands where the value of a secret flag
# should be, the secret flag is read as a switch and this one is shown. A digit, a mark or a single dash keeps a
# word hidden there, because a credential can start with a dash.
_BARE_FLAG = re.compile(r"^--[A-Za-z]+(?:-[A-Za-z]+){0,8}$")
# A switch that turns logging in off takes no value: `--no-auth`, `--disable-auth`, `--skip-auth`. Only these
# words; `--no-token`, `--no-token-cache` and other names still hide what follows.
_NEGATED_FLAG = re.compile(r"^--(?:no|disable|skip|without)[_\-](?:auth|authn|authentication|authorization|login)$",
                           re.IGNORECASE)
_SWITCH = re.compile(r"^--?[A-Za-z][A-Za-z0-9_\-]*=(?:true|false|yes|no|on|off)$", re.IGNORECASE)   # `--auth=false`
# What is certainly a flag and not a value: `--word`, or one letter after one dash.
_FLAG = re.compile(r"^(--[A-Za-z][A-Za-z0-9_\-]*|-[A-Za-z])$")
_FLAG_NAME = re.compile(r"^--?[A-Za-z][A-Za-z0-9_\-]*$")
_FLAG_AND_SIGN = re.compile(r"^([^=:]*)[=:](.*)$", re.DOTALL)   # a flag, then what follows its first `=` or `:`
_COLON_FLAG = re.compile(r"^((?:--?|/)[A-Za-z][A-Za-z0-9_.\-]*):(.+)$", re.DOTALL)   # `--token:VALUE`, `/token:VALUE`
_SLASH_FLAG = re.compile(r"^/[A-Za-z][A-Za-z0-9_\-]*$")       # `/token VALUE`, as Windows programs take a flag
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NOT_A_NAME = re.compile(r"[\s\"'{}:]")        # what the text before an `=` holds when it is more than a name
_HEADER = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_\-]*)\s*:\s*(\S.*)$", re.DOTALL)
_HEADER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]*$")
# Header values that are shown: they say how to talk, not who is talking.
_PLAIN_HEADER = re.compile(r"^(accept|accept-language|accept-encoding|content-type|user-agent|cache-control|origin"
                           r"|referer|host|mcp-protocol-version)$", re.IGNORECASE)
_SECRET_HEADER = re.compile(r"^(x-)?(api-?key|auth(-.*)?)$|session", re.IGNORECASE)
_SCHEME = re.compile(r"^(Bearer|Basic|Token|Digest)\s+", re.IGNORECASE)
# `Bearer VALUE` in running text. The value has a digit or a mark in it, which `Basic authentication` has not.
_AUTH_INSIDE = re.compile(r"\b(Bearer|Basic)\s+(?=[^\s\"']{0,400}[0-9._=+/\-])([^\s\"',;]{8,2000})", re.IGNORECASE)
# The look-behind and the bounded scheme keep this linear: without them a long run of letters is scanned again
# from every position in it.
_URL = re.compile(r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]{0,30}://[^\s\"']+")
_NEXT_URL = re.compile(r"(?<=[,;|])(?=[A-Za-z][A-Za-z0-9+.\-]{0,30}://)")
_OLD_LOGIN = re.compile(r"//([^/@\s]+)@")              # the pattern of the first release, kept as a floor
_BOT_TOKEN = re.compile(r"^bot\d{5,}:[A-Za-z0-9_\-]{30,}$")   # a Telegram bot token, as its API puts it in a path
_HOST_PORT_PATH = re.compile(r"^[A-Za-z0-9.\-\[\]]+:\d{1,5}(/|$)")
_USER_PAIR = re.compile(r"^((?![/.~])[^\s:]*):(.+)$", re.DOTALL)   # a user may hold `/` or `\`, not start a path
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")                   # `C:\tools\server.py`, a path and not a login
_SCRIPT_FLAG = re.compile(r"^(-c|-lc|-ic|/c|/k|-command|-encodedcommand|--command)$", re.IGNORECASE)
_MYSQL = {"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mysqlsh"}
_BOOLEAN = re.compile(r"^(true|false|yes|no|on|off)$", re.IGNORECASE)
_NUMBER = re.compile(r"^\d+(\.\d+)?$")
# Names that count tokens. A number under one of them is shown. This list is its own, and not the list that
# decides what MU001 reports: a name added there to quieten a finding must never bring a value back on screen.
_COUNT_NAME = re.compile(r"(max|min|num|count|limit|budget|usage|input|output|cache|thinking|reasoning)[_-]?tokens?$"
                         r"|token[_-]?(limit|count|budget|usage)s?$|(^|[_-])tokens$", re.IGNORECASE)
# A flag that says something about a credential and does not take one: `--no-token-cache`, `--password-stdin`.
# What follows it is hidden all the same. It is only not reported.
_ABOUT_FLAG = re.compile(r"^--(no|skip|disable|enable|use|with|without|allow|require|verify|show|print|ignore)-"
                         r"|[_-]?(stdin|file|path|dir|env|prompt|cmd|command|helper|type|refresh|cache|check|url"
                         r"|endpoint|ttl|expiry|expires|name)$", re.IGNORECASE)
# `$NAME` and `%NAME%`: most likely a variable, so not reported, and not certain enough to be shown.
_VARIABLE_LIKE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$")
# What a credential is not: a date, a number, a path, a URL.
_NOT_A_CREDENTIAL = re.compile(r"^\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?$|^\d+(\.\d+)?$"
                               r"|^[A-Za-z]:[\\/]|^\\\\|^\.\.?[\\/]|^~|^/|^[A-Za-z][A-Za-z0-9+.\-]*://"
                               # an AWS resource name says where a secret or a key is kept
                               r"|^arn:aws[a-z\-]{0,10}:[a-z0-9\-]{1,40}:[a-z0-9\-]{0,30}:\d{0,12}:[A-Za-z0-9_.:/+=,@\-]{1,400}$")
# Under a name that ends in `id` (`--secret-id`, `--key-id`) a UUID is the name of a thing and not the thing.
_ID_NAME = re.compile(r"[_\-.]id$|[a-z]I[dD]$|_ID$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# A value that points at a credential kept somewhere else. The whole value has to be the pointer, and each form
# is spelled out and cannot be mistaken: a looser test here would show a real value that happens to start the
# same way. `$NAME` and `%NAME%` are left out for that reason. A password can look like either, so they stay
# hidden where a credential belongs, and are only not reported.
POINTER = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::-)?\}"                # ${NAME}
    r"|\$\{(?:env|input|file):[A-Za-z0-9_.\-/\\~]+\}"         # ${env:NAME}, ${input:id}, ${file:path}
    r"|\{(?:env|file):[A-Za-z0-9_.\-/\\~]+\}"                 # {env:NAME}, {file:path}
    r"|\$env:[A-Za-z_][A-Za-z0-9_]*"                          # $env:NAME, as PowerShell writes one
    r"|\$?\{\{ ?[A-Za-z_][A-Za-z0-9_.]* ?\}\}"                # {{ name }}, ${{ secrets.NAME }}
    r"|op://[A-Za-z0-9_.\-@#%+]+/[A-Za-z0-9_.\-@#%+]+(?:/[A-Za-z0-9_.\-@#%+]+)+"   # op://vault/item/field
    r")$")
_POINTER_AT_START = re.compile(POINTER.pattern.removesuffix("$"))     # the same at the start of a longer string
# `name: value` or `name=value` under a secret-sounding name, wherever it sits in a string: a JSON blob given as
# one argument, a PowerShell hash table, a connection string. A value without quotes runs to the next space,
# quote, `;` or `&`, so that nothing of it is left behind. Every repeat is bounded, to keep the pattern linear.
_PAIR = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?P<open>[\"']?)"
    r"(?P<name>[A-Za-z0-9_.\-]{0,40}?(?:token|secret|password|passwd|pwd|passphrase|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credential|authorization|cookie|bearer|account[_-]?key(?![A-Za-z0-9_.\-]))[A-Za-z0-9_.\-]{0,40})(?P=open)"
    r"(?P<sep>\s{0,3}[:=]\s{0,3})"
    r"(?:(?P<q>[\"'])(?P<quoted>(?:(?!(?P=q)).){0,2000})(?P=q)"
    r"|(?P<bare>\$?\{\{[^{}\n]{1,80}\}\}|[\"']?(?:(?:Bearer|Basic|Token|Digest)\s+)?[^\s\"';&]{1,2000}))",
    re.IGNORECASE)
# `"key": "value"` with both in quotes, as in a JSON blob given as one argument, under a name the pattern above
# does not know. The name is tested by _dull_key_name() below.
_QUOTED_PAIR = re.compile(r"(?P<open>[\"'])(?P<name>[A-Za-z0-9_.\-]{1,40})(?P=open)(?P<sep>\s{0,3}:\s{0,3})"
                          r"(?P<q>[\"'])(?P<quoted>(?:(?!(?P=q)).){1,2000})(?P=q)")
# The same two, where a backslash keeps a quote inside a quoted value, as JSON writes `{"password": "abc\"def"}`.
# The value runs to the first quote with no backslash before it. A backslash takes the character after it with it,
# and a quote or a backslash is taken no other way, so the pattern stays linear.
_IN_QUOTES = r"(?:(?!(?P=q)).)"
_IN_QUOTES_ESCAPED = r"(?:\\.|(?!(?P=q)|\\).)"
_PAIR_ESCAPED = re.compile(_PAIR.pattern.replace(_IN_QUOTES, _IN_QUOTES_ESCAPED), re.IGNORECASE)
_QUOTED_PAIR_ESCAPED = re.compile(_QUOTED_PAIR.pattern.replace(_IN_QUOTES, _IN_QUOTES_ESCAPED))
_ESCAPED_QUOTE = re.compile(r"\\[\"']")
# A hidden value with text right after its closing quote: what that reading leaves when the quote did end the value.
_GLUED = re.compile(re.escape(REDACTED) + r"[\"'][^\s,;})\]]")
# What closes a JSON object or list after a value without quotes: `{"tokens": 5}`.
_CLOSING = re.compile(r"[}\]),]+$")
# `user:password@tcp(host:3306)/db`, as Go's database drivers write an address. It has no `://` in it.
_DSN = re.compile(r"(?<![A-Za-z0-9_.\-/:@])([A-Za-z0-9_.\-]{1,64}):([^\s\"']{1,400})@(?=(?:tcp[46]?|udp|unix|unixgram)\()")
# The same with an `@` in the user, as a managed database names one (`admin@myserver`), or with no user at all. The
# pattern above cannot read either. It runs first, and this one reads what it left, so nothing it hides is shown.
_DSN_USER = re.compile(r"(?<![A-Za-z0-9_.\-/:@])([A-Za-z0-9_.\-]{0,64}@[A-Za-z0-9_.\-@]{0,64})?"
                       r":([^\s\"']{1,400})@(?=(?:tcp[46]?|udp|unix|unixgram)\()")
_ANOTHER_ADDRESS = re.compile(r"@(?:tcp[46]?|udp|unix|unixgram)\(")     # where an address ends and its host begins
# A command line cut into words and the spaces between them. Quotes inside a word belong to it, as in a shell.
_SPACE = re.compile(r"\s")
_LINE_GOES_ON = re.compile(r"\\\r?\n")
_BARE_HEADER = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_\-]*):\s+\S")
# A short word of letters, digits and a few marks, with nothing in it that any rule below looks at.
_PLAIN_WORD = re.compile(r"^[A-Za-z0-9_.,/\\\-]{1,31}$")
_WORDS = re.compile(r"(?:\$?\{\{[^{}\n]{0,80}\}\}|\"[^\"]*\"|'[^']*'|\\[\s\S]|[^\s\"'{$\\;&|]+|[\"'{$\\])+|[;&|]+|\s+")


def _unquote(text: str) -> tuple[str, str]:
    """(the quote character around the text, the text inside it)."""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[0], text[1:-1]
    return "", text


def is_pointer(value: str) -> bool:
    """True when the whole value points at a credential kept somewhere else. Only such a value may be shown
    where a credential belongs."""
    return bool(POINTER.match(_SCHEME.sub("", value.strip()).strip()))


def _secret_flag(name: str) -> bool:
    """True when a flag is called after a credential. This decides hiding, by the name alone. It is never
    narrower than the rule of the first release, which hid whatever followed a flag with such a word in it."""
    return bool(SECRET_NAME.search(name) or _MORE_SECRET_NAMES.search(name) or _SECRET_FLAG.match(name)
                or _KEY_WORD.search(name) or _AUTH_WORD.search(name) or _WEAK_WORD.search(name))


def _with_a_dash(flag: str) -> str:
    """`/key` read as `-key`. A Windows program takes a flag after a slash, and the common words above want a dash in
    front: `/key`, `/pw` and `/creds` are read as `-key`, `-pw` and `-creds`. A name the rules know as it is written,
    such as `/token`, is left as it is."""
    return "-" + flag[1:] if flag.startswith("/") and not _secret_flag(flag) else flag


def _folder_and_path(flag: str, value: str) -> bool:
    """`cp /creds /backup`, `-v /key:/key:ro`: a word after a slash that is a flag only when read with a dash, and a
    path after it. That is a folder and a path, and both read as they did before such a word was read as a flag.
    A path starts with `/`, `./`, `../` or `~/`. A word with a slash further in may be base64, and is not one."""
    return _with_a_dash(flag) != flag and value.startswith(("/", "./", "../", "~/"))


def _weak_name(name: str) -> bool:
    """A name that hides what follows it but is a common word: `--key`, `--auth`, `--sort-key`."""
    return bool(_SECRET_FLAG.match(name) or (_KEY_WORD.search(name) or _AUTH_WORD.search(name) or _WEAK_WORD.search(name))
                and not SECRET_NAME.search(name) and not _MORE_SECRET_NAMES.search(name))


def _dull_key_name(name: str) -> bool:
    """A key in a JSON blob that is a common word and may hold a credential: `key`, `pw`, `auth`, `signingKey`."""
    return _secret_flag(name) or bool(_SECRET_FLAG.match("--" + name))


def _takes_no_value(flag: str) -> bool:
    """A secret-sounding flag that is a switch: `--no-auth`, `--auth=false`. The next argument is not its value."""
    return bool(_NEGATED_FLAG.match(flag) or _SWITCH.match(flag))


def _only_an_author(flag: str) -> bool:
    """`--author`, `--authority`: a flag with no secret-sounding word in it but the `auth` of `author`."""
    return bool(_FLAG_NAME.match(flag) and _AUTHOR_WORD.search(flag) and not _secret_flag(flag)
                and not _S030_SECRET_NAME.search(_AUTHOR_WORD.sub("", flag)))


def _not_a_value(before: str, part: str) -> bool:
    """True when `part` is not the value of the secret-sounding flag `before`: that flag takes none, or is only
    `--author`, or `part` is itself a flag and nothing else. The rules of the earlier releases hid `part` in all
    three cases. They are the only places where less is hidden than those rules hid."""
    return bool(_BARE_FLAG.match(part)) or _takes_no_value(before) or _only_an_author(before)


def _secret_name(name: str) -> bool:
    """The same for a variable or a key in `name=value` and `name: value`. `tokenizer` is not one."""
    return _secret_flag(name) and not _NOT_A_SECRET_NAME.search(name)


def _harmless(name: str, value: str) -> bool:
    """A switch, or a number under a name that counts tokens. Neither is a credential under any name."""
    return bool(_BOOLEAN.match(value) or (_COUNT_NAME.search(name) and _NUMBER.match(value)))


def _credential(value: str) -> bool:
    """Whether a value that was hidden is worth reporting as a credential in plain text."""
    whole = value.strip().strip("\"'").strip()
    v = _SCHEME.sub("", whole).strip()
    if not v or is_pointer(v) or INDIRECT.match(v) or _VARIABLE_LIKE.match(v):
        return False        # a pointer, or a placeholder such as <your key>
    if SECRET_VALUE.match(v) or SECRET_INSIDE.search(v):
        return True
    if _SCHEME.match(whole):
        return len(v) >= 8
    return len(v) >= 12 and not _SPACE.search(v) and not _NOT_A_CREDENTIAL.match(v)


def _likely_token(value: str) -> bool:
    """The stricter test for what follows a common word such as `--key`: a known shape, or long and mixed."""
    v = value.strip().strip("\"'").strip()
    if not v or INDIRECT.match(v) or is_pointer(v) or _VARIABLE_LIKE.match(v):
        return False
    if SECRET_VALUE.match(v) or SECRET_INSIDE.search(v) or _SCHEME.match(v):
        return _credential(v)
    return bool(len(v) >= 20 and re.search(r"\d", v) and re.search(r"[A-Za-z]", v)
                and not re.search(r"[\s/\\]", v) and not _NOT_A_CREDENTIAL.match(v))


def _in_secret_place(name: str, value: str, strict: bool = False) -> tuple[str, bool]:
    """A value where a credential belongs. It is shown only when it is a pointer or plainly not a credential.

    `strict` is for the one place where the scrubber of the first release hid every value, whatever it was: an
    argument of its own after a flag with a secret-sounding name. There only a pointer is shown, so that nothing it
    hid comes back, not even `true` or the 4096 after `--max-tokens`.
    """
    quote, bare = _unquote(value.strip())
    bare = bare.strip()
    if bare == REDACTED or is_pointer(bare) or (not strict and (not bare or _harmless(name, bare))):
        return value, False
    if _ABOUT_FLAG.search(name) or (_ID_NAME.search(name) and _UUID.match(bare)):
        return quote + REDACTED + quote, bool(SECRET_VALUE.match(bare) or SECRET_INSIDE.search(bare))
    return quote + REDACTED + quote, _likely_token(bare) if _weak_name(name) else _credential(bare)


def _userinfo(rest: str) -> tuple[str, str] | None:
    """(what stands before the host, the host and everything after) for the text that follows `://`.

    A user name may be an email address, so the last `@` before the first slash is the one that counts. When
    there is none, a password may still hold a slash: then the last `@` that a host follows counts, unless the
    part before it is a path with an `@` in it (`/@scope/pkg`, `react@18`, `host:8080/x@2`).
    """
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "@" in authority:                                # the usual case: the login ends before the first slash
        at = authority.rfind("@")
        return rest[:at], rest[at + 1:]
    at = rest.rfind("@")                                # a password with a slash in it
    tries = 0
    while at != -1 and tries < 50:                      # bounded: a run of `@` must not cost the square of its length
        tries += 1
        info, after = rest[:at], rest[at + 1:]
        user = info.partition(":")[0]
        if ((after[:1].isalnum() or after[:1] == "[") and ":" in info and "/" not in user
                and not _HOST_PORT_PATH.match(info)):
            return info, after
        at = rest.rfind("@", 0, at)
    return None


def _one_url(url: str) -> tuple[str, bool]:
    """(one URL without its login, query and fragment, and with token-like path segments hidden; whether it
    carried a credential)."""
    head, sep, rest = url.partition("://")
    if not sep:
        return url, False
    hit = False
    found = _userinfo(rest)
    if found is not None:
        info, rest = found
        user, colon, password = info.partition(":")
        if colon and len(password) >= 3 and not is_pointer(password) and not INDIRECT.match(password):
            hit = True
        if SECRET_VALUE.match(user) or TOKEN_LIKE.match(user):
            hit = True
    # The floor. It runs on what is left, before the query and the fragment are cut, and it sees the slashes of
    # `://` as the first release did: `https://proxy.example/https://user:pw@host/`, `https:///login@host`.
    floor = sep + rest
    if _OLD_LOGIN.search(floor):
        hit = hit or any(":" in m.group(1) and len(m.group(1).partition(":")[2]) >= 3 for m in _OLD_LOGIN.finditer(floor))
        rest = _OLD_LOGIN.sub("//", floor)[len(sep):]
    rest, _, tail = rest.partition("#")
    rest, _, query = rest.partition("?")
    for pair in re.split(r"[&;]", query):
        name, _, value = pair.partition("=")
        if looks_like_inline_secret(name, value):
            hit = True
    parts = rest.split("/")
    hit = (hit or bool(SECRET_INSIDE.search(rest)) or any(SECRET_VALUE.match(x) or _BOT_TOKEN.match(x) for x in parts[1:]))
    shown = "/".join([parts[0]] + [REDACTED if TOKEN_LIKE.match(x) or SECRET_VALUE.match(x) or _BOT_TOKEN.match(x) else x
                                   for x in parts[1:]])
    return head + sep + shown, hit


def _urls(text: str) -> tuple[str, bool]:
    """The same for a string that may be several URLs in a row, as in `nats://a:p@h1,nats://a:p@h2`."""
    shown: list[str] = []
    hit = False
    for piece in _NEXT_URL.split(text.strip()):
        between = piece[-1] if piece[-1:] in (",", ";", "|") else ""      # what stood between this URL and the next
        one, found = _one_url(piece[: len(piece) - len(between)])
        shown.append(one + between)
        hit = hit or found
    return "".join(shown), hit


def _long_url(url: str, whatever_its_length: bool = False) -> tuple[str, bool] | None:
    """A URL of more than MAX_ARGUMENT characters: its scheme and host, then its length, as for an argument."""
    if len(url) <= MAX_ARGUMENT and not whatever_its_length:
        return None
    scheme, host = host_of(url)
    head = f"{scheme}://{host}/" if host else ""
    authority = url.partition("://")[2].split("/", 1)[0]
    return f"{head}<{len(url)} characters>", bool(SECRET_INSIDE.search(url)) or ":" in authority.rpartition("@")[0]


def scrub_url(url: str) -> str:
    """Drop the login, the query and the fragment, and any path segment that looks like a token."""
    if (long := _long_url(url)) is not None:
        return long[0]
    shown = _stricter(url, _v010_url(url), _urls(url)[0], lambda text: _urls(text)[0])
    return _stricter(url, _s030_url(url), shown, lambda text: _urls(text)[0])


def scrub_endpoint(url: str, budget: list[int] | None = None) -> tuple[str, bool]:
    """The URL of a server reached over HTTP, read as an argument is: `;api_key=...` and `/token=...` in its path
    go too. (shown, whether it carried a credential)

    `budget` is the one scrub_argv() takes. Past it, a URL comes back as its scheme, its host and its length."""
    if (long := _long_url(url)) is not None:
        return long
    if budget is not None:
        if len(url) > budget[0]:
            _count_unread(budget, 1)
            return _long_url(url, whatever_its_length=True)
        budget[0] -= len(url)
    shown, hit = scrub_arg(url)
    shown = _stricter(url, _v010_url(url), shown, lambda text: scrub_arg(text)[0])
    return _stricter(url, _s030_url(url), shown, lambda text: scrub_arg(text)[0]), hit or url_has_secret(url)


def _count_unread(budget: list[int], arguments: int) -> None:
    """A second number in a budget counts what was not read in full, so that a report can say so."""
    if len(budget) > 1:
        budget[1] += arguments


def url_has_secret(url: str) -> bool:
    """True when a URL carries a credential: a password or a token before the host, a key in the query, a known
    token shape anywhere."""
    if (long := _long_url(url)) is not None:
        return long[1]
    return _urls(url)[1]


def _too_long(text: str) -> tuple[str, bool] | None:
    if len(text) <= MAX_ARGUMENT:
        return None
    return f"<{len(text)} characters>", bool(SECRET_INSIDE.search(text))


def _scrub_pairs(text: str) -> tuple[str, bool]:
    """Hide the value of every `name: value` and `name=value` whose name says it is a credential."""
    hit = False

    def pair(m: re.Match) -> str:
        nonlocal hit
        quoted = m.group("q") is not None
        value = (m.group("quoted") if quoted else m.group("bare")) or ""
        sep = m.group("sep")
        # `name:value` with nothing after the colon and no quotes is also how an image and its tag, or a host
        # and its port, are written. It is a pair only with a space after the colon, or quotes on either side.
        if ":" in sep and not sep[-1].isspace() and not quoted and not m.group("open"):
            return m.group(0)
        if not _secret_name(m.group("name")):
            return m.group(0)                               # `tokenizer`
        # After a name in quotes, a value without quotes is JSON: what closes the object is not part of it.
        closing = _CLOSING.search(value) if m.group("open") and not quoted else None
        tail = closing.group(0) if closing and closing.start() > 0 and not re.search(r"[{\[(]", value) else ""
        value = value[: len(value) - len(tail)]
        shown, found = _in_secret_place(m.group("name"), value)
        if shown == value:
            return m.group(0)
        hit = hit or found
        quote = m.group("q") or ""
        return f"{m.group('open')}{m.group('name')}{m.group('open')}{sep}{quote}{REDACTED}{quote}{tail}"

    def quoted_pair(m: re.Match) -> str:
        nonlocal hit
        if not _dull_key_name(m.group("name")) or _NOT_A_SECRET_NAME.search(m.group("name")):
            return m.group(0)
        shown, found = _in_secret_place(m.group("name"), m.group("quoted"))
        if shown == m.group("quoted"):
            return m.group(0)
        hit = hit or found
        return f"{m.group('open')}{m.group('name')}{m.group('open')}{m.group('sep')}{m.group('q')}{REDACTED}{m.group('q')}"

    shown = _QUOTED_PAIR.sub(quoted_pair, _PAIR.sub(pair, text))
    if not _ESCAPED_QUOTE.search(text):
        return shown, hit
    # A quote with a backslash before it: read the values again to the quote that ends them. That reading is used
    # only where it shows nothing the first one hid and leaves no text against a closing quote, because a Windows
    # path ends in a backslash too (`"C:\dir\" x="y"`), and there the first quote after it does end the value.
    first, told, hit = shown, hit, False
    again = _QUOTED_PAIR_ESCAPED.sub(quoted_pair, _PAIR_ESCAPED.sub(pair, text))
    if _shows_more(first, again) or len(_GLUED.findall(again)) > len(_GLUED.findall(first)):
        return first, told
    return again, told or hit


def _scrub_schemes(text: str) -> tuple[str, bool]:
    """Hide what follows `Bearer` or `Basic`, anywhere in a string."""
    hit = False

    def scheme(m: re.Match) -> str:
        nonlocal hit
        if is_pointer(m.group(2)):
            return m.group(0)
        hit = hit or not INDIRECT.match(m.group(2))
        return f"{m.group(1)} {REDACTED}"

    return _AUTH_INSIDE.sub(scheme, text), hit


def _scrub_inside(text: str) -> tuple[str, bool]:
    """Take out what can be recognised inside a longer string: URLs, pairs under a secret-sounding name, known
    token shapes, and what follows `Bearer`."""
    hit = False

    def url(m: re.Match) -> str:
        nonlocal hit
        shown, found = _urls(m.group(0))
        hit = hit or found
        return shown

    def shape(m: re.Match) -> str:
        nonlocal hit
        hit = True
        return REDACTED

    def dsn(m: re.Match) -> str:
        nonlocal hit
        if is_pointer(m.group(2)) or m.group(2) == REDACTED:
            return m.group(0)
        # `admin@srv:${env:NAME}@tcp(...)`: what looks like a user and a password, `env:NAME}`, begins inside a
        # pointer. With the `${`, `{` or `$` before it, it is the pointer, and a pointer is shown whole. It is one
        # only when the password ends with it or its host follows it (`@tcp(`): `$env:NAME-x@tcp(` and
        # `$env:NAME@part@tcp(` are passwords that start like a pointer, and are hidden. After a host, what follows
        # up to the last `@` is a second address, and its password is hidden as a password is.
        before = m.string[max(0, m.start() - 2):m.start()]
        for head in (before, before[1:]):
            pointer = _POINTER_AT_START.match(head + m.group(0)[:-1])
            if head and pointer and pointer.end() > len(head):
                inside, rest = m.group(0)[:pointer.end() - len(head)], m.group(0)[pointer.end() - len(head):-1]
                if not rest:
                    return m.group(0)
                if _ANOTHER_ADDRESS.match(rest):
                    hit = hit or (len(rest) >= 3 and not INDIRECT.match(rest))
                    return f"{inside}{REDACTED}@"
        hit = hit or (len(m.group(2)) >= 3 and not INDIRECT.match(m.group(2)))
        return f"{m.group(1) or ''}:{REDACTED}@"

    text = _URL.sub(url, text)
    if "@" in text and "(" in text:                             # the pattern is slow on text with neither in it
        text = _DSN_USER.sub(dsn, _DSN.sub(dsn, text))
    text, in_pair = _scrub_pairs(text)
    text = SECRET_INSIDE.sub(shape, text)
    text, in_scheme = _scrub_schemes(text)
    return text, hit or in_pair or in_scheme


def _header_value(name: str, value: str) -> tuple[str, bool]:
    """The value of a header. Kept for a few headers that never carry a credential, and for a pointer."""
    if (long := _too_long(value)) is not None:
        return long
    if _PLAIN_HEADER.match(name):
        return _scrub_inside(value)
    quote, inner = _unquote(value.strip())
    inner = inner.strip()
    if not inner or inner == REDACTED or is_pointer(inner):
        return value, False
    bare = _SCHEME.sub("", inner).strip()
    named = bool(SECRET_NAME.search(name) or _SECRET_HEADER.search(name))
    shaped = bool(SECRET_VALUE.match(bare) or SECRET_INSIDE.search(inner) or TOKEN_LIKE.match(bare))
    told = (named or bool(_SCHEME.match(inner))) and len(bare) >= 8 and not INDIRECT.match(bare)
    return quote + REDACTED + quote, shaped or told


def scrub_header(text: str, depth: int = 1) -> tuple[str, bool]:
    """`Name: value` as given to `-H` or `--header`. The name is kept. The value is kept only for a few headers
    that never carry a credential, or when it points at a variable."""
    if (long := _too_long(text)) is not None:
        return long
    quote, inner = _unquote(text.strip())
    m = _HEADER.match(inner)
    if not m:
        return scrub_arg(text, depth, header=False)
    name, value = m.group(1), m.group(2).strip()
    named = bool(SECRET_NAME.search(name) or _SECRET_HEADER.search(name))
    if not named and (value.startswith("//") or _NUMBER.match(value)):
        # `tcp://host` or `host:8080` after some other program's -H. Read as an argument, which must not hand it
        # back here: `API_KEY: 12` went round between the two until Python gave up.
        return scrub_arg(text, depth, header=False)
    shown, hit = _header_value(name, value)
    return f"{quote}{name}: {shown}{quote}", hit


def _user_pair(text: str) -> tuple[str, bool] | None:
    """`user:password` as given to `-u`. None when the text is something else: a path, a URL, `1000:1000`."""
    quote, inner = _unquote(text)
    if inner.endswith(":") and ":" not in inner[:-1] and (SECRET_VALUE.match(inner) or TOKEN_LIKE.match(inner[:-1])):
        return quote + REDACTED + ":" + quote, True          # a token as the user, with no password
    m = _USER_PAIR.match(inner)
    if not m or "://" in inner or _DRIVE.match(inner) or inner.startswith("\\") or m.group(2).startswith("//"):
        return None
    if _NUMBER.match(m.group(2)) and (not m.group(1) or _NUMBER.match(m.group(1))):
        return None                                     # `1000:1000`, `:1000`: a user and a group by number
    user, password = m.groups()
    if is_pointer(password):
        return text, False
    token_as_user = bool(SECRET_VALUE.match(user) or TOKEN_LIKE.match(user))
    # Hidden in any case. `--user` is a user and a group to some programs (`node:node`, `alice:wonderland-group`)
    # and a user and a password to others. A group is a name, so the second part is reported only when it passes
    # the usual test and has a digit in it.
    reported = token_as_user or (_credential(password) and any(ch.isdigit() for ch in password))
    return f"{quote}{REDACTED if token_as_user else user}:{REDACTED}{quote}", reported


def scrub_arg(text: str, depth: int = 0, script: bool = False, header: bool = True) -> tuple[str, bool]:
    """One argument of a command line. `depth` is above zero inside a shell string, where quotes are syntax.
    `script` says the argument is itself a command line: the program of an entry, or what follows `sh -c`.
    `header` is False when scrub_header() hands the text over, so that it is not handed back."""
    if (long := _too_long(text)) is not None:
        return long
    quote, inner = _unquote(text) if depth else ("", text)
    s = inner.strip()
    if not s:
        return text, False
    if SECRET_VALUE.match(s):
        return quote + REDACTED + quote, True
    if _PLAIN_WORD.match(s):
        return text, False
    if TOKEN_LIKE.match(s):
        return quote + REDACTED + quote, False                  # hidden as a likely token; a long hash is one too
    name, eq, value = inner.partition("=")
    if eq and _FLAG_NAME.match(name):                           # --flag=value
        if _HEADER_FLAG.match(name):
            shown, hit = scrub_header(value, depth + 1) if depth < 3 else _scrub_inside(value)
        elif _USER_FLAG.match(name) and (pair := _user_pair(value)) is not None:
            shown, hit = pair
        elif _secret_flag(name):
            shown, hit = _in_secret_place(name, value)
        elif depth < 3:
            shown, hit = scrub_arg(value, depth + 1)
        else:
            shown, hit = _scrub_inside(value)
        return f"{quote}{name}={shown}{quote}", hit
    colon = _COLON_FLAG.match(inner) if not eq else None
    if (colon and _secret_flag(_with_a_dash(colon.group(1))) and not colon.group(2).startswith("//")
            and not _folder_and_path(colon.group(1), colon.group(2))):
        shown, hit = _in_secret_place(_with_a_dash(colon.group(1)), colon.group(2))   # `--token:VALUE`, `/pw:VALUE`
        if _with_a_dash(colon.group(1)) != colon.group(1):
            # `/pw:VALUE`, read by its name only now: reported for all it was reported for when read as text.
            hit = hit or (scrub_text(inner, depth + 1) if depth < 3 and _SPACE.search(inner) else _scrub_inside(inner))[1]
        return f"{quote}{colon.group(1)}:{shown}{quote}", hit
    if s.startswith("-u") and not s.startswith("--") and len(s) > 2 and (pair := _user_pair(s[2:])) is not None:
        return f"{quote}-u{pair[0]}{quote}", pair[1]            # -uuser:password
    bare_header = _BARE_HEADER.match(s) if header else None
    if bare_header and (SECRET_NAME.search(bare_header.group(1)) or _SECRET_HEADER.search(bare_header.group(1))):
        # `Authorization: Bearer ...` with no -H before it. Every call between the two functions goes one level
        # deeper, so no input can send them round for ever.
        shown, hit = scrub_header(s, depth + 1) if depth < 3 else _scrub_inside(s)
        return quote + shown + quote, hit
    one_word = not _SPACE.search(inner)
    if (eq and SECRET_NAME.search(name) and not _NOT_A_SECRET_NAME.search(name) and (one_word or not script)
            and "://" not in name):
        # NAME=value, and anything else with a secret-sounding word before the `=`. The value runs to the end
        # of the argument, spaces included, unless the argument is a command line of its own. A URL with such a
        # word in its query is not one: it is read as a URL below, which drops the whole query.
        shown, hit = _in_secret_place(name, value)
        if _NOT_A_NAME.search(name):
            # Text with such a word in it, and not a name. It is shown, so it is read as an argument of its own:
            # in `{"token": "abc="}`, `Bearer abc=` and `--token:abc=` the `=` is part of the credential.
            # The value may have text after it (`x password='abc' y`), so it is reported for what a pair in it is too.
            hit = hit or _scrub_inside(inner)[1]
            name, inside = scrub_arg(name, depth + 1, header=header) if depth < 3 else _scrub_inside(name)
            hit = hit or inside
        return f"{quote}{name}={shown}{quote}", hit
    if "://" in inner and not script:
        # A URL, or several in a row. Read as a whole, so that a query with a space in it goes as a whole.
        cut, in_url = _urls(inner)
        shown, hit = (scrub_text(cut, depth + 1) if depth < 3 and _SPACE.search(cut) else _scrub_inside(cut))
        return quote + shown + quote, hit or in_url or _scrub_inside(inner)[1]
    if depth < 3 and _SPACE.search(inner):
        # Several words in one argument: a script for `sh -c`, or a whole command line in one string.
        shown, hit = scrub_text(inner, depth + 1)
        variable = name.removeprefix("$env:")
        if (eq and not script and _ENV_NAME.match(variable) and _secret_name(variable)
                and not is_pointer(_unquote(value.strip())[1])):
            # NAME=value under one of the other names (`PASSPHRASE`, `MYSQL_PWD`, `OPENAI_KEY`): the value runs to
            # the end of the argument too. It is reported for all that a word of it was reported for.
            hidden, told = _in_secret_place(name, value)
            return f"{quote}{name}={hidden}{quote}", hit or told
        return quote + shown + quote, hit
    if eq and _ENV_NAME.match(name.removeprefix("$env:")):      # NAME=value, and PowerShell's $env:NAME=value
        if _secret_name(name.removeprefix("$env:")):
            shown, hit = _in_secret_place(name, value)
        elif depth < 3:
            shown, hit = scrub_arg(value, depth + 1)
        else:
            shown, hit = _scrub_inside(value)
        return f"{quote}{name}={shown}{quote}", hit
    shown, hit = _scrub_inside(inner)
    if (eq and _SLASH_FLAG.match(name) and _secret_name(_with_a_dash(name)) and not _folder_and_path(name, value)):
        hidden, told = _in_secret_place(_with_a_dash(name), value)     # `/key=VALUE`, `/pw=VALUE`
        return f"{quote}{name}={hidden}{quote}", hit or told
    colon = _COLON_FLAG.match(inner) if eq else None
    if (colon and _secret_flag(_with_a_dash(colon.group(1))) and not _NOT_A_SECRET_NAME.search(colon.group(1))
            and not colon.group(2).startswith("//") and not _folder_and_path(colon.group(1), colon.group(2))):
        # `--key:VALUE` with an `=` in the value, under a name the rule for `NAME=value` above does not know.
        hidden, told = _in_secret_place(_with_a_dash(colon.group(1)), colon.group(2))
        return f"{quote}{colon.group(1)}:{hidden}{quote}", hit or told
    return quote + shown + quote, hit


# -- the floor ------------------------------------------------------------------------------------------------------
#
# The rules of the first release (0.1.0), kept word for word and on their own, so that a change to the patterns
# above cannot move them. For every argument of a command line, and for a URL, the scrubber works out what these
# rules would have shown next to its own answer, and the stricter of the two is shown. So nothing the first release
# hid comes back. There are two exceptions. One is an argument that is, as a whole, one of the pointers above. The
# other is an argument the old rules hid only because it came after a secret-sounding flag, where _not_a_value()
# says it is not that flag's value: `free` holds the positions of those, and at them the old rules read the
# argument as if no flag stood before it.

_V010_SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|BEARER|COOKIE|AUTHORIZATION)",
    re.IGNORECASE)
_V010_NOT_SECRET = re.compile(r"(max|min|num|count|limit|budget|usage|input|output|cache|thinking|reasoning)[_-]?tokens?$"
                              r"|token[_-]?(limit|count|budget|usage|type)s?$|_env$|envvar$|env[_-]?(key|var)$"
                              r"|api[_-]?key[_-]?(helper|env|name|source|command)$|tokenizer", re.IGNORECASE)
_V010_SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
_V010_INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{(env|file):[^}]+\}$|^env:[A-Za-z_]\w*$"
                            r"|^<[^>]*>$|^(your|my)[-_ ]|^x{4,}$|^\*+$|^(changeme|todo|none|null)$", re.IGNORECASE)
_V010_TOKEN_LIKE = re.compile(r"^(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}$")


def _v010_inline_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or _V010_INDIRECT.match(v):
        return False
    if _V010_SECRET_VALUE.match(v):
        return True
    return bool(_V010_SECRET_NAME.search(key) and not _V010_NOT_SECRET.search(key) and len(v) >= 12 and " " not in v
                and not v.startswith(("http://", "https://", "/", "~", "./")))


def _v010_url(url: str) -> str:
    url = re.sub(r"//[^/@\s]+@", "//", url.strip())
    url = url.split("?", 1)[0].split("#", 1)[0]
    head, sep, path = url.partition("://")
    if not sep:
        return url
    parts = path.split("/")
    return head + sep + "/".join([parts[0]] + [REDACTED if _V010_TOKEN_LIKE.match(x) else x for x in parts[1:]])


def _v010_argv(parts: list[str], free: frozenset[int] = frozenset()) -> list[str]:
    out: list[str] = []
    hide = False
    for k, p in enumerate(parts):
        hidden, hide = hide and k not in free, False
        if hidden:
            out.append(REDACTED)
        elif _V010_SECRET_VALUE.match(p) or _V010_TOKEN_LIKE.match(p):
            out.append(REDACTED)
        elif "=" in p and _v010_inline_secret(*p.split("=", 1)):
            out.append(p.split("=", 1)[0] + "=" + REDACTED)
        elif "://" in p:
            out.append(_v010_url(p))
        else:
            out.append(p)
            hide = p.startswith("-") and bool(_V010_SECRET_NAME.search(p))
    return out


# shrapnel 0.3.0's rules, as word for word as muster 0.1.0's above. muster showed shrapnel's target for the agents
# shrapnel reads, so for them shrapnel's hiding was the floor; it is applied to every agent.
_S030_SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE)", re.IGNORECASE)
_S030_SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
_S030_INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{env:[^}]+\}$")


def _s030_inline_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or _S030_INDIRECT.match(v):
        return False
    if _S030_SECRET_VALUE.match(v):
        return True
    return bool(_S030_SECRET_NAME.search(key) and len(v) >= 12 and " " not in v)


def _s030_argv(parts: list[str], free: frozenset[int] = frozenset()) -> list[str]:
    out: list[str] = []
    hide = False
    for k, a in enumerate(parts):
        hidden, hide = hide and k not in free, False
        if hidden:
            out.append(REDACTED)
            continue
        if "=" in a:
            k, _, v = a.partition("=")
            if _s030_inline_secret(k, v):
                out.append(f"{k}={REDACTED}")
                continue
        if _S030_SECRET_VALUE.match(a):
            out.append(REDACTED)
            continue
        if a.startswith("-") and _S030_SECRET_NAME.search(a):
            hide = True
        out.append(a)
    return out


def _s030_url(url: str) -> str:
    return re.sub(r"//[^/@]+@", "//" + REDACTED + "@", url).split("?", 1)[0]


# Runs of letters and digits of any script, and each mark on its own. `_` is left out of both.
_RUN = re.compile(r"[^\W_]+|[^\w\s]")
_MARK = re.compile(re.escape(REDACTED) + r"|<\d+ characters>")


def _shows_more(old: str, new: str) -> bool:
    """True when `new` shows a run of letters or digits more often than `old` does."""
    seen: dict[str, int] = {}
    for run in _RUN.findall(_MARK.sub(" ", old)):
        seen[run] = seen.get(run, 0) + 1
    for run in _RUN.findall(_MARK.sub(" ", new)):
        if seen.get(run, 0) == 0:
            return True
        seen[run] -= 1
    return False


def _a_pointer_as_a_whole(part: str) -> bool:
    """The argument, or its value after `=`, is one of the pointers above and nothing else."""
    value = part.partition("=")[2] if "=" in part else part
    return is_pointer(_unquote(part.strip())[1]) or bool(value) and is_pointer(_unquote(value.strip())[1])


def _stricter(part: str, old: str, new: str, again) -> str:
    """The new answer, unless it shows something the first release kept out. Then the first release's answer with
    this scrubber run over it as well, if that shows nothing the new answer hid; else nothing at all."""
    if old == part or new == old or not _shows_more(old, new):
        return new          # the first release showed it all, or shows no less: nothing it hid is in the new answer
    candidate = again(old)
    return candidate if not _shows_more(old, candidate) and not _shows_more(new, candidate) else REDACTED


def _no_less_than_v010(part: str, old: str, new: str, depth: int) -> str:
    if new == part and _a_pointer_as_a_whole(part):
        return new
    return _stricter(part, old, new, lambda text: scrub_arg(text, depth)[0])


SHOWN_PARTS = 12           # the arguments a report shows of one entry


def scrub_argv(parts: list[str], depth: int = 0, budget: list[int] | None = None) -> tuple[list[str], list[int]]:
    """A command line with credentials taken out, and the positions they were taken from.

    `budget` is how many characters of command lines are still to be read in full, shared by the entries of one
    agent. Past it, an argument is only searched for known token shapes, and comes back as its length. Reading in
    full costs more for some shapes of text than for others, and a config file can hold thousands of entries.
    A second number in it, when there is one, is raised by how many arguments were not read in full.
    """
    full = len(parts)
    if budget is not None and depth == 0:
        used = 0
        for k, part in enumerate(parts):
            cost = min(len(part), MAX_ARGUMENT + 1)
            if used + cost > budget[0]:
                full = k
                break
            used += cost
        budget[0] = max(0, budget[0] - used)
        _count_unread(budget, len(parts) - full)
    out, hits = _scrub_argv(parts[:full], depth)
    if depth == 0:          # inside a script the first release showed everything, so there is no floor to hold
        read = parts[:full]
        free = frozenset(k for k in range(1, len(read)) if _not_a_value(read[k - 1], read[k]))
        out = [_no_less_than_v010(part, old, new, depth) for part, old, new in zip(read, _v010_argv(read, free), out)]
        out = [_no_less_than_v010(part, old, new, depth) for part, old, new in zip(read, _s030_argv(read, free), out)]
    for k in range(full, len(parts)):
        out.append(f"<{len(parts[k])} characters>")
        if SECRET_INSIDE.search(parts[k]):
            hits.append(k)
    return out, hits


def _scrub_argv(parts: list[str], depth: int) -> tuple[list[str], list[int]]:
    out: list[str] = []
    hits: list[int] = []
    expect: tuple[str, str] | None = None       # what the argument before this one says this one is
    mysql = False                               # a mysql program came before: `-pPASSWORD` is its password
    for i, part in enumerate(parts):
        if (long := _too_long(part)) is not None:
            out.append(long[0])
            if long[1]:
                hits.append(i)
            expect = None
            continue
        inner = _unquote(part)[1] if depth else part
        mysql = mysql or re.sub(r"\.exe$", "", re.split(r"[\\/]", inner)[-1].lower()) in _MYSQL
        after_script_flag = i > 0 and bool(_SCRIPT_FLAG.match(parts[i - 1].strip("\"'")))
        waiting, expect = expect, None
        if waiting is not None and waiting[0] == "secret" and _BARE_FLAG.match(inner):
            waiting = None      # `--token --verbose`: a flag where the value should be, so `--token` is a switch here
        if waiting is not None and waiting[0] == "secret" and _folder_and_path(waiting[1], inner):
            waiting = None      # `cp /creds /backup`: a folder named after a common word, then a path
        if waiting is not None and (waiting[0] == "secret" or not _FLAG.match(inner)):
            kind, flag = waiting
            if kind == "secret":
                shown, hit = _in_secret_place(_with_a_dash(flag), part, strict=depth == 0)
                if _with_a_dash(flag) != flag:
                    hit = hit or scrub_arg(part, depth)[1]      # `/key VALUE`: reported for all it was reported for alone
                if inner.startswith("-"):
                    # A word with a dash in front that is not plainly a flag: `-Q`, `--x9`. It may be the value,
                    # or a flag whose own value comes next. It is hidden, and so is the word after it.
                    expect = ("secret", flag)
            elif kind == "header" and flag.startswith("--") and _HEADER_NAME.match(inner):
                shown, hit = scrub_arg(part, depth)             # `--headers Name value`: the value comes next
                expect = ("header value", inner)                # (a token where the name should be is no name)
            elif kind == "header":
                shown, hit = scrub_header(part, depth + 1)
            elif kind == "header value":
                shown, hit = _header_value(flag, part)
            elif (pair := _user_pair(part)) is not None:        # after -u
                shown, hit = pair
            else:
                shown, hit = scrub_arg(part, depth)
        elif mysql and inner.startswith("-p") and not inner.startswith("--") and len(inner) > 2:
            shown, hit = "-p" + REDACTED, _credential(inner[2:])    # mysql takes its password glued to -p
        else:
            shown, hit = scrub_arg(part, depth, script=(i == 0 or after_script_flag))
            if _FLAG_NAME.match(inner):
                if _HEADER_FLAG.match(inner):
                    expect = ("header", inner)
                elif _USER_FLAG.match(inner):
                    expect = ("user", inner)
                elif _secret_flag(inner) and not _takes_no_value(inner):
                    expect = ("secret", inner)
            elif i == 0 and _SPACE.search(inner) and (tail := inner.split()) and _FLAG_NAME.match(last := tail[-1]):
                # `"command": "srv --token"` with the value in `args`.
                if _HEADER_FLAG.match(last):
                    expect = ("header", last)
                elif _USER_FLAG.match(last):
                    expect = ("user", last)
                elif _secret_flag(last) and not _takes_no_value(last):
                    expect = ("secret", last)
            elif i > 0 and _SLASH_FLAG.match(inner) and _secret_flag(_with_a_dash(inner)):
                expect = ("secret", inner)                      # `/token VALUE`, `/key VALUE`, a Windows program's flag
            elif inner.startswith("-") and i > 0:
                # Other spellings of a flag that takes the next argument: `---token`, `--auth.token`,
                # `--2fa-token`, `"--token "`, and `--api-key=` or `--token:` with nothing after the sign.
                m = _FLAG_AND_SIGN.match(inner)
                name, rest = (m.group(1), m.group(2)) if m else (inner, "")
                if _secret_flag(name.strip()) and not rest.strip():
                    expect = ("secret", name.strip())
        out.append(shown)
        if hit:
            hits.append(i)
    return out, hits


def scrub_text(text: str, depth: int = 1) -> tuple[str, bool]:
    """A whole command line in one string, such as the script given to `sh -c`."""
    if (long := _too_long(text)) is not None:
        return long
    text = _LINE_GOES_ON.sub(" ", text)                         # a line that goes on after a backslash
    text = _one_quoting(text)
    # Pairs and `Bearer VALUE` first, over the whole string: a quoted value with a space in it, or a value and
    # its scheme, would not survive being cut into words.
    text, in_pair = _scrub_pairs(text)
    text, in_scheme = _scrub_schemes(text)
    pieces = _WORDS.findall(text)
    words = [k for k, piece in enumerate(pieces) if not piece.isspace()]
    shown, hits = scrub_argv([pieces[k] for k in words], depth)
    for k, word in zip(words, shown):
        pieces[k] = word
    return "".join(pieces), bool(hits) or in_pair or in_scheme


def _one_quoting(text: str) -> str:
    """Rewrite each word that is quoted in pieces, as shlex.quote writes `'a'"'"'b'`, with one pair of quotes around
    the word as the shell reads it, where that can be done without escapes. The rules after this one read a quoted
    string as a whole, and pieces would let the inner value slip past them."""
    if "'\"'\"'" not in text and "'\\''" not in text:
        return text                                     # only the two idioms a shell quoting tool writes
    pieces = _WORDS.findall(text)
    for k, piece in enumerate(pieces):
        if "'\"'\"'" not in piece and "'\\''" not in piece:
            continue                                    # JSON and other text keep their quotes as they are
        plain = _shell_unquote(piece)
        if plain == _unquote(piece)[1]:
            continue                                    # quoted once, or not at all: nothing to join
        if "'" not in plain:
            pieces[k] = "'" + plain + "'"
        elif not any(ch in plain for ch in '"$`\\'):
            pieces[k] = '"' + plain + '"'
    return "".join(pieces)


def _shell_unquote(word: str) -> str:
    """A word as a POSIX shell reads it: quotes taken away, backslash escapes undone."""
    out: list[str] = []
    i, n = 0, len(word)
    while i < n:
        ch = word[i]
        if ch == "'":
            end = word.find("'", i + 1)
            end = n if end == -1 else end
            out.append(word[i + 1:end])
            i = end + 1
        elif ch == '"':
            i += 1
            while i < n and word[i] != '"':
                if word[i] == "\\" and i + 1 < n and word[i + 1] in '"\\$`':
                    i += 1
                out.append(word[i])
                i += 1
            i += 1
        elif ch == "\\" and i + 1 < n:
            out.append(word[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


# -- what MU001 reports ------------------------------------------------------------------------------------------
#
# `looks_like_inline_secret` above also decides what is kept out of a command line, so it stays as wide as it is.
# What is worth a finding is narrower, and is decided here. Nothing in this section is used to show a value.

# A key that says something about a credential and does not hold one: tokenExpiry, claudeCodeFirstTokenDate,
# password_command, cookieFile. `header` is not in the list: COOKIE_HEADER may well hold the cookie.
_ABOUT_A_SECRET = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|bearer|cookie"
    r"|authorization)[_-]?(date|time|at|expiry|expires|expires[_-]?(at|in)|expiration|ttl|url|uri|endpoint|file"
    r"|path|dir|name|type|source|store|provider|helper|command|cmd|prefix|policy|prompt|hint|length|format|scopes?"
    r"|enabled|required|count|limit|var|env)$", re.IGNORECASE)
# A value that points at a credential kept somewhere else: a variable, an input the editor asks for, a secret
# manager. These are how a config avoids holding the credential. `${NAME:-default}` is not in the list when it
# has a default, because the default is then the credential.
_REFERENCE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::-)?\}"                # ${NAME}
    r"|\$\{(?:env|input|file):[A-Za-z0-9_.\-/\\~]+\}"         # ${env:NAME}, ${input:id}, ${file:path}
    r"|\{(?:env|file):[A-Za-z0-9_.\-/\\~]+\}"                 # {env:NAME}, {file:path}
    r"|%[A-Z_][A-Z0-9_]*%"                                    # %NAME%, as cmd.exe writes a variable
    r"|\$env:[A-Za-z_][A-Za-z0-9_]*"                          # $env:NAME, as PowerShell writes one
    r"|\$?\{\{ ?[A-Za-z_][A-Za-z0-9_.]* ?\}\}"                # {{ name }}, ${{ secrets.NAME }}
    r"|(?:op|vault)://[A-Za-z0-9_.\-/@#%+]+"                  # a secret manager reference
    r")$")
# A value that is a time, whatever the key is called.
_A_DATE = re.compile(r"^\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?$")
# A value that is a place on disk, whatever the key is called. Unix paths and web addresses were left out before.
# A password may start with `../` or `C:\` too, so the start alone does not make a path: the value must be made
# of what file names are made of, and either end in a file extension or sit in a folder every Windows has. In
# doubt it is reported.
_PATH_START = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|\.\.[\\/]|\.\\)")
_PATH_REST = re.compile(r"^[\w .()\-]+(?:[\\/][\w .()\-]+)*[\\/]?$")
_FILE_EXTENSION = re.compile(r"[\w)\-]\.[A-Za-z][A-Za-z0-9]{0,4}$")
_WINDOWS_FOLDER = re.compile(r"^[A-Za-z]:[\\/](?:Users|Program Files(?: \(x86\))?|ProgramData|Windows)(?:[\\/]|$)",
                             re.IGNORECASE)
# A key that says where a credential is fetched from. Its value is an address, or the key was misread.
_ADDRESS_KEY = re.compile(r"(url|uri|endpoint)$", re.IGNORECASE)
_ADDRESS = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]{0,30}://(.+)$", re.DOTALL)


def _is_a_path(value: str) -> bool:
    """True when a value plainly names a file or a folder, and so is not a credential itself."""
    start = _PATH_START.match(value)
    if not start or not _PATH_REST.match(value[start.end():]):
        return False
    return bool(_FILE_EXTENSION.search(value.rstrip("\\/")) or _WINDOWS_FOLDER.match(value))


def _address_holds_a_credential(value: str) -> bool:
    """True when an address carries a credential: `postgres://admin:PASSWORD@db/x`, a key in its query, or
    something that is not a pointer where the user's name goes."""
    address = _ADDRESS.match(value)
    if not address:
        return False
    if url_has_secret(value):
        return True
    login = _userinfo(address.group(1))
    return bool(login and ":" not in login[0] and len(login[0]) >= 12 and not is_pointer(login[0]))


def is_plain_credential(key: str, value: object) -> bool:
    """True when a config entry is a credential in plain text that MU001 should report.

    It is never wider than `looks_like_inline_secret`. A value with a known token shape in it is reported under
    any key, and so is an address with a credential in it.
    """
    if not looks_like_inline_secret(key, value):
        return False
    v = str(value).strip()
    if SECRET_VALUE.match(v) or SECRET_INSIDE.search(v) or _address_holds_a_credential(v):
        return True
    if _REFERENCE.match(v) or _A_DATE.match(v) or _is_a_path(v):
        return False
    if _ADDRESS_KEY.search(key) and not _ADDRESS.match(v):
        return True                 # `token_url` with no address under it: the name does not excuse the value
    return not _ABOUT_A_SECRET.search(key)


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings alone."""
    out: list[str] = []
    i, n, in_string = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _yaml_scalar(raw: str) -> object:
    v = raw.strip()
    if not v or v in ("|", ">", "|-", ">-", "~", "null"):
        return None
    if v[0] in "\"'":
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else v[1:]
    v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
    if v in ("true", "True"):
        return True
    if v in ("false", "False"):
        return False
    if v.startswith(("[", "{")):
        return None
    return v


def read_yaml(text: str) -> dict:
    """A small reader for the YAML agents write: nested mappings of scalars, and lists of mappings.

    It is not a YAML parser. Flow style, anchors, multi-line strings and multi-document files are skipped.
    """
    root: dict = {}
    stack: list[tuple[int, dict, bool]] = [(-1, root, False)]   # (indent, mapping, is a list entry)
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith(("#", "---", "...")):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        item = body.startswith("- ")
        if item:
            body = body[2:].strip()
        m = re.match(r"^([A-Za-z0-9_.\-/@]+|\"[^\"]+\"|'[^']+')\s*:(\s+.*|)$", body)
        if not m:
            continue
        key = m.group(1).strip("\"'")
        if item:
            # Close deeper levels and the previous entry of this list, but not the key that owns the list.
            while len(stack) > 1 and (stack[-1][0] > indent or (stack[-1][0] == indent and stack[-1][2])):
                stack.pop()
            owner = stack[-1][1]
            entry: dict = {}
            owner[f"[{sum(1 for k in owner if k.startswith('['))}]"] = entry
            stack.append((indent, entry, True))
            indent += 2
            parent = entry
        else:
            while len(stack) > 1 and stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1]
        value = _yaml_scalar(m.group(2))
        if value is None and not m.group(2).strip():
            child: dict = {}
            parent[key] = child
            stack.append((indent, child, False))
        else:
            parent[key] = value
    return root


def read_config(path: Path) -> dict | None:
    """Parse a config file by its suffix. None when it is missing, too large or unreadable."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            data = tomllib.loads(text)
        elif suffix in (".yaml", ".yml"):
            data = read_yaml(text)
        else:
            try:
                data = json.loads(text)
            except ValueError:
                data = json.loads(strip_jsonc(text))
    except (ValueError, tomllib.TOMLDecodeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def walk(data: object, path: tuple[str, ...] = (), depth: int = 0) -> Iterator[tuple[tuple[str, ...], object]]:
    """Every scalar in a parsed config, with the key path that leads to it."""
    if depth > 12:
        return
    if isinstance(data, dict):
        for key, value in data.items():
            yield from walk(value, path + (str(key),), depth + 1)
    elif isinstance(data, list):
        for i, value in enumerate(data[:200]):
            yield from walk(value, path + (f"[{i}]",), depth + 1)
    else:
        yield path, data


def host_of(url: str) -> tuple[str, str]:
    """(scheme, host) of a URL, without userinfo, port, path or query."""
    m = re.match(r"^\s*(https?)://([^/?#\s]+)", url, re.IGNORECASE)
    if not m:
        return "", ""
    host = m.group(2).rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[: host.find("]") + 1]
    else:
        host = host.split(":", 1)[0]
    return m.group(1).lower(), host.lower()


def is_local_host(host: str) -> bool:
    return (host in ("localhost", "127.0.0.1", "[::1]", "0.0.0.0", "host.docker.internal")
            or host.endswith((".local", ".localhost", ".internal")) or host.startswith(("127.", "10.", "192.168."))
            or bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", host)))


def dotted(path: tuple[str, ...]) -> str:
    return ".".join(path).replace(".[", "[")
