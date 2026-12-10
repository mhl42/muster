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

SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|BEARER|COOKIE|AUTHORIZATION)",
    re.IGNORECASE,
)
# Key names that match the pattern above and never hold a secret.
_NOT_SECRET = re.compile(r"(max|min|num|count|limit|budget|usage|input|output|cache|thinking|reasoning)[_-]?tokens?$"
                         r"|token[_-]?(limit|count|budget|usage|type)s?$|_env$|envvar$|env[_-]?(key|var)$"
                         r"|api[_-]?key[_-]?(helper|env|name|source|command)$|tokenizer", re.IGNORECASE)
SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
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
    if SECRET_VALUE.match(v):
        return True
    return bool(SECRET_NAME.search(key) and not _NOT_SECRET.search(key) and len(v) >= 12 and " " not in v
                and not v.startswith(("http://", "https://", "/", "~", "./")))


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
