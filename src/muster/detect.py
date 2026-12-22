"""Turn a registry entry into facts about this machine.

Everything here reads file names, key names, file modes and timestamps. Credential files are parsed in
memory for their key names and expiry times; the values are never kept, printed or sent.
"""

from __future__ import annotations

import os
import plistlib
import re
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .context import Context
from .model import (CRED_EXPIRED, CRED_NONE, CRED_PRESENT, CRED_UNKNOWN, Credential, Evidence, McpServer, Provider,
                    Sessions)
from .parse import (BASE_URL_KEY, EXPIRY_KEY, MAX_BYTES, MCP_KEYS, REFRESH_KEY, dotted, host_of, is_local_host,
                    is_plain_credential, looks_like_inline_secret, read_config, scrub_argv, scrub_endpoint, walk,
                    SHOWN_PARTS)
from .registry import EXTENSION_DIRS, PROVIDER_ENV, PROVIDER_HOSTS, PROVIDER_IDS, Harness

_VERSION = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?(?:[-+.][0-9A-Za-z.]+)?)$")
_VERSION_IN_TEXT = re.compile(r"(?<![\w.])v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?)(?![\w])")
_SESSION_CAP = 5000


# -- installed and version ---------------------------------------------------------------------------------------

def _package_json(real: Path, want: str, names: frozenset[str] = frozenset(), command: str = "",
                  ) -> tuple[str, str] | None:
    """(name, version) from the package a program belongs to.

    `want` is the npm package it must be. Without one, the package has to own the program: it is named after
    it (`names`), or its `bin` table has the command (`@kilocode/cli` installs `kilo`). A package.json that
    merely sits in a folder above the program, such as one in the home folder, does not lend it a version.
    """
    for parent in list(real.parents)[:7]:
        candidate = parent / "package.json"
        if candidate.is_file():
            data = read_config(candidate)     # None for a file that is too large, not JSON, or not an object
            if data is None:
                continue
            name, version = data.get("name"), data.get("version")
            if not (isinstance(name, str) and isinstance(version, str)):
                continue
            if want:
                owns = name == want
            else:
                bins = data.get("bin")
                owns = _plain(name) in names or (isinstance(bins, dict) and bool(command) and command in bins)
            if owns:
                return name, version
    return None


def _plain(name: str) -> str:
    """A package or program name without its scope, case and punctuation: `@Scope/My-App` is `myapp`."""
    return re.sub(r"[^a-z0-9]", "", name.rsplit("/", 1)[-1].lower())


# The path an npm shim starts, as npm and pnpm write it: "%dp0%\node_modules\@openai\codex\bin\codex.js" in
# a .cmd file, "$basedir/node_modules/@openai/codex/bin/codex.js" in a shell script.
_SHIM = re.compile(r"""(?:%~?dp0%?|\$\{?basedir\}?)[\\/]+([^"'\s%$]*node_modules[\\/][^"'\s%$]+)""")
_SHIM_BYTES = 16_000


def _shim_target(script: Path) -> Path | None:
    """The file a small launcher script starts.

    On Windows npm cannot rely on symlinks, so `codex` on PATH is `codex.cmd`, a few lines that start a file
    under the `node_modules` folder beside it. pnpm writes the same kind of launcher on every system.
    """
    try:
        if script.stat().st_size > _SHIM_BYTES:
            return None
        text = script.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = _SHIM.search(text)
    if not m:
        return None
    inside = m.group(1).replace("\\", "/")
    if ".." in inside.split("/"):
        return None         # a launcher starts what is beside it; `..` would lend it a package from anywhere
    target = script.parent / inside
    return target if target.is_file() else None


def _versions_folder(folder: Path, program: Path) -> tuple[str, str]:
    """(version, where it was read) from a folder whose entries are named by version.

    Claude Code's own installer keeps each version as `versions/2.1.50`. On macOS and Linux the program on PATH
    is a link to one of them, and the path says which. On Windows it is a copy. The entry of the same size as
    the copy is the one in use; when no single entry matches, the newest is named, and the report says so.
    """
    try:
        entries = [p for p in folder.iterdir() if _VERSION.match(p.name)]
    except OSError:
        return "", ""
    if not entries:
        return "", ""
    try:
        size = program.stat().st_size
        same = [p for p in entries if p.is_file() and p.stat().st_size == size]
    except OSError:
        same = []
    if len(same) == 1:
        return _VERSION.match(same[0].name).group(1), "versions folder"
    newest = max(entries, key=lambda p: _key(p.name))
    return _VERSION.match(newest.name).group(1), "versions folder, newest entry"


def _dist_info(real: Path, dist: str) -> str:
    """Version of a Python distribution installed beside this script."""
    stem = re.sub(r"[-_.]+", "_", dist).lower()
    for base in (real.parent.parent, real.parent.parent.parent):
        for sp in list(base.glob("lib/python*/site-packages")) + [base / "Lib" / "site-packages"]:
            if sp.is_dir():
                for info in sp.glob("*.dist-info"):
                    name, _, version = info.name[: -len(".dist-info")].rpartition("-")
                    if name.lower().replace("-", "_").replace(".", "_") == stem and version:
                        return version
    return ""


def _plist_version(plist: Path) -> str:
    """The version an application bundle states, or nothing when its Info.plist is not what it should be."""
    try:
        if plist.stat().st_size > MAX_BYTES:
            return ""
        with plist.open("rb") as f:
            data = plistlib.load(f)
    except Exception:  # noqa: BLE001 - plistlib raises a dozen kinds of error on a malformed file
        return ""
    version = data.get("CFBundleShortVersionString") if isinstance(data, dict) else None
    return version.strip()[:40] if isinstance(version, str) else ""


def _path_version(real: Path) -> str:
    for part in reversed(real.parts[:-1] + (real.name,)):
        if (m := _VERSION.match(part)):
            return m.group(1)
    return ""


def _newer(a: str, b: str) -> bool:
    return _key(a) > _key(b)


def _key(version: str) -> tuple:
    core, _, pre = version.lstrip("v").partition("-")
    nums = tuple(int(x) for x in re.findall(r"\d+", core.split("+")[0])[:4])
    return nums + (0,) * (4 - len(nums)), pre == "", pre


def find_install(ctx: Context, h: Harness, run_version: bool = False) -> tuple[list[Evidence], str, str]:
    """(evidence, version, where the version was read)."""
    evidence: list[Evidence] = []
    version = basis = ""
    registry, package = h.package

    def take(v: str, where: str) -> None:
        nonlocal version, basis
        if v and not version:
            version, basis = v, where

    own_names = frozenset(_plain(x) for x in (h.id, h.name, *h.binaries))
    for name in h.binaries:
        found = ctx.which(name, ctx.environ)
        if not found:
            continue
        try:
            real = Path(found).resolve()
        except OSError:
            real = Path(found)
        want = package if registry == "npm" else ""
        pkg = _package_json(real, want, own_names, name)
        if pkg is None and (started := _shim_target(real)) is not None:
            pkg = _package_json(started, want, own_names, name)
        if h.strict_binary and not (pkg and pkg[0] == package):
            continue  # some other program with the same name
        evidence.append(Evidence(f"`{name}` on PATH", ctx.show(found)))
        if pkg:
            take(pkg[1], "package.json")
        if registry == "pypi":
            take(_dist_info(real, package), "package metadata")
        take(_path_version(real), "install path")
        for spec in h.versions:
            for folder in ctx.expand(h, spec):
                if not version and folder.is_dir():
                    take(*_versions_folder(folder, real))
        if run_version and not version:
            take(_run_version(found), f"`{name} --version`")

    for spec in h.markers:
        for path in ctx.expand(h, spec):
            if path.exists():
                evidence.append(Evidence("folder" if path.is_dir() else "file", ctx.show(path)))

    for app in h.apps:
        for base in ctx.app_dirs:
            bundle = base / app
            if bundle.is_dir():
                evidence.append(Evidence("application", ctx.show(bundle)))
                take(_plist_version(bundle / "Contents" / "Info.plist"), "Info.plist")

    for ext in h.extensions:
        best = ""
        where = ""
        for spec in EXTENSION_DIRS:
            folder = ctx.home / spec[2:]
            if not folder.is_dir():
                continue
            try:
                names = [p.name for p in folder.iterdir() if p.is_dir()]
            except OSError:
                continue
            for entry in names:
                m = re.match(re.escape(ext) + r"-(\d+\.\d+\.\d+)", entry, re.IGNORECASE)
                if m and (not best or _newer(m.group(1), best)):
                    best, where = m.group(1), ctx.show(folder / entry)
        if best:
            evidence.append(Evidence(f"editor extension {ext}", where))
            take(best, "extension folder")
    return evidence, version, basis


def _run_version(binary: str) -> str:
    """Opt-in only: this starts the agent's own program."""
    try:
        done = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=8, check=False,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    m = _VERSION_IN_TEXT.search((done.stdout or "") + " " + (done.stderr or ""))
    return m.group(1) if m else ""


# -- config: MCP servers, providers, keys in plain text ------------------------------------------------------------

def _settled(path: Path) -> Path:
    """The part of a registry path before the first glob character."""
    for i, part in enumerate(path.parts):
        if any(ch in part for ch in "*?["):
            return Path(*path.parts[:i]) if i else path
    return path


def check_folders(ctx: Context, h: Harness) -> None:
    """Raise PermissionError when a folder this agent keeps its files in is there and may not be listed.

    Inside such a folder Python 3.11 to 3.13 raise from Path.exists(); 3.14 answers False instead, and the agent's
    files would look absent, which is a clean row with nothing read. Listing the folder raises on every version.
    """
    specs = [*h.configs, *h.creds, *(folder for folder, _ in h.sessions)]
    seen: set[Path] = set()
    for spec in specs:
        for path in ctx.expand(h, spec):
            for folder in (_settled(path), _settled(path).parent):
                if folder in seen or folder == ctx.home or ctx.home not in folder.parents:
                    continue
                seen.add(folder)
                try:
                    if not stat.S_ISDIR(os.stat(folder).st_mode):
                        continue
                    with os.scandir(folder):
                        pass
                except (FileNotFoundError, NotADirectoryError):
                    continue
                # PermissionError and any other OSError go up: the roll call names the agent as not read.


def read_configs(ctx: Context, h: Harness) -> tuple[dict[Path, dict], list[str]]:
    """(parsed config by path, files that exist and could not be parsed)."""
    parsed: dict[Path, dict] = {}
    unread: list[str] = []
    for spec in h.configs:
        for path in _glob(ctx.expand(h, spec)):
            if not path.is_file():
                continue
            data = read_config(path)
            if data is None:
                unread.append(ctx.show(path))
            else:
                parsed[path] = data
    return parsed, unread


_READ_PARTS = 2000      # of a command line, when looking for credentials in it
_FULL_READ = 500_000    # characters of command lines read in full for one agent; past it, known token shapes only


def _glob(paths: list[Path]) -> list[Path]:
    """Registry paths may end in a pattern such as `cli-agents/*.json`."""
    out: list[Path] = []
    for path in paths:
        if "*" in path.name:
            try:
                out += sorted(path.parent.glob(path.name))[:50]
            except OSError:
                pass
        else:
            out.append(path)
    return out


def _scrub_command(command: object, args: object, budget: list[int] | None = None) -> tuple[str, list[str]]:
    """(the command line with credentials taken out, the config keys they were taken from). `budget` is shared by
    the entries of one agent; see scrub_argv."""
    parts: list[tuple[str, str]] = []
    if isinstance(command, str):
        parts.append(("command", command))
    elif isinstance(command, list):
        parts += [(f"command[{i}]", str(x)) for i, x in enumerate(command)]
    if isinstance(args, list):
        parts += [(f"args[{i}]", str(x)) for i, x in enumerate(args)]
    shown, hits = scrub_argv([text for _, text in parts[:_READ_PARTS]], budget=budget)
    if budget is not None and len(budget) > 1:
        budget[1] += len(parts[_READ_PARTS:])
    target = " ".join(shown[:SHOWN_PARTS]) + (" ..." if len(parts) > SHOWN_PARTS else "")
    return target, [parts[i][0] for i in hits]


def _server_maps(data: dict, file_name: str) -> list[dict]:
    maps = []
    for key, value in data.items():
        # Amp writes the key as "amp.mcpServers".
        if isinstance(value, dict) and (key in ("mcpServers", "mcp_servers", "context_servers") or key.endswith(".mcpServers")):
            maps.append(value)
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        maps.append(mcp["servers"] if isinstance(mcp.get("servers"), dict) else mcp)
    if isinstance(data.get("servers"), dict) and "mcp" in file_name.lower():
        maps.append(data["servers"])
    if isinstance(data.get("extensions"), dict) and file_name.endswith((".yaml", ".yml")):
        maps.append(data["extensions"])  # Goose
    return maps


def find_mcp(ctx: Context, parsed: dict[Path, dict], unread: dict[str, int] | None = None) -> list[McpServer]:
    """The MCP servers of one agent. `unread` is given, by file, how many arguments and URLs were not read in full:
    a credential in one of them may be missing from the report."""
    servers: list[McpServer] = []
    budget = [_FULL_READ, 0]
    for path, data in parsed.items():
        before = budget[1]
        for servers_map in _server_maps(data, path.name):
            for name, spec in servers_map.items():
                if not isinstance(spec, dict):
                    continue
                if spec.get("enabled") is False or spec.get("disabled") is True:
                    continue
                url_key = next((k for k in ("url", "serverUrl", "httpUrl", "uri") if isinstance(spec.get(k), str)), "")
                url = spec[url_key] if url_key else ""
                command = spec.get("command", spec.get("cmd"))
                if not url and not command:
                    continue
                # Where in this entry a credential sits, as a key path inside the entry. Never the value.
                secrets = {_key_path(p) for p, v in walk(spec) if p and is_plain_credential(_last_key(p), v)}
                if url and not command:
                    target, in_url = scrub_endpoint(url, budget)
                    transport = "http"
                    if in_url:
                        secrets.add(url_key)
                else:
                    transport = "stdio"
                    target, in_command = _scrub_command(command, spec.get("args"), budget)
                    secrets.update(in_command)
                servers.append(McpServer(name=str(name), source=ctx.show(path), transport=transport, target=target,
                                         inline_secret_keys=sorted(secrets)))
        if unread is not None and budget[1] > before:
            unread[ctx.show(path)] = budget[1] - before
    return servers


def _last_key(path: tuple[str, ...]) -> str:
    return next((p for p in reversed(path) if not p.startswith("[")), "")


def _in_mcp(path: tuple[str, ...]) -> bool:
    return any(p in MCP_KEYS or p.endswith(".mcpServers") for p in path[:2])


def find_plain_keys(ctx: Context, parsed: dict[Path, dict], skip_mcp: bool) -> list[tuple[str, str]]:
    """(file, key path) for every literal credential in a config file. The value is not returned."""
    found: list[tuple[str, str]] = []
    for path, data in parsed.items():
        for keys, value in walk(data):
            if skip_mcp and _in_mcp(keys):
                continue
            if is_plain_credential(_last_key(keys), value) or (
                    len(keys) == 1 and keys[0] in _PROVIDER_FIELDS and isinstance(value, str) and _key_shape_in(value)):
                found.append((ctx.show(path), _key_path(keys)))
    return found


def _key_path(keys: tuple[str, ...]) -> str:
    """A key path as it may be shown. A table can be named by a key someone pasted there, so each part is checked.
    Only the index of a list, which the walk writes as `[0]`, is not: a table named `[sk-...]` starts with `[` too."""
    return dotted(tuple(_key_part(k) for k in keys))


def _key_part(key: str) -> str:
    if re.fullmatch(r"\[[0-9]+\]", key):
        return key                      # the index of a list
    if len(key) > 2 and key.startswith("[") and key.endswith("]"):
        # A name in one pair of brackets is checked without them, so that a slug or a UUID reads as it does bare.
        return key if _provider_name(key[1:-1]) == key[1:-1] else "<redacted>"
    return _provider_name(key)


def provider_for_host(host: str) -> str:
    if is_local_host(host):
        return f"local ({host})"
    for suffix, name in PROVIDER_HOSTS:
        if host == suffix or host.endswith("." + suffix):
            return name
    return host


# A long run of letters and digits with both in it, as a key is. Its own pattern, so that this check does not depend
# on where other changes keep theirs.
_KEYISH = re.compile(r"(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}")
_RUN = re.compile(r"[A-Za-z0-9_\-]{32,}")        # the same run wherever it stands: `openai.0123...`, `[0123...]`
# Two shapes that are long, have a digit in them, and are names all the same. Only these two are let through.
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SLUG = re.compile(r"[a-z]{2,20}(?:-(?:[a-z]{2,20}|v?\d{1,3})){1,15}")
_PROVIDER_FIELDS = ("model_provider", "GOOSE_PROVIDER", "provider", "model")   # top-level fields that name a provider


def _is_a_slug(name: str) -> bool:
    """`my-company-internal-llm-gateway-v2-prod`: lower-case words joined by hyphens. A number may stand among
    them as a word of its own (`2`, `v2`), at most twice. Every longer word has a vowel in it, and at least half
    of the words are four letters or more, as words are and the groups of a key are not."""
    if not _SLUG.fullmatch(name):
        return False
    parts = name.split("-")
    words = [w for w in parts if not w[-1].isdigit()]
    full = [w for w in words if len(w) >= 4 and re.search(r"[aeiouy]", w)]
    return (len(parts) - len(words) <= 2 and len(words) >= 3 and 2 * len(full) >= len(words)
            and all(re.search(r"[aeiouy]", w) for w in words if len(w) > 4))


def _key_shape_in(text: str) -> bool:
    """True when a known token shape stands anywhere in the text, at its start or after a mark or a space:
    `openai.sk-...`, `(sk-...)`, `openai@sk-...`. After a letter or a digit it is part of a word (`task-...`)."""
    from .parse import SECRET_VALUE     # imported here, where it is used: parse holds it in every version of muster
    return bool(re.search(r"(?<![A-Za-z0-9])(?:" + SECRET_VALUE.pattern.lstrip("^") + ")", text))


def _provider_name(name: str) -> str:
    """A provider name, a key name of a login file, or a part of a key path, as it may be shown. When a known token
    shape (`Bearer sk-...` included) or a long run of letters and digits stands anywhere in it, it is a key someone
    put in the wrong place, and it is not shown."""
    from .parse import SECRET_VALUE
    words = re.split(r"[\s:=,;\"'/]+", name.strip())
    if any(SECRET_VALUE.match(w) for w in words if w):
        return "<redacted>"
    if _UUID.fullmatch(name.strip()) or _is_a_slug(name.strip()):
        return name
    if _key_shape_in(name) or any(_KEYISH.fullmatch(run) for run in _RUN.findall(name)):
        return "<redacted>"
    return name


def find_providers(ctx: Context, h: Harness, parsed: dict[Path, dict], cred_keys: dict[str, list[str]]) -> list[Provider]:
    found: list[Provider] = []
    default = h.provider

    def add(name: str, endpoint: str, basis: str, source: str) -> None:
        if not name:
            return
        name = _provider_name(name)
        for p in found:
            if p.name == name and (not endpoint or p.endpoint == endpoint):
                return
            if p.name == name and not p.endpoint:
                p.endpoint, p.basis, p.source = endpoint, basis, source   # the same provider, now with its address
                return
        found.append(Provider(name, endpoint, basis, source))

    for var, name in h.provider_env:
        if ctx.environ.get(var, "").strip().lower() not in ("", "0", "false", "no"):
            add(name, "", "env", var)
    for var in h.base_env:
        scheme, host = host_of(ctx.environ.get(var, ""))
        if host:
            add(provider_for_host(host), f"{scheme}://{host}", "env", var)

    for path, data in parsed.items():
        shown = ctx.show(path)
        for keys, value in walk(data):
            if not isinstance(value, str) or _in_mcp(keys) or not BASE_URL_KEY.search(_last_key(keys)):
                continue
            scheme, host = host_of(value)
            if host:
                add(provider_for_host(host), f"{scheme}://{host}", "config", f"{shown} ({_key_path(keys)})")
        for key in ("model_provider", "GOOSE_PROVIDER", "provider"):
            if isinstance(data.get(key), str) and data[key].strip():
                add(PROVIDER_IDS.get(data[key].strip().lower(), data[key].strip()), "", "config", f"{shown} ({key})")
        for key in ("provider", "providers"):
            if isinstance(data.get(key), dict):
                for name in data[key]:
                    add(PROVIDER_IDS.get(str(name).lower(), str(name)), "", "config",
                        f"{shown} ({key}.{_provider_name(str(name))})")
        model = data.get("model")
        if isinstance(model, str) and "/" in model and model.split("/", 1)[0].lower() in PROVIDER_IDS:
            add(PROVIDER_IDS[model.split("/", 1)[0].lower()], "", "config", f"{shown} (model)")

    if h.cred_keys_are_providers:
        for shown, keys in cred_keys.items():
            for name in keys:
                add(PROVIDER_IDS.get(name.lower(), name), "", "credential", shown)

    if not default:
        for var in h.env_keys:
            if ctx.environ.get(var) and var in PROVIDER_ENV:
                add(PROVIDER_ENV[var], "", "env", var)

    # An override replaces the default. Naming the default's own endpoint does not.
    names = {p.name for p in found}
    if default and (not found or names == {default} or all(not p.endpoint and p.basis == "credential" for p in found)):
        if default not in names:
            found.insert(0, Provider(default, "", "default", ""))
    return found


# -- credentials -------------------------------------------------------------------------------------------------

def _as_time(value: object) -> datetime | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if 1e9 < value < 1e11:
            return datetime.fromtimestamp(value, timezone.utc)
        if 1e12 < value < 1e14:
            return datetime.fromtimestamp(value / 1000, timezone.utc)
        return None
    if isinstance(value, str) and re.match(r"^\d{4}-\d\d-\d\d[T ]", value):
        try:
            t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return None


def _file_credential(ctx: Context, path: Path, now: datetime) -> tuple[Credential, list[str]]:
    cred = Credential(kind="file", where=ctx.show(path))
    try:
        st = path.stat()
    except OSError:
        return cred, []
    # A mode is only worth reporting where the file system keeps one. Windows makes one up for every file.
    if ctx.file_modes:
        cred.mode = f"{st.st_mode & 0o777:04o}"
        cred.open_to_others = bool(st.st_mode & 0o077)
    keys: list[str] = []
    data = read_config(path)
    if data is not None:
        keys = [str(k) for k in data][:40]
        expiries = []
        for kp, value in walk(data):
            name = _last_key(kp)
            if EXPIRY_KEY.match(name) and (t := _as_time(value)):
                expiries.append(t)
            elif REFRESH_KEY.search(name) and isinstance(value, str) and value.strip():
                cred.refreshable = True
        if expiries:
            first = min(expiries)
            cred.expires = first.replace(microsecond=0).isoformat()
            cred.expired = first < now
        shown = [_provider_name(k) for k in keys[:6]]       # a key name can be a key someone pasted there
        cred.detail = "keys: " + ", ".join(shown) + (" ..." if len(keys) > 6 else "") if keys else "empty"
    else:
        cred.detail = "not parsed"
    return cred, keys


def find_credentials(ctx: Context, h: Harness, parsed: dict[Path, dict], plain_keys: list[tuple[str, str]],
                     now: datetime | None = None) -> tuple[str, list[Credential], dict[str, list[str]]]:
    """(state, credentials, key names per credential file)."""
    now = now or datetime.now(timezone.utc)
    creds: list[Credential] = []
    cred_keys: dict[str, list[str]] = {}
    for spec in h.creds:
        for path in ctx.expand(h, spec):
            if path.is_file():
                cred, keys = _file_credential(ctx, path, now)
                if cred.detail != "empty":
                    creds.append(cred)
                    cred_keys[cred.where] = keys
    if ctx.platform == "darwin" and ctx.use_keychain:
        for service in h.keychain:
            if ctx.keychain_has(service):
                creds.append(Credential(kind="keychain", where=service, detail="macOS keychain item (password not read)"))
    for var in h.env_keys:
        if ctx.environ.get(var):
            creds.append(Credential(kind="env", where=var, detail="environment variable is set"))
    for spec, key in h.login_keys:
        for path in ctx.expand(h, spec):
            value = parsed.get(path, {}).get(key)
            if value and not any(c.kind == "login" and c.where == ctx.show(path) for c in creds):
                creds.append(Credential(kind="login", where=ctx.show(path), detail=f"signed in ({key} is set)"))
    for shown, key in plain_keys:
        creds.append(Credential(kind="config", where=shown, detail=f"key in plain text: {key}"))

    if not creds:
        return (CRED_UNKNOWN if h.login_elsewhere else CRED_NONE), creds, cred_keys
    live = [c for c in creds if not (c.expired and not c.refreshable)]
    return (CRED_PRESENT if live else CRED_EXPIRED), creds, cred_keys


# -- sessions ----------------------------------------------------------------------------------------------------

def find_sessions(ctx: Context, h: Harness) -> Sessions:
    out = Sessions()
    newest = 0.0
    for spec, pattern in h.sessions:
        for folder in ctx.expand(h, spec):
            if not folder.is_dir():
                continue
            try:
                for i, path in enumerate(folder.glob(pattern)):
                    if i >= _SESSION_CAP:
                        break
                    if path.name.startswith("."):
                        continue
                    out.count += 1
                    try:
                        newest = max(newest, path.stat().st_mtime)
                    except OSError:
                        pass
            except OSError:
                continue
            out.where = out.where or ctx.show(folder)
    if newest:
        out.newest = datetime.fromtimestamp(newest, timezone.utc).replace(microsecond=0).isoformat()
    return out
