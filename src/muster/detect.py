"""Turn a registry entry into facts about this machine.

Everything here reads file names, key names, file modes and timestamps. Credential files are parsed in
memory for their key names and expiry times; the values are never kept, printed or sent.
"""

from __future__ import annotations

import json
import plistlib
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .context import Context
from .model import (CRED_EXPIRED, CRED_NONE, CRED_PRESENT, CRED_UNKNOWN, Credential, Evidence, McpServer, Provider,
                    Sessions)
from .parse import (BASE_URL_KEY, EXPIRY_KEY, INDIRECT, MCP_KEYS, REFRESH_KEY, SECRET_NAME, SECRET_VALUE, dotted,
                    host_of, is_local_host, looks_like_inline_secret, read_config, walk)
from .registry import EXTENSION_DIRS, PROVIDER_ENV, PROVIDER_HOSTS, PROVIDER_IDS, Harness

_VERSION = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?(?:[-+.][0-9A-Za-z.]+)?)$")
_VERSION_IN_TEXT = re.compile(r"(?<![\w.])v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?)(?![\w])")
_SESSION_CAP = 5000


# -- installed and version ---------------------------------------------------------------------------------------

def _package_json(real: Path, want: str) -> tuple[str, str] | None:
    """(name, version) from the npm package a binary belongs to."""
    for parent in list(real.parents)[:7]:
        candidate = parent / "package.json"
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            name, version = data.get("name"), data.get("version")
            if isinstance(name, str) and isinstance(version, str) and (not want or name == want):
                return name, version
    return None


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

    for name in h.binaries:
        found = ctx.which(name, ctx.environ)
        if not found:
            continue
        try:
            real = Path(found).resolve()
        except OSError:
            real = Path(found)
        pkg = _package_json(real, package if registry == "npm" else "")
        if h.strict_binary and not (pkg and pkg[0] == package):
            continue  # some other program with the same name
        evidence.append(Evidence(f"`{name}` on PATH", ctx.show(found)))
        if pkg and (registry != "npm" or pkg[0] == package):
            take(pkg[1], "package.json")
        if registry == "pypi":
            take(_dist_info(real, package), "package metadata")
        take(_path_version(real), "install path")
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
                try:
                    with (bundle / "Contents" / "Info.plist").open("rb") as f:
                        take(str(plistlib.load(f).get("CFBundleShortVersionString") or ""), "Info.plist")
                except (OSError, ValueError, plistlib.InvalidFileException):
                    pass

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


_TOKEN_LIKE = re.compile(r"^(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}$")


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


def _scrub_url(url: str) -> str:
    """Drop userinfo, query and fragment, and any path segment that looks like a token."""
    url = re.sub(r"//[^/@\s]+@", "//", url.strip())
    url = url.split("?", 1)[0].split("#", 1)[0]
    head, sep, path = url.partition("://")
    if not sep:
        return url
    parts = path.split("/")
    return head + sep + "/".join([parts[0]] + ["<redacted>" if _TOKEN_LIKE.match(x) else x for x in parts[1:]])


def _scrub_command(command: object, args: object) -> str:
    parts: list[str] = []
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts += [str(x) for x in command]
    if isinstance(args, list):
        parts += [str(x) for x in args]
    out: list[str] = []
    hide = False
    for p in parts[:12]:
        if hide:
            out.append("<redacted>")
            hide = False
        elif SECRET_VALUE.match(p) or _TOKEN_LIKE.match(p):
            out.append("<redacted>")
        elif "=" in p and looks_like_inline_secret(*p.split("=", 1)):
            out.append(p.split("=", 1)[0] + "=<redacted>")
        elif "://" in p:
            out.append(_scrub_url(p))
        else:
            out.append(p)
            hide = p.startswith("-") and bool(SECRET_NAME.search(p))
    return " ".join(out) + (" ..." if len(parts) > 12 else "")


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


def find_mcp(ctx: Context, parsed: dict[Path, dict]) -> list[McpServer]:
    servers: list[McpServer] = []
    for path, data in parsed.items():
        for servers_map in _server_maps(data, path.name):
            for name, spec in servers_map.items():
                if not isinstance(spec, dict):
                    continue
                if spec.get("enabled") is False or spec.get("disabled") is True:
                    continue
                url = next((spec[k] for k in ("url", "serverUrl", "httpUrl", "uri") if isinstance(spec.get(k), str)), "")
                command = spec.get("command", spec.get("cmd"))
                if not url and not command:
                    continue
                secrets = sorted({dotted(p[-2:]) for p, v in walk(spec)
                                  if p and looks_like_inline_secret(_last_key(p), v)})
                servers.append(McpServer(
                    name=str(name), source=ctx.show(path), transport="http" if url and not command else "stdio",
                    target=_scrub_url(url) if url and not command else _scrub_command(command, spec.get("args")),
                    inline_secret_keys=secrets,
                ))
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
            if looks_like_inline_secret(_last_key(keys), value):
                found.append((ctx.show(path), dotted(keys)))
    return found


def provider_for_host(host: str) -> str:
    if is_local_host(host):
        return f"local ({host})"
    for suffix, name in PROVIDER_HOSTS:
        if host == suffix or host.endswith("." + suffix):
            return name
    return host


def find_providers(ctx: Context, h: Harness, parsed: dict[Path, dict], cred_keys: dict[str, list[str]]) -> list[Provider]:
    found: list[Provider] = []
    default = h.provider

    def add(name: str, endpoint: str, basis: str, source: str) -> None:
        if not name:
            return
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
                add(provider_for_host(host), f"{scheme}://{host}", "config", f"{shown} ({dotted(keys)})")
        for key in ("model_provider", "GOOSE_PROVIDER", "provider"):
            if isinstance(data.get(key), str) and data[key].strip():
                add(PROVIDER_IDS.get(data[key].strip().lower(), data[key].strip()), "", "config", f"{shown} ({key})")
        for key in ("provider", "providers"):
            if isinstance(data.get(key), dict):
                for name in data[key]:
                    add(PROVIDER_IDS.get(str(name).lower(), str(name)), "", "config", f"{shown} ({key}.{name})")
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
    if not ctx.platform.startswith("win"):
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
        cred.detail = "keys: " + ", ".join(keys[:6]) + (" ..." if len(keys) > 6 else "") if keys else "empty"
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
