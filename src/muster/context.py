"""What muster needs to know about the machine it is reading."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable

from .registry import EDITORS, Harness


def _which(name: str, environ: dict[str, str]) -> str | None:
    return shutil.which(name, path=environ.get("PATH", ""))


def _keychain_has(service: str) -> bool:
    """True when the macOS keychain has an item for this service. Asks for attributes only, never the password."""
    try:
        done = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", service],
                              capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _has_entries(folder: Path, unlisted: bool = False) -> bool:
    """`unlisted` is the answer for a folder that is there and may not be listed."""
    try:
        return any(True for _ in folder.iterdir())
    except PermissionError:
        return unlisted
    except OSError:
        return False


@dataclass
class Context:
    home: Path
    environ: dict[str, str]
    platform: str = sys.platform
    project: Path | None = None
    which: Callable[[str, dict[str, str]], str | None] = _which
    keychain_has: Callable[[str], bool] = _keychain_has
    app_dirs: list[Path] = field(default_factory=list)
    use_keychain: bool = True
    file_modes: bool | None = None       # whether a file's mode says who can read it; None means go by the platform

    def __post_init__(self) -> None:
        self.home = self.home.resolve()
        if self.file_modes is None:
            # Windows makes a mode up for every file, so none is read there or for a Windows layout.
            self.file_modes = os.name == "posix" and not self.platform.startswith("win")
        if not self.app_dirs and self.platform == "darwin":
            self.app_dirs = [Path("/Applications"), self.home / "Applications"]

    @classmethod
    def from_env(cls, home: Path | None = None, project: Path | None = None) -> "Context":
        if home is not None:
            # A home folder that is not yours: read its files, and leave this shell and this keychain out of it.
            # It may come from another system, such as a disk image, so its own layout says which one. An empty
            # folder says nothing: it takes something in it to read this home the way Windows or macOS lays one out.
            if _has_entries(home / "AppData" / "Roaming"):
                platform = "win32"
            elif _has_entries(home / "Library" / "Application Support", unlisted=True):   # may be entered all the same
                platform = "darwin"
            else:
                platform = "linux"
            # The layout decides where files are looked for. Whether a file has a mode worth reading is decided
            # by the system muster runs on, so a folder in this home cannot switch MU002 off.
            return cls(home=home, environ={}, platform=platform, project=project, which=lambda name, env: None,
                       use_keychain=False, app_dirs=[home / "Applications"], file_modes=os.name == "posix")
        return cls(home=Path.home(), environ=dict(os.environ), project=project)

    # -- paths ---------------------------------------------------------------------------------------------------

    def _xdg(self, var: str, default: str) -> Path:
        value = self.environ.get(var, "")
        return Path(value) if value and Path(value).is_absolute() else self.home / default

    @property
    def appdata(self) -> Path:
        if self.platform == "darwin":
            return self.home / "Library" / "Application Support"
        if self.platform.startswith("win"):
            return self.home / "AppData" / "Roaming"
        return self.home / ".config"

    def root(self, h: Harness) -> Path | None:
        """The agent's own folder."""
        custom = self.environ.get(h.home_env, "") if h.home_env else ""
        if custom:
            return Path(custom).expanduser()
        for marker in h.markers:
            if "{root}" not in marker:
                paths = self.expand(h, marker)
                if paths:
                    return paths[0]
        return None

    def expand(self, h: Harness, spec: str) -> list[Path]:
        """Turn a registry path into real paths. Only `{editor}` gives more than one."""
        if spec.startswith("{root}"):
            root = self.root(h)
            return [root / spec[len("{root}"):].lstrip("/")] if root else []
        if spec.startswith("{editor}"):
            rest = spec[len("{editor}"):].lstrip("/")
            return [self.appdata / editor / "User" / rest for editor in EDITORS]
        for token, base in (("{config}", self._xdg("XDG_CONFIG_HOME", ".config")),
                            ("{data}", self._xdg("XDG_DATA_HOME", ".local/share")), ("{appdata}", self.appdata)):
            if spec.startswith(token):
                return [base / spec[len(token):].lstrip("/")]
        if spec == "~" or spec.startswith("~/"):
            return [self.home / spec[2:]]
        return [Path(spec)]

    def show(self, path: Path | str) -> str:
        """Paths relative to home are shown with ~, so a report does not carry the user name."""
        try:
            p = Path(path)
            return "~/" + p.resolve().relative_to(self.home).as_posix()
        except (ValueError, OSError):
            pass
        try:
            return "~/" + Path(path).relative_to(self.home).as_posix()
        except ValueError:
            return str(path)

    def show_text(self, text: str) -> str:
        """Free text, such as the title of a blackbox finding, with the home folder shown as ~, as show() shows a
        path. blackbox leaves this to its own report, so the findings muster takes from it name full paths."""
        pattern = _home_pattern(str(self.home))
        return pattern.sub("~", text) if pattern and isinstance(text, str) else text


_SEP = r"[\\/]+"


@lru_cache(maxsize=8)
def _home_pattern(home: str) -> re.Pattern | None:
    """The home folder however a log spells it: either slash, a backslash doubled in JSON, and a Windows drive as
    C:, /c/ (Git Bash) or /mnt/c/ (WSL), in either case. It ends where the folder name ends, so that alice-old,
    alice2 and alice.bak are not taken for alice, and a full stop after it is not taken for part of it."""
    parts = [part for part in re.split(_SEP, home) if part]
    end = r"(?![\w-]|\.[\w-])"
    drive = re.fullmatch(r"([A-Za-z]):", parts[0]) if parts else None
    if drive:
        if len(parts) < 2:
            return None                                 # a bare drive is not a home folder worth hiding
        letter = drive.group(1)
        head = rf"(?:(?<![A-Za-z0-9]){letter}:{_SEP}|(?<![\w.~\\/-])/(?:mnt/)?{letter}/+)"
        return re.compile(head + _SEP.join(map(re.escape, parts[1:])) + end, re.IGNORECASE)
    if not parts:
        return None                                     # the root
    share = home.startswith(("\\\\", "//"))             # a home folder on a network share
    return re.compile(r"(?<![\w.~\\/-])[\\/]+" + _SEP.join(map(re.escape, parts)) + end,
                      re.IGNORECASE if share else 0)
