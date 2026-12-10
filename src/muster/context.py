"""What muster needs to know about the machine it is reading."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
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

    def __post_init__(self) -> None:
        self.home = self.home.resolve()
        if not self.app_dirs and self.platform == "darwin":
            self.app_dirs = [Path("/Applications"), self.home / "Applications"]

    @classmethod
    def from_env(cls, home: Path | None = None, project: Path | None = None) -> "Context":
        if home is not None:
            # A home folder that is not yours: read its files, and leave this shell and this keychain out of it.
            return cls(home=home, environ={}, project=project, which=lambda name, env: None, use_keychain=False,
                       app_dirs=[home / "Applications"])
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
