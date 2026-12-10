"""The one place muster uses the network, and only when asked with --check-updates.

It sends a public package name to the npm or PyPI registry and reads back the latest version number.
Nothing about this machine goes with the request beyond what any HTTPS request carries.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

USER_AGENT = "muster-update-check"
_URLS = {
    "npm": "https://registry.npmjs.org/{name}/latest",
    "pypi": "https://pypi.org/pypi/{name}/json",
}


def latest(registry: str, name: str, timeout: float = 6.0) -> str:
    """Latest published version, or an empty string when it cannot be read."""
    template = _URLS.get(registry)
    if not template or not name:
        return ""
    url = template.format(name=urllib.parse.quote(name, safe="@"))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https hosts
            data = json.loads(response.read(2_000_000))
    except Exception:  # noqa: BLE001 - offline is a normal state
        return ""
    version = data.get("version") if registry == "npm" else (data.get("info") or {}).get("version")
    return version if isinstance(version, str) else ""
