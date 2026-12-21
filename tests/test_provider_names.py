"""A key written into the field that names a provider must not reach a report.

SECURITY.md calls a secret value in any output a vulnerability. `model_provider` and `GOOSE_PROVIDER` name a
provider, and muster shows the name. When someone pastes a key there, muster reported MU001 for it and printed it
in the PROVIDER column, the verbose evidence, the page and the JSON.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from muster.context import Context
from muster.page import render_html
from muster.report import render_text
from muster.scan import Options, run

SK = "sk-proj-" + "A1" * 20
GH = "ghp_" + "B" * 36
LONG = "0123456789abcdef" * 3


def read(home: Path):
    return run(Context(home=home, environ={}, platform="linux", use_keychain=False), Options(use_tools=False))


def test_a_key_in_a_provider_field_is_reported_and_not_shown(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(f'model_provider = "{SK}"\n[model_providers."{LONG}"]\nname = "x"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "goose").mkdir(parents=True)
    (home / ".config" / "goose" / "config.yaml").write_text(f"GOOSE_PROVIDER: {GH}\n")
    (home / ".config" / "opencode").mkdir(parents=True)                 # a key as the name of a provider table
    (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({"provider": {LONG: {"options": {}}}}))
    (home / ".local" / "share" / "opencode").mkdir(parents=True)        # and as a key of the login file
    (home / ".local" / "share" / "opencode" / "auth.json").write_text(json.dumps({GH: {"type": "api", "key": "x"}}))
    report = read(home)
    outputs = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    for secret in (SK, GH, LONG):
        assert secret not in outputs, secret
    assert {f.agent for f in report.findings if f.rule == "MU001"} >= {"Codex", "Goose"}
    names = [p.name for a in report.agents for p in a.providers]
    assert "<redacted>" in names


def test_ordinary_provider_names_are_shown_as_before(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text('model_provider = "openrouter"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "goose").mkdir(parents=True)
    (home / ".config" / "goose" / "config.yaml").write_text("GOOSE_PROVIDER: my-company-proxy\n")
    names = {p.name for a in read(home).agents for p in a.providers}
    assert "<redacted>" not in names and "my-company-proxy" in names


def test_a_key_anywhere_in_the_value_or_as_a_table_name_is_not_shown(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(f'model_provider = "Bearer {SK}"\n'
                                                 f'[model_providers."{LONG}"]\nexperimental_bearer_token = "{SK}"\n')
    (home / ".codex" / "auth.json").write_text("{}")
    (home / ".config" / "opencode").mkdir(parents=True)
    (home / ".config" / "opencode" / "opencode.json").write_text(
        json.dumps({"provider": {LONG: {"options": {"apiKey": SK}}}}))
    report = read(home)
    outputs = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    for secret in (SK, LONG):
        assert secret not in outputs, secret
    titles = [f.title for f in report.findings if f.rule == "MU001"]
    assert any("<redacted>" in title for title in titles), titles     # the key path names the place, not the key



# -- after review ----------------------------------------------------------------------------------------------------

def outputs_of(home: Path) -> tuple[str, list[str]]:
    report = read(home)
    return (render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict()),
            [f.title for f in report.findings if f.rule == "MU001"])


def codex(tmp_path: Path, body: str) -> Path:
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text(body)
    (home / ".codex" / "auth.json").write_text("{}")
    return home


@pytest.mark.parametrize("key", [SK, LONG])
def test_a_table_named_by_a_key_is_not_shown_in_the_path_of_an_endpoint(tmp_path, key):
    """The address of a provider is shown with the key path it was read from, and MU004 names that path as its
    source. The path went out as it was written."""
    home = codex(tmp_path, f'model_provider = "x"\n[model_providers."{key}"]\nbase_url = "https://llm.example.com/v1"\n')
    (home / ".config" / "opencode").mkdir(parents=True)
    (home / ".config" / "opencode" / "opencode.json").write_text(
        json.dumps({"provider": {key: {"options": {"baseURL": "https://llm.example.com/v1"}}}}))
    report = read(home)
    shown = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    assert key not in shown
    sources = [p.source for a in report.agents for p in a.providers] + [f.source for f in report.findings]
    assert any("model_providers.<redacted>.base_url" in s for s in sources), sources
    assert any("provider.<redacted>.options.baseURL" in s for s in sources), sources


@pytest.mark.parametrize("name", ["[" + SK + "]", "[" + LONG + "]", "[" + SK, "[0]" + SK, "[[" + LONG + "]]"])
def test_a_table_whose_name_starts_with_a_bracket_is_checked_like_any_other(tmp_path, name):
    """A part of a key path that starts with `[` was taken for the index of a list, which is written `[0]`, and
    went out as it was written: in the path of an address, in the source of MU004 and in the title of MU001."""
    home = codex(tmp_path, f'model_provider = "x"\n[model_providers.{json.dumps(name)}]\nbase_url = "https://llm.example.com/v1"\n')
    (home / ".config" / "opencode").mkdir(parents=True)
    (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps(
        {"provider": {name: {"options": {"baseURL": "https://llm.example.com/v1", "apiKey": "Zz9" + "x" * 21}}}}))
    report = read(home)
    shown = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    assert SK not in shown and LONG not in shown
    sources = [p.source for a in report.agents for p in a.providers] + [f.source for f in report.findings]
    assert any("model_providers.<redacted>.base_url" in s for s in sources), sources
    assert "Credential in plain text under `provider.<redacted>.options.apiKey`" in [f.title for f in report.findings]


def test_the_index_of_a_list_and_a_name_in_brackets_are_shown_as_before(tmp_path):
    home = codex(tmp_path, 'model_provider = "x"\n[[profiles]]\nname = "a"\nbase_url = "https://llm.example.com/v1"\n')
    (home / ".config" / "opencode").mkdir(parents=True)
    (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({
        "mcp": {"gh": {"type": "local", "command": ["npx", "-y", "srv", "--token", SK]}},
        "provider": {"gw": {"options": {"headers": [{"apiKey": "Zz9" + "x" * 21}]}},
                     "[staging]": {"options": {"baseURL": "https://llm.example.com/v1", "apiKey": "Zz9" + "y" * 21}}},
        "list": [{"apiKey": "Zz9" + "w" * 21}, [{"apiKey": "Zz9" + "v" * 21}]]}))
    report = read(home)
    assert sorted(f.title for f in report.findings if f.rule == "MU001") == [
        "Credential in plain text under `list[0].apiKey`", "Credential in plain text under `list[1][0].apiKey`",
        "Credential in plain text under `mcp.gh.command[4]`",
        "Credential in plain text under `provider.gw.options.headers[0].apiKey`",
        "Credential in plain text under `provider[staging].options.apiKey`"]
    sources = [p.source for a in report.agents for p in a.providers]
    assert "~/.codex/config.toml (profiles[0].base_url)" in sources
    assert "~/.config/opencode/opencode.json (provider[staging].options.baseURL)" in sources


@pytest.mark.parametrize("name", ["my-company-internal-llm-gateway-v2-prod", "3fa85f64-5717-4562-b3fc-2c963f66afa6"])
def test_a_slug_or_a_uuid_in_brackets_reads_as_it_does_bare(tmp_path, name):
    home = codex(tmp_path, f'model_provider = "x"\n[model_providers."[{name}]"]\nbase_url = "https://llm.example.com/v1"\n')
    sources = [p.source for a in read(home).agents for p in a.providers]
    assert f"~/.codex/config.toml (model_providers[{name}].base_url)" in sources


@pytest.mark.parametrize("name", ["[" + SK + "]", SK, "[" + LONG + "]", LONG])
def test_a_key_as_the_name_of_a_variable_of_an_mcp_server_is_not_shown_and_reported_once(tmp_path, name):
    """The place of a credential in an MCP entry was named by its key path as it stood, so a key pasted as the name
    of a variable went out in the title of MU001. The same credential was then reported a second time, because the
    title of the first report no longer ended in the place named for the server."""
    home = tmp_path / "home"
    (home / ".pi" / "agent").mkdir(parents=True)
    (home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": {"gw": {"command": "srv", "env": {name: GH}}}}))
    report = read(home)
    shown = render_text(report, verbose=True) + render_html(report) + json.dumps(report.to_dict())
    assert SK not in shown and LONG not in shown and GH not in shown
    assert [f.title for f in report.findings if f.rule == "MU001"] == ["Credential in plain text under `mcpServers.gw.env.<redacted>`"]


@pytest.mark.parametrize("value", ["openai.{}", "openai ({})", "[{}]", "openai@{}", "openai|{}", "key-{}", "a+{}", "<{}>"])
def test_a_key_that_does_not_start_a_word_is_hidden_and_reported(tmp_path, value):
    shown, titles = outputs_of(codex(tmp_path, f'model_provider = "{value.format(SK)}"\n'))
    assert SK not in shown
    assert titles == ["Credential in plain text under `model_provider`"]


@pytest.mark.parametrize("value", ["openai.{}", "openai ({})", "[{}]", "openai@{}", "openai|{}"])
def test_a_long_run_that_does_not_start_a_word_is_hidden(tmp_path, value):
    shown, _ = outputs_of(codex(tmp_path, f'model_provider = "{value.format(LONG)}"\n'))
    assert LONG not in shown


@pytest.mark.parametrize("name", ["my-company-internal-llm-gateway-v2-prod", "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                                  "acme-platform-shared-inference-proxy-2", "task-management-service-gateway-eu-west-1"])
def test_a_long_slug_and_a_uuid_are_names(tmp_path, name):
    home = codex(tmp_path, f'model_provider = "{name}"\n[model_providers.{name}]\nbase_url = "https://llm.example.com/v1"\n')
    report = read(home)
    assert name in [p.name for a in report.agents for p in a.providers]
    assert any(f"model_providers.{name}.base_url" in p.source for a in report.agents for p in a.providers)
    assert not [f for f in report.findings if f.rule == "MU001"]


@pytest.mark.parametrize("name", [
    "sk-my-company-internal-gateway-prod",          # a known shape at the start stays hidden, slug or not
    "abcd-efgh-ijkl-mnop-qrst-uvwx-yz12-3456",      # groups of letters and digits, as a licence key is written
    "a1b2c3d4-e5f6-a7b8-c9d0-e1f2a3b4c5d6-prod-7",  # more than a UUID
    "my_company_internal_llm_gateway_v2_prod_0",    # underscores: not one of the two shapes
    "My-Company-Internal-LLM-Gateway-V2-Prod",      # nor are capitals
    "qx-zk-vb-nm-wq-pl-kj-hg-fd-sa-zx-cv-bn-9",     # two letters at a time is no word
    "gateway-1-2-3-4-5-6-7-8-9-0-1-2-3-4-5-6",      # mostly numbers
    "xkqzvbnmw-plkjhgfds-zxcvbnmqw-rtypsdfgh-2",    # no vowel in a long word
])
def test_other_long_names_stay_hidden(tmp_path, name):
    from muster.detect import _provider_name
    assert _provider_name(name) == "<redacted>"


def test_nothing_hidden_before_the_review_is_shown_but_the_two_shapes():
    """The check as it stood before the review, word for word, against the one in the code, over made-up names."""
    import random
    import re
    import string
    from muster.detect import _is_a_slug, _provider_name, _UUID
    from muster.parse import SECRET_VALUE
    keyish = re.compile(r"(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{32,}")

    def before(name: str) -> str:
        words = re.split(r"[\s:=,;\"'/]+", name.strip())
        return "<redacted>" if any(SECRET_VALUE.match(w) or keyish.fullmatch(w) for w in words if w) else name

    rng = random.Random(20261220)
    alphabets = [string.ascii_lowercase, string.ascii_lowercase + string.digits, string.ascii_letters + string.digits,
                 "abcdef0123456789", string.ascii_lowercase + "-", string.ascii_letters + string.digits + "-_"]
    words = ["my", "company", "internal", "llm", "gateway", "v2", "prod", "2", "eu", "west", "sk", "proxy", "x9", "1234"]
    shown_again = []
    for _ in range(40_000):
        kind = rng.randrange(4)
        if kind == 0:
            core = "".join(rng.choice(rng.choice(alphabets)) for _ in range(rng.choice((8, 20, 33, 40, 64))))
        elif kind == 1:
            core = rng.choice("-_").join(rng.choice(words) for _ in range(rng.randrange(2, 14)))
        elif kind == 2:
            core = "-".join("".join(rng.choice("0123456789abcdefABCDEFg") for _ in range(n)) for n in (8, 4, 4, 4, 12))
        else:
            core = rng.choice(["sk-", "ghp_", "glpat-", "AKIA"]) + "".join(rng.choice(string.ascii_letters + string.digits)
                                                                          for _ in range(rng.choice((10, 24, 40))))
        name = rng.choice(["{}", "{}", "openai {}", "Bearer {}", "a/{}", "{}:x", "x.{}", "({})", "{} {}"]).replace("{}", core)
        if before(name) == "<redacted>" and _provider_name(name) != "<redacted>":
            if not (_UUID.fullmatch(name) or _is_a_slug(name)):
                shown_again.append(name)
    assert not shown_again, shown_again[:5]
