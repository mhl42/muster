from __future__ import annotations

from muster.parse import host_of, is_local_host, looks_like_inline_secret, read_yaml, strip_jsonc


def test_jsonc():
    import json
    text = '{\n // note\n "a": "http://x/y", /* block */ "b": [1, 2,],\n "c": "has // inside",\n}'
    assert json.loads(strip_jsonc(text)) == {"a": "http://x/y", "b": [1, 2], "c": "has // inside"}


def test_yaml_subset():
    data = read_yaml("a: 1\nb:\n  c: 'x y'  # note\n  d:\n    e: true\nlist:\n  - name: one\n    url: http://h\n  - name: two\n")
    assert data["b"]["c"] == "x y" and data["b"]["d"]["e"] is True
    assert data["list"]["[0]"] == {"name": "one", "url": "http://h"} and data["list"]["[1]"] == {"name": "two"}


def test_inline_secret():
    yes = [("apiKey", "sk-abcdefghijklmnopqrstuv"), ("API_KEY", "0123456789abcdef"), ("note", "ghp_" + "a" * 36),
           ("Authorization", "abcdef0123456789abcd")]
    no = [("apiKey", "${OPENAI_API_KEY}"), ("apiKey", "{env:KEY}"), ("api_key", "<your key>"), ("env_key", "DEEPSEEK_API_KEY"),
          ("MAX_THINKING_TOKENS", "3199900000000"), ("apiKeyHelper", "/usr/local/bin/get-key"), ("api_key", "short"),
          ("token_url", "https://auth.example.com/token"), ("api_key", "your-api-key-here")]
    for key, value in yes:
        assert looks_like_inline_secret(key, value), (key, value)
    for key, value in no:
        assert not looks_like_inline_secret(key, value), (key, value)


def test_hosts():
    assert host_of("https://user:pw@api.deepseek.com:443/v1?x=1") == ("https", "api.deepseek.com")
    assert host_of("not a url") == ("", "")
    assert is_local_host("localhost") and is_local_host("192.168.1.4") and not is_local_host("api.deepseek.com")
