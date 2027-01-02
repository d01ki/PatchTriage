from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from patchtriage import feeds, monitor, research

NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
KEY = "CVE-2020-1234"


def test_names_and_morning(tmp_path):
    path = tmp_path / "feed"
    monitor.initialize(path)
    rows = {KEY: dict(title='Example (aka “Demo-Bug”)', added="2026-12-28")}
    assert monitor.sync(path, "kev", lambda *_: rows, now=NOW - timedelta(hours=2))
    assert not feeds.overview(path, NOW - timedelta(hours=2))["verified"]
    assert monitor.sync(path, "kev", lambda *_: rows, now=NOW)
    view = feeds.overview(path, NOW, query="demobug")
    assert view["items"][0]["feeds"]["kev"]["names"] == ["Demo-Bug"]
    assert view["verified"] and view["detected"] == 1


def test_daily_reservation(tmp_path, monkeypatch):
    path = tmp_path / "feed"
    monitor.initialize(path)
    monkeypatch.setenv("PATCHTRIAGE_X_ENABLED", "1")
    monkeypatch.setenv("X_BEARER_TOKEN", "test")
    monkeypatch.setenv("PATCHTRIAGE_X_LIMIT", "10")
    monkeypatch.setenv("PATCHTRIAGE_X_DAILY_USD", "0.10")
    fetch = Mock(side_effect=TimeoutError)
    load = feeds.sources(path)["x"][1]
    with pytest.raises(ValueError):
        load(fetch, None, NOW)
    monkeypatch.setenv("PATCHTRIAGE_X_POST_USD", "0.01")
    for day in (0, 1):
        with pytest.raises(TimeoutError):
            load(fetch, None, NOW + timedelta(days=day))
        with pytest.raises(ValueError):
            feeds.sources(path)["x"][1](fetch, None, NOW + timedelta(days=day))
    assert fetch.call_count == 2


def test_cost(tmp_path, monkeypatch):
    path = tmp_path / "private"
    monkeypatch.setenv("PATCHTRIAGE_AI_PROVIDER", "openai")
    monkeypatch.setenv("PATCHTRIAGE_AI_MODEL", "test")
    monkeypatch.setenv("PATCHTRIAGE_AGENTS", "1")
    monkeypatch.setenv("PATCHTRIAGE_INPUT_USD_PER_MILLION", "2")
    monkeypatch.setenv("PATCHTRIAGE_OUTPUT_USD_PER_MILLION", "5")
    provider = Mock(usage=(100, 20))
    provider.complete.return_value = {}
    research.attempt(path, KEY, {"kev": {"evidence_id": "a", "description": "d"}}, provider=provider)
    assert research.investigations(path)[0]["steps"][0]["cost_usd"] == "0.0003"


def test_retry_window():
    assert feeds.retry_seconds({"Retry-After": "120"}, 100) == 120
    assert feeds.retry_seconds({"X-RateLimit-Remaining": "0",
                                "X-RateLimit-Reset": "300"}, 100) == 200
    assert feeds.retry_seconds({"X-RateLimit-Remaining": "1",
                                "X-RateLimit-Reset": "300"}, 100) == 0


def test_old_research_database(tmp_path):
    path = tmp_path / "private"
    with monitor.db(path) as c:
        c.execute("""CREATE TABLE research(id INTEGER PRIMARY KEY, fingerprint TEXT,
                     cve TEXT, role TEXT, model TEXT, provider TEXT, version TEXT,
                     at TEXT, status TEXT, answer TEXT)""")
        c.execute("INSERT INTO research(id, cve, answer) VALUES(1, ?, '[]')", (KEY,))
    assert research.investigations(path)[0]["steps"][0]["cost_usd"] is None
    assert research.investigations(path)[0]["cve"] == KEY


def test_github_and_epss(tmp_path, monkeypatch):
    path = tmp_path / "feed"
    monitor.initialize(path)
    assert monitor.sync(path, "kev", lambda *_: {KEY: dict(added="2026-12-28")}, now=NOW)
    monkeypatch.setattr(feeds.time, "sleep", lambda _: None)
    score = Mock(return_value={"data": [{"cve": KEY, "epss": "0.25", "date": "2026-12-29"}]})
    assert monitor.sync(path, "epss", feeds.epss(path), score, NOW)
    advisory = dict(cve_id=KEY, ghsa_id="GHSA-test", summary="Example", html_url="https://example.org")
    assert monitor.sync(path, "github", feeds.aliases, Mock(return_value=[advisory]), NOW)
    interrupted = Mock(side_effect=[[advisory] * 100, TimeoutError()])
    assert not monitor.sync(path, "github", feeds.aliases, interrupted, NOW + timedelta(hours=3))
    result = feeds.overview(path, NOW, query="ghsa-test")
    assert result["items"][0]["feeds"]["epss"]["score"] == 0.25
    assert result["runs"]["github"]["success"] == NOW.isoformat()


def test_token_adapters():
    from types import SimpleNamespace
    from patchtriage.triage.providers import AnthropicProvider, OpenAICompatibleProvider

    client = Mock()
    client.messages.create.return_value = SimpleNamespace(
        usage=SimpleNamespace(input_tokens=1, cache_read_input_tokens=2,
                              cache_creation_input_tokens=3, output_tokens=4),
        content=[SimpleNamespace(type="tool_use", name="notes", input={})])
    client.post.return_value.json.return_value = {
        "usage": {"prompt_tokens": 6, "completion_tokens": 4},
        "choices": [{"message": {"tool_calls": [
            {"function": {"name": "notes", "arguments": "{}"}}]}}]}
    for provider in (AnthropicProvider(client), OpenAICompatibleProvider(api_key="test", client=client)):
        provider.complete(model="test", system_prompt="", payload="{}", tool={"name": "notes", "input_schema": {}})
        assert provider.usage == (6, 4)
