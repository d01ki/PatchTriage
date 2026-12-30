"""When and how much is collected. Every response here is a fixture."""
import gzip
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from patchtriage import feeds, monitor

NOW = datetime(2026, 12, 30, 1, tzinfo=timezone.utc)
KEY = "CVE-2026-1000"


@pytest.fixture
def path(tmp_path):
    feed = tmp_path / "feed"
    monitor.initialize(feed)
    return feed


def page(params, records):
    """One NVD page holding the records whose date is inside the requested window."""
    field = "lastMod" if "lastModStartDate" in params else "pub"
    start, end = params[field + "StartDate"], params[field + "EndDate"]
    rows = [dict(cve=dict(id=k, published=day + "T00:00:00.000")) for k, day in records.items()
            if start[:10] <= day <= end[:10]]
    return dict(startIndex=0, totalResults=len(rows), vulnerabilities=rows)


def sync_nvd(path, fetch, now=NOW):
    return monitor.sync(path, "nvd", feeds.nvd_with_history(path), fetch, now)


def test_first_run_saves_each_slice_and_resumes_where_it_stopped(path):
    records = {KEY: "2026-12-29", "CVE-2026-2000": "2026-12-02", "CVE-2026-3000": "2026-10-20"}
    calls, limit = [], 4

    def fetch(url, params, **_):
        calls.append(params)
        if len(calls) > limit:
            raise TimeoutError
        return page(params, records)

    assert not sync_nvd(path, fetch)
    # The newest slice was stored even though the run failed later.
    view = feeds.overview(path, NOW)
    assert [i["cve"] for i in view["items"]] == [KEY]
    # A failed run never counts as a success: later runs must not skip the gap.
    assert "success" not in view["runs"]["nvd"] or view["runs"]["nvd"]["success"] is None

    first = [c["lastModStartDate"] for c in calls[:4]]
    calls.clear()
    limit = 99
    later = NOW + timedelta(hours=5)
    assert sync_nvd(path, fetch, later)
    assert not set(first) & {c.get("lastModStartDate") for c in calls}
    # Records modified after the first plan was made are requested as well.
    assert any(c.get("lastModEndDate", "")[:13] == later.isoformat()[:13] for c in calls)
    view = feeds.overview(path, later)
    assert {i["cve"] for i in view["items"]} == set(records)
    # Two CVEs came from the first 30 days; the third arrived with the older history.
    assert view["runs"]["nvd"]["success"] == later.isoformat() and view["runs"]["nvd"]["count"] == 2
    calls.clear()
    assert sync_nvd(path, fetch, later + timedelta(hours=2)) and len(calls) == 1


def test_history_does_not_request_the_first_window_twice(path):
    published = []

    def fetch(url, params, **_):
        if "pubEndDate" in params:
            published.append(params["pubEndDate"])
        return page(params, {})
    assert sync_nvd(path, fetch)
    # Anything published in the last 30 days was also modified in them.
    assert max(published)[:10] == str((NOW - timedelta(days=30)).date())


def seed(path, *keys):
    rows = {k: dict(added="2026-12-28") for k in keys}
    assert monitor.sync(path, "kev", lambda *_: rows, now=NOW)


def bulk(day, scores):
    text = f"#model_version:v2026.01.01,score_date:{day}T00:00:00+0000\ncve,epss,percentile\n"
    return gzip.compress((text + "".join(f"{k},{v},0.5\n" for k, v in scores.items())).encode())


def test_epss_is_one_download_and_keeps_only_the_latest_score(path):
    seed(path, KEY)
    calls = []

    def fetch(url, **kw):
        calls.append(url)
        return bulk(f"2026-12-{28 + len(calls)}", {KEY: .1 * len(calls), "CVE-2020-1": .9})
    for day in range(2):
        assert monitor.sync(path, "epss", feeds.epss(path), fetch, NOW + timedelta(days=day))
    assert calls == [feeds.EPSS_BULK] * 2
    score = monitor.read(path, KEY)["epss"]
    assert score["score"] == .2 and score["date"] == "2026-12-30"
    with monitor.db(path) as c:
        assert c.execute("SELECT count(*) FROM evidence WHERE source='epss'").fetchone()[0] == 1
        assert not c.execute("SELECT 1 FROM changes WHERE source='epss'").fetchone()


def test_epss_falls_back_to_the_query_api(path, monkeypatch):
    seed(path, KEY)
    monkeypatch.setattr(feeds.time, "sleep", lambda _: None)

    def fetch(url, params=None, **_):
        if url == feeds.EPSS_BULK:
            raise TimeoutError
        return {"data": [{"cve": KEY, "epss": "0.25", "date": "2026-12-29"}]}
    assert monitor.sync(path, "epss", feeds.epss(path), fetch, NOW)
    assert monitor.read(path, KEY)["epss"]["score"] == .25


def test_bulk_download_is_bounded_and_stays_on_its_host(monkeypatch):
    def serve(handler):
        client = httpx.Client(transport=httpx.MockTransport(handler))
        monkeypatch.setattr(monitor.httpx, "stream", client.stream)
    serve(lambda r: httpx.Response(200, content=iter([b"x" * 100])))
    assert len(monitor.get("https://a.test/f", limit=100)) == 100
    with pytest.raises(ValueError, match="too large"):
        monitor.get("https://a.test/f", limit=99)
    serve(lambda r: httpx.Response(200, content=iter([b"ok"])) if r.url.path == "/new"
          else httpx.Response(302, headers={"Location": "/new"}))
    assert monitor.get("https://a.test/f", limit=99) == b"ok"
    for target in ("https://b.test/new", "http://a.test/new"):
        serve(lambda r: httpx.Response(302, headers={"Location": target}))
        with pytest.raises(ValueError, match="redirect"):
            monitor.get("https://a.test/f", limit=99)


def test_restart_refreshes_only_what_is_due(path, monkeypatch):
    recent = datetime.now(timezone.utc) - timedelta(minutes=5)
    for name in ("kev", "nvd", "github", "epss", "cve", "exploitdb"):
        row = dict(added="2026-12-28", poc=[], published="2026-12-28")
        assert monitor.sync(path, name, lambda *_: {KEY: row}, now=recent)
    ran, done = [], threading.Event()

    def fake(p, name, loader, fetch):
        ran.append(name)
        done.set()
        return True
    monkeypatch.setattr(feeds, "sync", fake)
    stop = threading.Event()
    thread = threading.Thread(target=feeds.worker, args=(path, stop, lambda: None), daemon=True)
    thread.start()
    try:
        assert done.wait(5)
        time.sleep(.3)
        assert ran == ["kev"]
        runs = feeds.overview(path)["runs"]
        expected = recent + timedelta(hours=2)
        assert abs(datetime.fromisoformat(runs["nvd"]["next"]) - expected) < timedelta(seconds=2)
        # Asked for by hand, a source runs before its interval.
        assert feeds.request_sync(path, "nvd") == "queued"
        for _ in range(50):
            if "nvd" in ran:
                break
            time.sleep(.1)
        assert ran == ["kev", "nvd"]
    finally:
        stop.set()
        thread.join(5)


def test_manual_sync_is_limited(path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_X_ENABLED", "1")
    monkeypatch.setenv("X_BEARER_TOKEN", "test")
    for name in ("x", "unknown", None):
        with pytest.raises(ValueError):
            feeds.request_sync(path, name)
    seed(path, KEY)
    assert feeds.request_sync(path, "kev", NOW + timedelta(seconds=30)) == "recent"
    with monitor.db(path) as c:
        c.execute("INSERT INTO schedule(source,running,done,total) VALUES('nvd',1,3,16)")
    assert feeds.request_sync(path, "nvd") == "running"
    assert feeds.overview(path)["runs"]["nvd"]["progress"] == [3, 16]
    feeds._requested.clear()


def run_worker(path, monkeypatch, changed):
    monkeypatch.setattr(feeds, "sync", lambda *_: False)
    stop = threading.Event()
    thread = threading.Thread(target=feeds.worker, args=(path, stop, changed), daemon=True)
    thread.start()
    return stop, thread


def test_a_source_that_cannot_start_does_not_spin(path, monkeypatch):
    rounds = []
    monkeypatch.setattr(feeds, "_requested", {"epss"})  # no CVE is known yet
    stop, thread = run_worker(path, monkeypatch, lambda: rounds.append(1))
    time.sleep(1.5)
    stop.set()
    thread.join(5)
    assert not thread.is_alive() and 1 <= len(rounds) <= 3


def test_cleanup_never_reuses_change_ids(path, monkeypatch):
    seed(path, KEY)
    with monitor.db(path) as c:
        for _ in range(5):
            c.execute("INSERT INTO changes(cve,source) VALUES(?,'epss')", (KEY,))
        cursor = c.execute("SELECT max(id) FROM changes").fetchone()[0]
    ready = threading.Event()
    stop, thread = run_worker(path, monkeypatch, ready.set)
    assert ready.wait(5)
    stop.set()
    thread.join(5)
    seed(path, KEY, "CVE-2026-2000")
    with monitor.db(path) as c:
        assert c.execute("SELECT max(id) FROM changes").fetchone()[0] > cursor
        assert c.execute("SELECT count(*) FROM changes WHERE source='epss'").fetchone()[0] == 1


def test_setup_rejects_a_key_it_cannot_send():
    from patchtriage.config import validate_nvd_key
    assert validate_nvd_key("\uff21\uff22")[0] is False
