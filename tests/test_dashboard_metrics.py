from datetime import datetime, timedelta, timezone

import httpx

from patchtriage import feeds, monitor
from patchtriage.webapp.metrics import activity


def test_real_series_and_missing_days(tmp_path):
    path = tmp_path / "feed"
    monitor.initialize(path)
    now = datetime(2026, 12, 30, 1, tzinfo=timezone.utc)
    assert activity(path, now)["published"][-1] is None
    key = "CVE-2020-1234"
    def put(source, row):
        assert monitor.sync(path, source, lambda *_: {key: row}, now=now)
    put("kev", dict(added="2026-12-29"))
    put("nvd", dict(published="2026-12-29T16:00:00", poc=["a"]))
    put("exploitdb", dict(poc=["b"]))
    put("x", dict(today=4, previous=1, partial=True))
    data = activity(path, now)
    assert len(data["dates"]) == 90
    assert data["published"][-1] == 1
    assert data["kev"][-2:] == [1, 0]
    assert data["poc"][-2:] == [0, 1]
    # The first synchronization covers 30 days; earlier days were not collected.
    assert data["published"][-32] is None and data["published"][-30] == 0
    assert data["recent"] == dict(published=1, kev=1, poc=1)
    assert data["x"][-2:] == [None, 1] and data["partial"]
    assert not monitor.sync(path, "nvd", lambda *_: 1/0, now=now)
    assert activity(path, now)["published"] == data["published"]


def test_poc_dates_do_not_report_old_exploits_as_new(tmp_path):
    path = tmp_path / "feed"
    monitor.initialize(path)
    first = datetime(2026, 12, 20, tzinfo=timezone.utc)
    now = datetime(2026, 12, 30, 1, tzinfo=timezone.utc)
    old, updated, exploit = "CVE-2020-1111", "CVE-2020-2222", "CVE-2020-3333"
    row = dict(published="2020-01-01T00:00:00")
    monitor.sync(path, "nvd", lambda *_: {old: dict(row, poc=["a"]), updated: dict(row, poc=[])}, now=first)
    monitor.sync(path, "nvd", lambda *_: {updated: dict(row, poc=["b"])}, now=now)
    monitor.sync(path, "exploitdb", lambda *_: {exploit: dict(poc=["c"])}, now=now)
    with monitor.db(path) as c:
        c.execute("INSERT INTO poc_dates VALUES(?,?)", (exploit, "2020-02-01"))
    data = activity(path, now)
    assert sum(v or 0 for v in data["poc"]) == 1 and data["recent"]["poc"] == 1


def test_history_backfill_runs_once_and_never_blocks_the_current_window(tmp_path):
    path = tmp_path / "feed"
    monitor.initialize(path)
    now = datetime(2026, 12, 30, 1, tzinfo=timezone.utc)
    calls, broken = [], True

    def fetch(url, params, **_):
        calls.append(params)
        if "pubStartDate" in params and broken:
            raise TimeoutError
        key, day = ("CVE-2026-1000", "2026-10-20") if "pubStartDate" in params else ("CVE-2026-2000", "2026-12-29")
        return dict(startIndex=0, totalResults=1,
                    vulnerabilities=[dict(cve=dict(id=key, published=day + "T12:00:00"))])

    def run(when):
        return monitor.sync(path, "nvd", feeds.nvd_with_history(path), fetch, when)
    assert run(now)
    data = activity(path, now)
    assert data["published"][0] is None and data["published"][-2] == 1
    broken = False
    assert run(now)
    data = activity(path, now)
    assert data["published"][1] == 0 and sum(v or 0 for v in data["published"]) == 2
    calls.clear()
    assert run(now + timedelta(hours=2))
    assert all("pubStartDate" not in p for p in calls)


def test_nvd_retries_a_slow_page_but_not_a_rejected_request(tmp_path):
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    calls = []

    def slow(url, params, **_):
        calls.append(params)
        if len(calls) < 3:
            raise httpx.ReadTimeout("slow")
        return dict(startIndex=0, totalResults=0, vulnerabilities=[])
    assert monitor.nvd(slow, None, now) == {} and len(calls) == 3

    def rejected(url, params, **_):
        calls.append(params)
        request = httpx.Request("GET", url)
        raise httpx.HTTPStatusError("no", request=request, response=httpx.Response(403, request=request))
    path = tmp_path / "feed"
    monitor.initialize(path)
    calls.clear()
    assert not monitor.sync(path, "nvd", monitor.nvd, rejected, now) and len(calls) == 1


def test_intelligence_lists_the_newest_publication_first(tmp_path):
    path = tmp_path / "feed"
    monitor.initialize(path)
    dates = {"CVE-2003-20002": "2003-12-14", "CVE-2026-1000": "2026-12-28", "CVE-2026-2000": "2026-12-29"}
    monitor.sync(path, "nvd", lambda *_: {k: dict(published=v, poc=[]) for k, v in dates.items()})
    assert [i["cve"] for i in feeds.overview(path)["items"]] == sorted(dates, key=dates.get, reverse=True)
