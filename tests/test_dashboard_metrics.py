from datetime import datetime, timezone
from patchtriage import monitor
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
    assert data["poc"][-2:] == [None, 1]
    assert data["x"][-2:] == [None, 1] and data["partial"]
    assert not monitor.sync(path, "nvd", lambda *_: 1/0, now=now)
    assert activity(path, now)["published"] == data["published"]
