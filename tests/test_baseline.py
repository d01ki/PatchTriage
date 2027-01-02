"""Results that later features must not change. See baseline.py."""
import json
import sqlite3

import pytest

import baseline
from patchtriage import monitor, review, watch

OLD = json.loads(baseline.FILE.read_text(encoding="utf-8"))


def same(value):
    return json.loads(json.dumps(value))


def test_every_ssvc_combination_keeps_its_decision_and_path():
    assert len(OLD["ssvc"]) == 72
    assert same(baseline.combinations()) == OLD["ssvc"]


def test_the_default_criteria_keep_their_focus():
    assert same(baseline.focus()) == OLD["focus"]


def test_the_demo_keeps_its_findings_order_and_actions(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CACHE_DIR", str(tmp_path))
    assert same(baseline.demo()) == OLD["demo"]


@pytest.fixture
def old(tmp_path):
    path = tmp_path / "decisions.sqlite3"
    with sqlite3.connect(path) as c:
        c.executescript(baseline.DATABASE.read_text(encoding="utf-8"))
    c.close()
    return path


def test_an_earlier_workspace_keeps_its_decisions_and_reviews(old):
    assert same(baseline.rows(old)) == OLD["rows"]


def test_a_backup_from_before_the_migration_can_be_restored(old, tmp_path):
    saved = tmp_path / "before.sqlite3"
    monitor.backup(old, saved)
    review.prepare(old)  # the migration
    baseline.rows(old)
    restored = tmp_path / "restored.sqlite3"
    monitor.backup(saved, restored)
    with sqlite3.connect(restored) as c, sqlite3.connect(old) as now:
        for table in ("watched", "history", "reviews"):
            assert c.execute(f"SELECT * FROM {table}").fetchall() == now.execute(f"SELECT * FROM {table}").fetchall()
    assert same(baseline.rows(restored)) == OLD["rows"]
    assert watch.versions(restored, "CVE-2026-1000")
