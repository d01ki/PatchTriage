"""What the agents send, when they try again, and what counts toward the limit."""
import json
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock

import httpx
import pytest

from patchtriage import monitor, research, watch
from patchtriage.triage import providers
from patchtriage.webapp import continuous
from test_agent_evidence import KEY, NVD, Workspace, agents, model  # noqa: F401 (fixtures)

DAY = datetime(2026, 12, 30, 10, tzinfo=monitor.UTC)


class Clock:
    def __init__(self, monkeypatch, at=DAY):
        self.at = at
        monkeypatch.setattr(research, "now", lambda: self.at)
        monkeypatch.setattr(research, "_STARTED", (at - timedelta(days=1)).isoformat())

    def move(self, **by):
        self.at += timedelta(**by)


@pytest.fixture
def space(tmp_path, monkeypatch, model):  # noqa: F811
    return Workspace(tmp_path, monkeypatch)


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def step(space):
    return continuous.advance(space.feed, space.local, space.assets)


def waiting(space):
    return continuous.state("w", "/")["agents"]["waiting"]


def forget(space):
    with monitor.db(space.feed) as c:
        c.execute("DELETE FROM evidence")


# B01
def test_a_cve_unknown_to_nvd_returns_after_a_day(space, clock, monkeypatch):
    forget(space)
    get = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(monitor, "get", get)
    assert step(space)["status"] == "no_records" and waiting(space) == 0
    clock.move(hours=23)
    assert step(space)["status"] == "done" and get.call_count == 1
    assert continuous.state("w", "/")["agents"]["held"] == 2
    clock.move(hours=2)
    get.return_value = {"vulnerabilities": [{"cve": dict(id=KEY, published="2026", descriptions=[dict(lang="en", value=NVD["description"])])}]}
    assert waiting(space) == 2 and step(space)["status"] == "ok"


def test_rejected_answers_return_on_the_next_utc_day_and_survive_a_restart(space, clock, model):
    model.complete.side_effect = lambda **_: {"notes": []}
    space.assets.pop()
    assert [step(space)["status"] for _ in range(3)] == ["ValueError", "ValueError", "done"]
    sent = model.complete.call_count
    research.interrupted(space.local)  # a restart
    assert step(space)["status"] == "done" and model.complete.call_count == sent
    clock.at = DAY.replace(hour=23, minute=59)
    assert step(space)["status"] == "done"
    clock.move(minutes=2)
    assert step(space)["status"] == "ValueError" and model.complete.call_count > sent


def test_a_finding_that_was_rejected_goes_behind_the_others(space, clock, model):
    answer = model.complete.side_effect
    model.complete.side_effect = lambda **_: {"notes": []}
    first = step(space)["id"]
    assert step(space)["id"] == first
    clock.move(days=1)
    model.complete.side_effect = answer
    assert step(space)["id"] != first and step(space)["id"] == first and waiting(space) == 0


def test_new_evidence_brings_a_finished_finding_back(space, clock):
    while step(space)["status"] == "ok":
        pass
    assert waiting(space) == 0
    space.publish(nvd=dict(NVD, description=NVD["description"] + " Updated."))
    assert waiting(space) == 2


# B02
def test_records_without_text_use_no_budget(space, clock, model, monkeypatch):
    forget(space)
    space.publish(epss=dict(score=.1, date="2026-12-30"))
    get = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(monitor, "get", get)
    assert step(space)["status"] == "scores_only"
    clock.move(days=2)
    get.side_effect = httpx.ConnectTimeout("x")
    assert step(space)["status"] == "lookup_failed"
    assert space.ask("open")["status"] == "lookup_failed"
    get.side_effect = None
    assert space.ask("open")["status"] == "scores_only"
    with monitor.db(space.feed) as c:
        c.execute("DELETE FROM evidence")
    clock.move(days=2)
    assert space.ask("open")["status"] == "no_records"
    assert not model.complete.called and research.remaining(space.local) == 50


# B03
def sdk_timeout():
    import anthropic
    return anthropic.APITimeoutError(request=httpx.Request("POST", "http://x"))


@pytest.mark.parametrize("error,status", [
    (lambda: httpx.ReadTimeout("x"), "Timeout"), (lambda: httpx.PoolTimeout("x"), "Timeout"), (TimeoutError, "Timeout"),
    (sdk_timeout, "Timeout"), (lambda: httpx.RemoteProtocolError("x"), "ConnectError"), (lambda: httpx.ReadError("x"), "ConnectError"),
    (ConnectionResetError, "ConnectError")])
def test_a_connection_problem_holds_the_queue_and_not_the_finding(space, clock, model, error, status):
    if error is sdk_timeout:
        pytest.importorskip("anthropic")
    answer = model.complete.side_effect
    model.complete.side_effect = error()
    for calls in (1, 2, 3):
        assert step(space)["status"] == status and model.complete.call_count == calls  # no second agent
    assert research.paused(space.local) and waiting(space) == 2
    model.complete.side_effect = answer
    clock.move(hours=7)
    assert not research.paused(space.local) and step(space)["status"] == "ok"


# B04
def test_a_request_over_midnight_is_sent_once(tmp_path, clock, model):
    path, records = tmp_path / "w.db", {"nvd": dict(NVD, evidence_id="e1")}
    answer = model.complete.side_effect
    clock.at = DAY.replace(hour=23, minute=59)

    def slow(**kw):
        clock.at = DAY.replace(hour=0) + timedelta(days=1, minutes=1)
        model.complete.side_effect = answer
        assert research.attempt(path, KEY, records) == ([], "running")
        return answer(**kw)
    model.complete.side_effect = slow
    assert research.attempt(path, KEY, records)[1] == "ok" and model.complete.call_count == 1
    # Only a reservation older than any provider timeout is taken over.
    with monitor.db(path) as c:
        c.execute("UPDATE research SET status='running'")
    clock.at = DAY.replace(hour=23, minute=59) + research.STALLED - timedelta(seconds=1)
    assert research.attempt(path, KEY, records)[1] == "running"
    clock.move(seconds=2)
    assert research.attempt(path, KEY, records)[1] == "ok" and model.complete.call_count == 2


# B05
REAL = providers.make_provider


@contextmanager
def endpoint(monkeypatch, provider, reply):
    """A provider on this computer. An SDK has its own transport, so count there."""
    sent, release = [], threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            sent.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            if reply is None:
                release.wait(5)
                return
            self.send_response(reply)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    for key, value in (("PATCHTRIAGE_AI_PROVIDER", provider), ("PATCHTRIAGE_AI_MODEL", "test"), ("NO_PROXY", "127.0.0.1"),
                       ("no_proxy", "127.0.0.1"), ("ANTHROPIC_API_KEY", "test"), ("ANTHROPIC_BASE_URL", base),
                       ("PATCHTRIAGE_AI_BASE_URL", base)):
        monkeypatch.setenv(key, value)
    try:
        yield sent
    finally:
        release.set()
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
@pytest.mark.parametrize("reply,status", [(429, "HTTP 429"), (503, "HTTP 503"), (None, "Timeout")])
def test_one_reservation_is_one_request(tmp_path, clock, monkeypatch, provider, reply, status):
    if provider == "anthropic":
        pytest.importorskip("anthropic")
    monkeypatch.setenv("PATCHTRIAGE_DAILY_CALLS", "1")
    monkeypatch.setattr(providers, "make_provider", REAL)
    monkeypatch.setattr(providers, "AGENT_TIMEOUT", .5)
    path, records = tmp_path / "w.db", {"nvd": dict(NVD, evidence_id="e1")}
    with endpoint(monkeypatch, provider, reply) as sent:
        assert research.attempt(path, KEY, records)[1] == status
        assert len(sent) == 1 and research.remaining(path) == 0
        assert research.attempt(path, KEY, records)[1] == "budget" and len(sent) == 1


# B06
def test_a_run_from_the_page_counts_for_the_queue(space, clock):
    assert waiting(space) == 2
    continuous.update("w", dict(action="research", cve=KEY))
    assert waiting(space) == 2  # product research answers nothing about an asset
    assert space.ask("open")["status"] == "ok" and waiting(space) == 1
    assert continuous.update("w", dict(action="research", cve=KEY, id="gone")) == {"notes": [], "status": "changed"}
    space.ask("small")
    assert waiting(space) == 0 and step(space)["status"] == "done"


def test_a_rejected_run_from_the_page_counts_too(space, clock, model):
    model.complete.side_effect = lambda **_: {"notes": []}
    space.assets.pop()
    for _ in range(2):
        space.ask("open")
    assert waiting(space) == 0 and step(space)["status"] == "done"


def test_only_findings_an_agent_can_help_with_use_the_daily_limit(space, clock, model):  # noqa: F811
    """Mission and safety impact, or a missing exploit search, are not in public records."""
    answered = dict(ssvc_inputs=dict(automatable="no"))
    with monitor.db(space.local) as c:
        for row in c.execute("SELECT id,raw FROM watched").fetchall():
            raw = json.loads(row["raw"])
            raw["ssvc_inputs"].update(answered["ssvc_inputs"])
            c.execute("UPDATE watched SET raw=? WHERE id=?", (json.dumps(raw), row["id"]))
        watch.refresh(c, space.feed, "1=1", ())
    state = continuous.state("w", "/")
    missing = [set(r["missing"]) for r in state["decisions"] if r["latest"]]
    assert all(m and not m & {"system_exposure", "automatable"} for m in missing)
    assert (state["agents"]["waiting"], state["agents"]["yours"]) == (0, 2)
    assert step(space) == dict(cve=None, status="done") and not model.complete.called
    assert space.ask("open")["status"] == "ok"  # still possible on request
