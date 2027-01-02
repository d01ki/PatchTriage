"""Attack conditions, the trail of a request, the prompt contract and large workspaces."""
import json
import threading
import time

import pytest

from patchtriage import monitor, policy, research, review, watch
from patchtriage.webapp import continuous
from test_agent_evidence import KEY, NOTE, NVD, TEXT, Workspace, agents, model  # noqa: F401 (fixtures)
from test_agent_queue import Clock

SOURCES = {"e1": {"description": "A logged-in user can read files when the debug feature is enabled in versions 2.0 to 2.4.1."}}


@pytest.fixture
def space(tmp_path, monkeypatch, model):  # noqa: F811
    return Workspace(tmp_path, monkeypatch)


def note(**change):
    return dict(NOTE, **dict(dict(evidence_ids=["e1"]), **change))


# C01
def test_attack_conditions_are_separate_and_ask_for_confirmation():
    answer = dict(notes=[
        note(field="authentication", value="Needs a signed-in user", quote="A logged-in user can read files"),
        note(field="feature", value="The debug feature is on", quote="when the debug feature is enabled", missing="Is debug on in production?"),
        note(field="versions", value="2.0 to 2.4.1", quote="in versions 2.0 to 2.4.1"),
        note(field="versions", value="2.0 to 2.9", quote="in versions 2.0 to 2.4.1"),  # 2.9 is in no record
        note(field="system_exposure", value="open", quote="A logged-in user can read files")])
    kept = research.accept(answer, "intelligence", SOURCES)
    assert [(n.field, n.value) for n in kept] == [
        ("authentication", "Needs a signed-in user"), ("feature", "The debug feature is on"), ("versions", "2.0 to 2.4.1")]
    assert all(n.missing.endswith("?") for n in kept) and kept[1].missing == "Is debug on in production?"


def test_a_missing_condition_does_not_reject_the_answer():
    assert len(research.accept(dict(notes=[note(field="condition", value="x", quote="user can read files")]), "intelligence", SOURCES)) == 1


def test_a_condition_never_becomes_an_input_of_the_decision(space, model):
    model.complete.side_effect = lambda payload, **_: dict(notes=[
        note(field="authentication", value="Needs a local user", quote="local user can gain privileges", evidence_ids=[])])
    before = space.row("open")
    continuous.update("w", dict(action="research", cve=KEY))
    shared = continuous.vulnerability("w", "/?cve=" + KEY)["notes"]
    assert shared[0]["field"] == "authentication" and shared[0]["finding"] == ""
    assert space.row("open") == before
    with pytest.raises(ValueError):
        space.confirm("open", adopted=[dict(run=shared[0]["run"], index=0)])


# C02
def trail(space):
    return continuous.state("w", "/")["activity"]


def test_both_steps_and_reused_answers_share_one_investigation(space, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_INPUT_USD_PER_MILLION", "1")
    monkeypatch.setenv("PATCHTRIAGE_OUTPUT_USD_PER_MILLION", "1")
    usage = iter([(1000, 0), None, (1000, 0)])
    real = research.estimate
    monkeypatch.setattr(research, "estimate", lambda _: real(next(usage)))
    space.ask("open")
    space.ask("small")
    small, first = trail(space)
    assert [(s["role"], s["reused"], s["status"]) for s in first["steps"]] == [("intelligence", 0, "ok"), ("triage", 0, "ok")]
    assert [s["reused"] for s in small["steps"]] == [1, 0]
    # Unknown is not zero, and a reused answer is not paid twice.
    assert (first["cost_usd"], first["unknown"]) == ("0.001", 1) and (small["cost_usd"], small["unknown"]) == ("0.001", 0)
    assert first["target"] == "asset-open" and small["target"] == "asset-small"


def test_a_budget_that_ends_between_the_steps_is_on_record(space, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_DAILY_CALLS", "1")
    assert space.ask("open")["status"] == "budget"
    assert [(s["role"], s["status"]) for s in trail(space)[0]["steps"]] == [("intelligence", "ok"), ("triage", "budget")]


def test_a_rejected_answer_says_why(space, model):
    model.complete.side_effect = lambda **_: dict(notes=[
        note(field="product", value="x", quote="not in any record", evidence_ids=[]),
        note(field="product", value="x", evidence_ids=["f" * 64]), dict(field="product")])
    space.ask("open")
    step = trail(space)[0]["steps"][0]
    assert step["status"] == "ValueError" and json.loads(step["dropped"]) == {
        "no matching quote": 1, "unknown record": 1, "wrong format": 1}


def test_older_requests_without_a_trail_are_still_listed(space):
    space.ask("open")
    with monitor.db(space.local) as c:
        c.execute("DROP TABLE steps")
        c.execute("ALTER TABLE research DROP COLUMN dropped")
    assert [len(r["steps"]) for r in trail(space)] == [1, 1]


# C06
def test_a_changed_contract_needs_a_new_version():
    """After an intended change, raise research.PROMPT or policy.VERSION and update the value here."""
    assert (research.PROMPT, research.contract("intelligence"), research.contract("triage")) == PINNED
    assert (policy.VERSION, monitor.digest(policy.prompt())[:16]) == PINNED_POLICY


@pytest.mark.parametrize("change", [
    lambda m: m.setattr(policy, "prompt", lambda: "other criteria"),
    lambda m: m.setattr(research, "instructions", lambda role: "other prompt"),
    lambda m: m.setitem(research.VALUES, "automatable", {"yes", "no", "maybe"})])
def test_an_answer_under_an_older_contract_is_history(space, model, monkeypatch, change):
    space.ask("open")
    calls = model.complete.call_count
    change(monkeypatch)
    assert space.notes("open") == [] and space.notes("open", current=False)
    assert continuous.state("w", "/")["agents"]["waiting"] == 2
    space.ask("open")
    assert model.complete.call_count > calls


# C03
def test_a_long_history_does_not_slow_the_pages(space):
    with monitor.db(space.local) as c:
        latest = [dict(r) for r in c.execute("SELECT * FROM history")]
        for i in range(300):
            c.executemany("INSERT INTO history(id,signature,at,snapshot) VALUES(?,?,?,?)",
                          [(r["id"], str(i), r["at"], r["snapshot"]) for r in latest])
    view = continuous.state("w", "/")
    assert len(view["decisions"]) == 2 and all(r["latest"] for r in view["decisions"])
    page = continuous.vulnerability("w", "/?cve=" + KEY)
    assert sum(r["latest"] for r in page["decisions"]) == 2 and len(page["decisions"]) == 2 * 50
    assert set(page["versions"].values()) == {301}
    assert len(continuous.vulnerability("w", "/?cve=" + KEY + "&history=400")["decisions"]) == 602
    full = review.project(space.local, watch.timeline(space.local, space.assets))
    assert [r for r in full if r["latest"]] == [
        {k: v for k, v in r.items() if k != "suggested"} for r in view["decisions"]]


# C04
def test_a_slow_model_does_not_hold_up_another_workspace(tmp_path, monkeypatch, model):
    release, done, calls = threading.Event(), threading.Event(), []

    def assist(path, local, assets):
        calls.append(local)
        if local == slow:
            release.wait(10)
        else:
            done.set()
    monkeypatch.setattr(continuous, "assist", assist)
    monkeypatch.setattr(continuous.targets, "load_targets", lambda _: [])
    monkeypatch.setattr(continuous, "_busy", set())
    monkeypatch.setenv("PATCHTRIAGE_AUTO_AGENTS", "1")
    paths = [tmp_path / "sessions" / name / "targets" / "decisions.sqlite3" for name in "abcd"]
    for path in paths:
        path.parent.mkdir(parents=True)
        research.prepare(path)
    slow = paths[0]
    started = time.monotonic()
    continuous.research_all(tmp_path / "feed", threading.Event())
    assert done.wait(5) and time.monotonic() - started < 5
    for _ in range(50):
        if continuous._busy == {slow}:
            break
        time.sleep(.05)
    continuous.research_all(tmp_path / "feed", threading.Event())
    for _ in range(50):
        if len(calls) >= 7 and continuous._busy == {slow}:
            break
        time.sleep(.05)
    assert calls.count(slow) == 1  # never twice at once
    release.set()


PINNED = ("6", "209c078e02870fb2", "932e79704772e736")
PINNED_POLICY = ("1", "edc20d0f8791dfe5")
