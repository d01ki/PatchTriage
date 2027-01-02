"""Which suggestion belongs to which asset, and what an analyst may adopt."""
import json
from datetime import datetime, timedelta
from unittest.mock import Mock

import pytest

from patchtriage import monitor, research, review, watch
from patchtriage.models import Finding
from patchtriage.webapp import continuous

KEY = "CVE-2026-1000"
TEXT = "A local user can gain privileges when the debug feature is enabled."
NVD = dict(description=TEXT, poc=[], vector="", cwes=[], status="Analyzed")
NOTE = dict(confidence="medium", assumptions="", missing="", quote="local user can gain privileges")


@pytest.fixture(autouse=True)
def agents(monkeypatch):
    for key, value in (("AGENTS", "1"), ("AI_PROVIDER", "openai"), ("AI_MODEL", "test"), ("DAILY_CALLS", "50")):
        monkeypatch.setenv("PATCHTRIAGE_" + key, value)
    monkeypatch.setenv("OPENAI_API_KEY", "test")


@pytest.fixture
def model(monkeypatch):
    """Answers system_exposure and automatable from the exposure it was sent."""
    def complete(payload, **_):
        data = json.loads(payload)
        ids = dict(evidence_ids=sorted(data["public_records"])[:1])
        if "exposure" not in data:
            return {"notes": [dict(NOTE, **ids, field="condition", value="Needs a shell account")]}
        return {"notes": [dict(NOTE, **ids, field="system_exposure", value=data["exposure"]),
                          dict(NOTE, **ids, field="automatable", value="no")]}
    fake = Mock(usage=None)
    fake.complete.side_effect = complete
    monkeypatch.setattr("patchtriage.triage.providers.make_provider", lambda *_, **__: fake)
    return fake


class Workspace:
    """Two assets with the same CVE and a different exposure."""
    def __init__(self, tmp, monkeypatch):
        monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp))
        self.feed, self.local = continuous.feed(), tmp / "local.db"
        self.feed.parent.mkdir(parents=True, exist_ok=True)
        monitor.initialize(self.feed)
        self.publish(nvd=NVD)
        self.assets = [dict(id=x, name="asset-" + x) for x in ("open", "small")]
        for asset in self.assets:
            self.capture(asset, asset["id"])
        monkeypatch.setattr(continuous, "private", lambda _: self.local)
        monkeypatch.setattr(continuous.targets, "load_targets", lambda _: self.assets)

    def publish(self, **records):
        for source, value in records.items():
            assert monitor.sync(self.feed, source, lambda *_: {KEY: value} if value else {"CVE-2026-9999": dict(title="other", added="2026-01-01")} if source == "kev" else {KEY: None})

    def capture(self, asset, exposure):
        watch.capture(self.local, self.feed, asset, [Finding(
            key="k", vuln_id=KEY, package={"name": "demo", "version": "1"},
            asset={"identifier": "secret-host", "system_exposure": exposure})])

    def row(self, asset):
        rows = review.project(self.local, watch.timeline(self.local, self.assets), detail=True)
        return next(r for r in rows if r["latest"] and r["target_id"] == asset)

    def ask(self, asset):
        return continuous.update("w", dict(action="research", cve=KEY, id=self.row(asset)["id"]))

    def notes(self, asset, current=True):
        ident = self.row(asset)["id"]
        return [n for n in continuous.vulnerability("w", "/?cve=" + KEY)["notes"]
                if n["role"] == "triage" and n["finding"] == ident and n["current"] is current]

    def offered(self, asset):
        return [n["value"] for n in self.notes(asset) if n["field"] == "system_exposure"]

    def badges(self):
        return {r["target_id"] for r in continuous.state("w", "/")["decisions"] if r.get("suggested")}

    def confirm(self, asset, **change):
        row = self.row(asset)
        body = dict(action="review", id=row["id"], at=row["at"], seen=row["review_seq"], reach="unknown",
                    evidence="Checked with the platform team, ticket 42")
        return continuous.update("w", dict(body, **change))


@pytest.fixture
def space(tmp_path, monkeypatch, model):
    return Workspace(tmp_path, monkeypatch)


# A01
def test_each_asset_shows_its_own_suggestion(space, model):
    assert space.badges() == set()
    sent = []
    for asset in ("open", "small", "open"):
        before = model.complete.call_count
        space.ask(asset)
        sent.append(model.complete.call_count - before)
        assert space.offered(asset) == [asset]
    assert sent == [2, 1, 0]  # public research is shared and a repeated question is not paid twice
    assert space.offered("open") == ["open"] and space.offered("small") == ["small"]
    assert space.badges() == {"open", "small"}
    assert "secret-host" not in str(model.complete.call_args_list) and space.row("open")["id"] not in str(model.complete.call_args_list)


def test_an_asset_without_research_shows_none(space):
    space.ask("open")
    assert space.badges() == {"open"} and space.notes("small") == []
    # What the page shows without an asset is the same for every asset.
    shared = [n for n in continuous.vulnerability("w", "/?cve=" + KEY)["notes"] if not n["finding"]]
    assert {n["role"] for n in shared} == {"intelligence"}


def test_an_answer_from_an_older_database_is_history_only(space):
    space.ask("open")
    with monitor.db(space.local) as c:
        c.execute("DROP TABLE steps")
        c.execute("ALTER TABLE research DROP COLUMN inputs")
    notes = continuous.vulnerability("w", "/?cve=" + KEY)["notes"]
    assert notes and not any(n["current"] for n in notes) and space.badges() == set()


# A02
def test_outdated_evidence_cannot_be_adopted(space, monkeypatch):
    def outdated(change, asset="open"):
        space.ask(asset)
        note = next(n for n in space.notes(asset) if n["field"] == "automatable")
        change()
        assert space.notes(asset) == [] and asset not in space.badges()
        with pytest.raises(ValueError):
            space.confirm(asset, auto="no", adopted=[dict(run=note["run"], index=note["index"])])
        old = [n for n in continuous.vulnerability("w", "/?cve=" + KEY)["notes"] if not n["current"]]
        assert note["run"] in {n["run"] for n in old} and all(n["at"] for n in old)
    outdated(lambda: space.publish(nvd=dict(NVD, description=TEXT + " Updated.")))
    outdated(lambda: space.capture(space.assets[0], "controlled"))
    outdated(lambda: monkeypatch.setenv("PATCHTRIAGE_AI_MODEL", "other"))
    with monitor.db(space.feed) as c:
        c.execute("DELETE FROM evidence WHERE source='nvd'")
    assert space.notes("open") == []


def test_an_expired_lookup_is_not_current_and_is_not_fetched_by_a_page(space, monkeypatch):
    with monitor.db(space.feed) as c:
        c.execute("DELETE FROM evidence")
    get = Mock(return_value={"vulnerabilities": [{"cve": dict(id=KEY, published="2026", descriptions=[dict(lang="en", value=TEXT)])}]})
    monkeypatch.setattr(monitor, "get", get)
    space.ask("open")
    assert space.offered("open") == ["open"] and get.call_count == 1
    later = datetime.now(monitor.UTC) + timedelta(days=8)
    monkeypatch.setattr(research, "now", lambda: later)
    assert space.offered("open") == [] and space.badges() == set() and get.call_count == 1
    # The page still shows the old record, and says that it is old.
    assert continuous.vulnerability("w", "/?cve=" + KEY)["feeds"]["nvd"]["expired"]


def test_only_the_intelligence_answer_of_this_run_is_handed_over(space, model, monkeypatch):
    space.ask("open")
    monkeypatch.setenv("PATCHTRIAGE_AI_MODEL", "other")
    answer = model.complete.side_effect

    def reject_first(payload, **kw):
        return answer(payload, **kw) if "exposure" in json.loads(payload) else {"notes": []}
    model.complete.side_effect = reject_first
    space.ask("open")
    assert json.loads(model.complete.call_args.kwargs["payload"])["intelligence_notes"] == []


def test_an_asset_changed_during_research_gets_no_suggestion(space, model):
    answer = model.complete.side_effect

    def change(payload, **kw):
        if "exposure" in json.loads(payload):
            space.capture(space.assets[0], "small")
        return answer(payload, **kw)
    model.complete.side_effect = change
    assert space.ask("open") == {"notes": [], "status": "changed"}
    assert space.notes("open") == [] and space.badges() == set()


# A03
def test_an_adopted_suggestion_is_stored_apart_from_the_analysts_evidence(space):
    space.ask("open")
    note = next(n for n in space.notes("open") if n["field"] == "automatable")
    adopted = [dict(run=note["run"], index=note["index"])]

    def raw():
        with monitor.db(space.local) as c:
            return [tuple(r) for r in c.execute("SELECT id,raw FROM watched ORDER BY id")]
    before = raw(), watch.timeline(space.local, space.assets)
    for evidence in ("", note["quote"], '"' + note["quote"].upper() + '".', "no"):
        with pytest.raises(ValueError):
            space.confirm("open", auto="no", adopted=adopted, evidence=evidence)
    for wrong in (dict(auto="yes"), dict(auto=""), dict(auto="no", id=space.row("small")["id"], at=space.row("small")["at"])):
        with pytest.raises(ValueError):
            space.confirm("open", **dict(dict(adopted=adopted), **wrong))
    with pytest.raises(ValueError):
        space.confirm("open", auto="no", adopted=[dict(run=note["run"], index=99)])
    assert before == (raw(), watch.timeline(space.local, space.assets))
    space.confirm("open", auto="no", adopted=adopted)
    row = space.row("open")
    assert "A:No" in row["path"] and row["evidence"] == "Checked with the platform team, ticket 42"
    assert [(a["run"], a["note"], a["evidence_ids"], a["quote"]) for a in row["reviews"][0]["adopted"]] == [
        (note["run"], note["index"], note["evidence_ids"], note["quote"])]
    # The stored inputs alone give the same path again.
    from patchtriage.ssvc import assess
    last = watch.timeline(space.local, space.assets)[0]
    assert assess(Finding.model_validate(last["inputs"])).decision_path == row["path"]


def test_a_review_without_ai_still_works(space, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_AGENTS", "0")
    space.confirm("open", auto="no")
    assert "A:No" in space.row("open")["path"] and space.row("open")["reviews"][0]["adopted"] == []


# A04
SOURCES = {"e1": {"description": TEXT, "title": "x"}, "k1": {"vendor": "Acme", "product": "Gateway", "description": "Used at the edge"}}
GOOD = dict(NOTE, field="automatable", value="no", evidence_ids=["e1"])
ASK = dict(NOTE, field="question", value="What?", quote="some quoted words")


@pytest.mark.parametrize("ids", [["missing"], ["e1", "missing"]])
def test_a_question_with_an_unknown_record_is_dropped_alone(ids):
    kept = research.accept({"notes": [dict(ASK, evidence_ids=ids), GOOD]}, "triage", SOURCES)
    assert [n.field for n in kept] == ["automatable"]
    with pytest.raises(ValueError, match="no note"):
        research.accept({"notes": [dict(ASK, evidence_ids=ids)] * 2}, "triage", SOURCES)


def test_a_question_without_a_quote_is_kept():
    kept = research.accept({"notes": [dict(ASK, quote="", evidence_ids=[])]}, "triage", SOURCES)
    assert kept[0].value == "What?"


# B11
@pytest.mark.parametrize("record,quote,expected", [
    ("There is no automation possible for this issue.", "automation possible for this", True),
    ("There is no automation possible for this issue.", "no automation possible", True),
    ("Exploitable only if the debug port is open.", "the debug port is open", True),
    ("It cannot be automated. An attacker sends one request.", "An attacker sends one request", False),
])
def test_a_matching_quote_is_not_called_a_confirmed_meaning(record, quote, expected):
    sources = {"e1": {"description": record}}
    note, = research.accept({"notes": [dict(NOTE, field="automatable", value="yes", quote=quote, evidence_ids=["e1"])]},
                            "triage", sources)
    assert note.value == "yes"  # words alone never flip an answer
    assert bool(research.caution(note, sources)) is expected


# B12
def test_product_knowledge_needs_a_quote_from_the_kev_record(tmp_path):
    path = tmp_path / "w.db"
    records = {"kev": dict(evidence_id="k1", vendor="Acme", product="Gateway", description="Used at the network edge"),
               "nvd": dict(evidence_id="e1", description="Installed on laptops of all users")}
    fake = Mock(usage=None)
    note = dict(NOTE, field="placement", evidence_ids=["k1", "e1"])
    fake.complete.return_value = {"notes": [dict(note, value="Laptops", quote="Installed on laptops")]}
    notes, _ = research.attempt(path, KEY, records, None, fake)
    assert notes[0]["evidence_ids"] == ["e1"] and research.product_notes(path, records) == []
    records["nvd"]["evidence_id"] = "e2"
    fake.complete.return_value = {"notes": [dict(note, evidence_ids=["k1", "e2"], value="Edge", quote="at the network edge")]}
    research.attempt(path, KEY, records, None, fake)
    assert [(n["placement"], n["quote"]) for n in research.product_notes(path, records)] == [("Edge", "at the network edge")]
    records["kev"]["product"] = "Gateway Pro"
    assert research.product_notes(path, records) == []
