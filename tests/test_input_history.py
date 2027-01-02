"""Changed public records, two open pages, and what may lower a decision."""
import pytest

from patchtriage import monitor, research, review, watch
from patchtriage.models import Finding
from patchtriage.webapp import continuous
from test_agent_evidence import KEY, NVD, Workspace, agents, model  # noqa: F401 (fixtures)

V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:"
RANK = ["Defer", "Scheduled", "Out-of-Cycle", "Immediate"]


@pytest.fixture
def space(tmp_path, monkeypatch, model):  # noqa: F811
    return Workspace(tmp_path, monkeypatch)


def update(space, **records):
    space.publish(**records)
    while watch.advance(space.local, space.feed):
        pass
    return space.row("open")


def versions(space):
    return [r for r in review.project(space.local, watch.timeline(space.local, space.assets)) if r["target_id"] == "open"]


def nvd(**change):
    return dict(NVD, **change)


POC = ["https://www.exploit-db.com/exploits/1"]


# B07
@pytest.mark.parametrize("before,after,key", [
    (nvd(vector=V4 + "Y"), nvd(vector=V4 + "N"), "vector"),
    (nvd(vector=V4 + "N", poc=POC), nvd(vector=V4 + "N"), "exploit_references"),
    (nvd(vector=V4 + "N", poc=POC), nvd(vector=V4 + "N", poc=POC, status="Rejected"), "exploit_references")])
def test_a_changed_record_does_not_lower_a_decision_by_itself(space, before, after, key):
    first = update(space, nvd=before)
    changed = update(space, nvd=after)
    assert changed["decision"] == first["decision"] and key in changed["held"] and changed["review"]
    assert changed["at"] > first["at"] and changed["reason"] == ["nvd"]  # the change itself is on record
    assert update(space, epss=dict(score=.1, date="2026-12-30"))["held"] == changed["held"]
    # Recording an input does not accept the other changes.
    assert space.confirm("open", auto="no")["ok"] and RANK.index(space.row("open")["decision"]) <= RANK.index(first["decision"])
    space.capture(space.assets[0], "open")  # a triage run reads the sources again
    assert space.row("open")["held"] == []


def test_the_held_value_returns_to_use_when_it_is_published_again(space):
    update(space, nvd=nvd(vector=V4 + "Y"))
    assert update(space, nvd=nvd(vector=V4 + "N"))["held"]
    assert update(space, nvd=nvd(vector=V4 + "Y"))["held"] == []


def test_cisa_changes_are_held_too_and_raises_apply_at_once(space):
    def cisa(auto, poc="none"):
        return dict(ssvc=dict(Exploitation=poc, Automatable=auto), title="t", product="p", url="", vendor="", names=[])
    low = update(space, cve=cisa("no"))
    assert not low["held"]  # the first published value replaces the conservative default
    high = update(space, cve=cisa("yes", "poc"))
    assert RANK.index(high["decision"]) > RANK.index(low["decision"]) and not high["held"]
    held = update(space, cve=cisa("no"))
    assert held["decision"] == high["decision"] and held["held"]


def test_only_the_change_that_lowers_the_result_is_held(space):
    watch.capture(space.local, space.feed, space.assets[0], [Finding(
        key="k", vuln_id=KEY, package={"name": "demo", "version": "1"},
        asset={"identifier": "h", "system_exposure": "open", "mission_impact": "mef_failure", "safety_impact": "critical"})])
    first = update(space, nvd=nvd(vector=V4 + "N", poc=POC))
    both = update(space, nvd=nvd(vector=V4 + "Y"))  # the vector raises it, the lost exploit lowers it
    assert both["held"] == ["exploit_references"] and RANK.index(both["decision"]) > RANK.index(first["decision"])
    assert [m["used"] for m in both["metrics"] if m["key"] == "vector"] == [V4 + "Y"]


def test_used_and_published_metrics_are_told_apart(space):
    row = update(space, nvd=nvd(vector=V4 + "N", cwes=["CWE-79"]))
    metrics = {m["key"]: m for m in row["metrics"]}
    assert metrics["vector"] == dict(key="vector", used=V4 + "N", published=V4 + "N", source="NVD feed", differs=False)
    space.assets[0]["input_revision"] = 1
    watch.capture(space.local, space.feed, space.assets[0], [Finding(
        key="k", vuln_id=KEY, package={"name": "demo", "version": "1"}, asset={"identifier": "h", "system_exposure": "open"},
        enrichment=dict(nvd_cvss_vector=V4 + "Y", cwe_ids=["CWE-79"]))])
    metrics = {m["key"]: m for m in space.row("open")["metrics"]}
    assert (metrics["vector"]["used"], metrics["vector"]["published"]) == (V4 + "Y", V4 + "N")
    assert metrics["vector"]["source"] == "triage run" and metrics["vector"]["differs"] and not metrics["cwe"]["differs"]


def test_an_older_history_row_is_still_readable(space):
    with monitor.db(space.local) as c:
        c.execute("UPDATE history SET snapshot=json_remove(snapshot,'$.held','$.metrics')")
    assert space.row("open")["held"] == [] and space.row("open")["metrics"] == []


# B08
def test_a_github_change_only_expires_suggestions(space, monkeypatch):
    for asset in ("open", "small"):
        space.ask(asset)
    before = versions(space)
    assert continuous.state("w", "/")["agents"]["waiting"] == 0
    update(space, github=dict(description="New advisory text", title="t", alias="GHSA-x", url=""))
    assert [r["at"] for r in versions(space)] == [r["at"] for r in before]
    assert space.notes("open") == space.notes("small") == [] and space.badges() == set()
    assert continuous.state("w", "/")["agents"]["waiting"] == 2
    assert space.ask("open")["status"] == "ok" and space.notes("open")


# B09
def test_the_second_of_two_open_pages_sees_the_first_review(space):
    row = space.row("open")
    assert space.confirm("open", reach="reachable", evidence="first analyst")["ok"]
    late = space.confirm("open", at=row["at"], seen=row["review_seq"], reach="unreachable", evidence="second analyst")
    assert late["ok"] is False and late["conflict"]["evidence"] == "first analyst" and late["conflict"]["reach"] == "reachable"
    assert space.row("open")["reach"] == "reachable"
    # Having seen it, the second analyst may replace it. Both stay readable.
    assert space.confirm("open", seen=late["conflict"]["seq"], at=late["conflict"]["at"], reach="unreachable", evidence="second analyst")["ok"]
    assert [r["evidence"] for r in space.row("open")["reviews"]] == ["second analyst", "first analyst"]


def test_a_review_that_changed_the_decision_is_a_conflict_too(space):
    row = space.row("open")
    space.confirm("open", auto="no", evidence="first analyst")
    late = space.confirm("open", at=row["at"], seen=row["review_seq"], auto="yes", evidence="second")
    assert late["conflict"]["auto"] == "no" and late["conflict"]["at"] == space.row("open")["at"] != row["at"]
    for seen in (None, "0", True):
        with pytest.raises(ValueError):
            space.confirm("open", seen=seen)


# B10
def test_an_edit_is_refused_while_a_removed_kev_entry_is_held(space):
    kev = dict(vendor="v", product="p", added="2026-01-01", description="d", url="", title="t")
    update(space, kev=kev)
    held = update(space, kev=None)
    assert held["withdrawn"] and "outcomes" not in held
    with pytest.raises(ValueError, match="KEV"):
        space.confirm("open", auto="no")
    assert space.row("open")["at"] == held["at"] and space.row("open")["reviews"] == []
    assert space.confirm("open", reach="reachable")["ok"]  # reachability does not touch the held inputs
    back = update(space, kev=kev)
    assert not back["withdrawn"] and back["kev"] and "automatable" in back["missing"]


def test_research_is_not_queued_for_inputs_that_cannot_be_edited(space):
    update(space, kev=dict(vendor="v", product="p", added="2026-01-01", description="d", url="", title="t"))
    update(space, kev=None)
    assert continuous.state("w", "/")["agents"]["waiting"] == 0
    assert research.remaining(space.local) == 50
