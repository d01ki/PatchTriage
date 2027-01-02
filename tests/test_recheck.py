"""The daily SBOM check: what it sends, adds, and never touches. No network."""
import json
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from patchtriage import monitor, recheck, review, targets, watch
from patchtriage.ingest import sbom
from patchtriage.webapp import continuous, runner

SESSION = "a" * 32
OLD, NEW = "CVE-2026-1000", "CVE-2026-2000"


def vuln(key, name="demo", **extra):
    return dict(id="GHSA-" + key[-4:], aliases=[key], summary="example", affected=[dict(
        package=dict(name=name, ecosystem="npm"),
        ranges=[dict(type="SEMVER", events=[dict(introduced="0"), dict(fixed="2.0.0")])])], **extra)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A triaged asset, a fake OSV and enrichment that reaches no service."""
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("PATCHTRIAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("PATCHTRIAGE_SBOM_RECHECK", "1")
    monkeypatch.setattr(continuous, "ACTIVE", True)
    monkeypatch.setattr(continuous, "_check_now", set())
    monitor.initialize(continuous.feed())

    class World:
        known, sent, enriched, down = [vuln(OLD)], [], [], False

        def handler(self, request):
            if self.down:
                return httpx.Response(503)
            if request.url.path.endswith("querybatch"):
                queries = json.loads(request.content)["queries"]
                self.sent.append(queries)
                return httpx.Response(200, json=dict(results=[
                    dict(vulns=[dict(id=v["id"]) for v in self.known]) for _ in queries]))
            wanted = request.url.path.rsplit("/", 1)[1]
            return httpx.Response(200, json=next(v for v in self.known if v["id"] == wanted))

        def rows(self):
            local = continuous.private(SESSION)
            return [r for r in review.project(local, watch.timeline(local, targets.load_targets(SESSION)))
                    if r["latest"]]

        def run(self):
            import threading
            continuous.recheck_sboms(continuous.feed(), threading.Event())

        def age(self, days=2):
            """Pretend the last triage run and check happened some days ago."""
            for path in targets.targets_dir(SESSION).glob("*summary*.json"):
                data = json.loads(path.read_text())
                path.write_text(json.dumps(dict(data, assessed_at=time.time() - days * 86400)))
            past = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            with monitor.db(continuous.private(SESSION)) as c:
                recheck_table = c.execute("SELECT 1 FROM sqlite_master WHERE name='rechecks'").fetchone()
                if recheck_table:
                    c.execute("UPDATE rechecks SET next=?, attempt=?", (past, past))

    state = World()
    real = httpx.Client
    monkeypatch.setattr(sbom.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(state.handler), **kw))

    def enrich(findings, **_):
        state.enriched.append([f.vuln_id for f in findings])
    monkeypatch.setattr("patchtriage.enrich.clients.enrich", enrich)
    monkeypatch.setattr("patchtriage.assess.enrich", enrich)
    target = targets.add_target("shop", workspace_id=SESSION, system_exposure="open")
    document = dict(bomFormat="CycloneDX", specVersion="1.5", components=[
        dict(type="library", name="demo", version="1.0.0", purl="pkg:npm/demo@1.0.0")])
    targets.save_source(target["id"], json.dumps(document), "cyclonedx", SESSION)
    state.id = target["id"]
    state.triage = lambda: runner.run_target(targets.get_target(state.id, SESSION), workspace_id=SESSION)
    state.triage()
    state.sent.clear()
    state.enriched.clear()
    return state


def check_state():
    return recheck.previous(continuous.private(SESSION), targets.load_targets(SESSION)[0])


def test_a_cve_published_after_the_triage_run_reaches_triage(world):
    before = world.rows()[0]
    review.confirm(continuous.private(SESSION), continuous.feed(), before["id"], before["at"], "unreachable",
                   "firewall rule 12", {(world.id, targets.load_targets(SESSION)[0]["input_revision"])},
                   code_path="not_called")
    report = targets.load_current_report(world.id, SESSION)
    world.known = [vuln(OLD), vuln(NEW)]
    world.age()
    world.run()
    rows = {r["cve"]: r for r in world.rows()}
    assert set(rows) == {OLD, NEW}
    assert rows[NEW]["discovered"] and rows[NEW]["exposure"] == "open" and not rows[OLD]["discovered"]
    # The analyst's review, the report and the known finding are untouched.
    assert rows[OLD]["evidence"] == "firewall rule 12" and rows[OLD]["at"] == before["at"]
    assert targets.load_current_report(world.id, SESSION) == report
    assert world.enriched == [["CVE-2026-2000"]]
    assert check_state()["state"] == "ok" and check_state()["found"] == 1
    # The next triage run owns the finding, so the marker disappears.
    world.triage()
    assert {r["cve"]: r["discovered"] for r in world.rows()} == {OLD: "", NEW: ""}


def test_only_packages_are_sent_and_not_before_a_day_has_passed(world):
    world.run()
    assert world.sent == []  # the triage run asked OSV moments ago
    world.age()
    world.run()
    world.run()
    assert world.sent == [[{"package": {"purl": "pkg:npm/demo@1.0.0"}}]]


def test_a_missing_cve_is_not_treated_as_fixed(world):
    world.known = []
    world.age()
    world.run()
    assert [r["cve"] for r in world.rows()] == [OLD]


def test_an_unreachable_osv_is_retried_later_and_never_counts_as_a_check(world):
    world.known, world.down = [vuln(OLD), vuln(NEW)], True
    world.age()
    world.run()
    last = check_state()
    assert last["state"] == "partial" and last["success"] is None
    wait = datetime.fromisoformat(last["next"]) - datetime.fromisoformat(last["attempt"])
    assert wait == timedelta(hours=1)
    world.down = False
    world.run()
    assert world.sent == []  # not before the retry time
    world.age()
    world.run()
    assert check_state()["state"] == "ok" and len(world.rows()) == 2


def test_a_finding_whose_enrichment_fails_is_not_lost(world, monkeypatch):
    world.known = [vuln(OLD), vuln(NEW)]
    world.age()

    def broken(*_, **__):
        raise RuntimeError("demo 1.0.0")
    with monkeypatch.context() as m:
        m.setattr("patchtriage.enrich.clients.enrich", broken)
        world.run()
    assert check_state()["state"] == "failed" and len(world.rows()) == 1
    world.age()
    world.run()
    assert len(world.rows()) == 2


def test_an_unresolved_range_does_not_repeat_a_finding(world):
    """A version picked from a range moves with each release of the package."""
    package = dict(name="demo", ecosystem="npm", version="1.4.0")
    assert recheck._identity(OLD, package, "latest") == recheck._identity(OLD, dict(package, version="1.5.0"), "latest")
    assert recheck._identity(OLD, package, "") != recheck._identity(OLD, dict(package, version="1.5.0"), "")


def test_assets_that_cannot_be_checked_are_named_not_sent(world):
    scan = targets.add_target("host", workspace_id=SESSION)
    targets.save_source(scan["id"], "{}", "trivy", SESSION)
    idle = targets.add_target("new", workspace_id=SESSION)
    targets.save_source(idle["id"], "{}", "spdx", SESSION)
    targets.add_target("empty", workspace_id=SESSION)
    # Changing the context makes the stored result stale until triage runs again.
    targets.update_target_inputs(world.id, SESSION, system_exposure="small")
    world.age()
    world.run()
    assert world.sent == []
    view = continuous.state(SESSION, "/api/monitor")
    assert {r["name"]: r["state"] for r in view["rechecks"]} == {
        "shop": "not_triaged", "host": "scan_file", "new": "not_triaged", "empty": "no_sbom"}


def test_off_by_default_and_check_now(world, monkeypatch):
    continuous.update(SESSION, dict(action="recheck"))
    world.run()
    assert len(world.sent) == 1  # the user asked, so the daily interval does not apply
    continuous.update(SESSION, dict(action="recheck"))
    world.run()
    assert len(world.sent) == 1  # at most once a minute
    monkeypatch.delenv("PATCHTRIAGE_SBOM_RECHECK")
    assert not recheck.enabled()
    with pytest.raises(ValueError):
        continuous.update(SESSION, dict(action="recheck"))
    assert continuous.state(SESSION, "/api/monitor")["settings"]["recheck"] is False


def test_a_check_cut_off_by_a_restart_is_not_shown_as_running(world):
    local = continuous.private(SESSION)
    recheck.setup(local)
    now = datetime.now(timezone.utc)
    recheck._record(local, targets.load_targets(SESSION)[0], state="running", attempt=now.isoformat(),
                    next=(now + timedelta(hours=1)).isoformat())
    recheck.interrupted(local)
    assert check_state()["state"] == "failed"


@pytest.mark.parametrize("status,state", [(503, "partial"), (404, "ok")])
def test_a_registry_outage_is_not_a_complete_check(world, monkeypatch, status, state):
    """A package that the registry does not know stays uncheckable; an outage is retried."""
    document = dict(bomFormat="CycloneDX", specVersion="1.5", components=[
        dict(type="library", name="demo", version="^1.0.0", purl="pkg:npm/demo")])
    targets.save_source(world.id, json.dumps(document), "cyclonedx", SESSION)
    osv = world.handler
    monkeypatch.setattr(world, "handler", lambda request: httpx.Response(status)
                        if request.url.host == "registry.npmjs.org" else osv(request))
    world.triage()
    world.age()
    world.run()
    assert check_state()["state"] == state and check_state()["unchecked"] == 1


@pytest.mark.parametrize("versions,coverage", [(["1.0.0"], "full"), (["1.0.0", ""], "partial"), (["", ""], "none")])
def test_a_finished_check_says_how_much_it_covered(world, versions, coverage):
    """Nothing new among checked packages is not the same as nothing checked."""
    document = dict(bomFormat="CycloneDX", specVersion="1.5", components=[
        dict(type="library", name=f"demo{i}", version=v, purl=f"pkg:generic/demo{i}") for i, v in enumerate(versions)])
    targets.save_source(world.id, json.dumps(document), "cyclonedx", SESSION)
    world.known = []
    world.triage()
    world.age()
    world.run()
    row = continuous.state(SESSION, "/api/monitor")["rechecks"][0]
    assert (row["state"], row["coverage"], row["found"]) == ("ok", coverage, 0)
    assert row["checked"] == sum(map(bool, versions)) and row["unchecked"] == sum(not v for v in versions)
    sent = len(world.sent)
    world.run()  # a package without a version stays that way: no hourly retry
    assert len(world.sent) == sent and check_state()["next"] > (datetime.now(timezone.utc) + timedelta(hours=23)).isoformat()


def test_a_check_from_an_older_database_has_no_coverage(world):
    world.age()
    world.run()
    with monitor.db(continuous.private(SESSION)) as c:
        c.execute("ALTER TABLE rechecks DROP COLUMN checked")
    assert continuous.state(SESSION, "/api/monitor")["rechecks"][0]["coverage"] == ""


def test_a_package_whose_query_failed_counts_as_not_checked(world):
    """An outage must not read as an SBOM without packages."""
    world.triage()
    world.age()
    world.down = True
    world.run()
    row = continuous.state(SESSION, "/api/monitor")["rechecks"][0]
    assert (row["state"], row["coverage"], row["checked"], row["unchecked"]) == ("partial", "none", 0, 1)
