"""Acceptance cases A01 to A18 of evidence-aware triage. Synthetic data, no network."""
import json
import socket
import subprocess
import sys
from datetime import datetime, timedelta

import pytest

import baseline
from evidence_workspace import BUILD, CVE, DESK, LIB, SHOP, Workspace, details, document, evidence, finding
from patchtriage import (applicability, deployment, evaluation, feeds, monitor, policy, reachability, research, review, targets,
                         vex, watch)
from patchtriage.webapp import continuous

LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
CLIENT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
OUTAGE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def refuse(*_, **__):
        raise AssertionError("no network in acceptance tests")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    for key in ("PATCHTRIAGE_AGENTS", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def space(tmp_path, monkeypatch):
    return Workspace(tmp_path, monkeypatch)


def ask(space, **body):
    return continuous.update(space.session, body)


def route(**more):
    return dict(dict(id="r1", origin="external", entry="/upload", function="parse", cves=[CVE], allowed="yes", code_path="called",
                     input_control="yes", evidence=["n1"]), **more)


NETWORK = evidence("n1", "network")
ALL = dict(external="yes", internal="yes", local="yes", user_action="yes")


def test_a01_intelligence_works_without_any_asset(space):
    space.kev()
    view = continuous.state(space.session, "/api/monitor")
    assert view["items"][0]["cve"] == CVE and view["decisions"] == view["assets"] == view["excluded"] == []
    # Not synchronized, not registered and zero stay different answers.
    assert view["runs"]["kev"]["success"] and not view["runs"]["nvd"].get("success")
    empty = space.asset("registered")
    view = continuous.state(space.session, "/api/monitor")
    assert [a["id"] for a in view["assets"]] == [empty] and view["decisions"] == []


def test_a02_only_the_affected_version_is_in_the_queue(space):
    def sbom(version):
        return dict(bomFormat="CycloneDX", specVersion="1.5", components=[
            dict(type="library", name="parser", version=version, purl=f"pkg:npm/parser@{version}")])
    a = space.asset("product A", finding(), sbom=sbom("1.2.0"))
    b = space.asset("product B", sbom=sbom("1.3.0"))
    assert [r["target_id"] for r in space.rows()] == [a]
    seen = continuous.vulnerability(space.session, "/?cve=" + CVE)["elsewhere"]
    assert [(r["target_id"], r["version"]) for r in seen] == [(b, "1.3.0")]
    assert seen[0]["sbom"] == targets.get_target(b, space.session)["source_sha256"] and seen[0]["at"]


def test_a03_a_statement_does_not_spread(space):
    match = space.asset("desk", finding(), record=details())
    other = space.asset("other build", finding(), record=details(build="c"))
    shop = space.asset("other product", finding(), record=details(SHOP, "a"))
    unknown = space.asset("no product", finding())
    version = space.asset("unknown version", finding(version="", purl="pkg:npm/parser"), record=details())
    space.approve(document())
    level = {r["target_id"]: (r["applicability"]["statements"][0]["level"], len(r["applicability"]["candidates"])) for r in space.rows()}
    assert level == {match: ("exact", 1), other: ("mismatch", 0), shop: ("other", 0), unknown: ("insufficient", 0),
                     version: ("insufficient", 0)}
    assert any("another build" in g for g in space.row(other)["applicability"]["gaps"])


@pytest.mark.parametrize("text,reason", [
    (document(justification=""), "justification or an impact_statement"),
    (document("affected", action_statement=""), "action_statement"),
    (document(author=""), "author is required"),
    (document(at="2026-12-01"), "timestamp"),
    (document(version=None), "version must be"),
    (document(status="safe"), "status must be one of"),
    ("{" * 30, "nested"),
    ('{"bomFormat":"CycloneDX"}', "not supported yet"),
])
def test_a04_an_incomplete_document_is_refused_with_the_reason(space, text, reason):
    answer = ask(space, action="vex_add", text=text)
    assert not answer["ok"] and reason in " ".join(answer["errors"])
    assert vex.documents(space.path) == []


def test_a04_nothing_is_excluded_without_an_approved_exact_match(space):
    asset = space.asset("desk", finding(), record=details())
    body = space.body(asset)
    assert "No approved evidence" in ask(space, action="exclude", **body)["errors"][0]
    key = vex.add(space.path, document())
    row = space.row(asset)
    assert row["applicability"]["status"] == "unknown" and not row["applicability"]["candidates"]
    assert any("not approved" in g for g in row["applicability"]["gaps"])
    offered = [row["applicability"]["statements"][0]["key"]]
    assert not ask(space, action="exclude", **dict(body, candidates=offered))["ok"]
    with pytest.raises(vex.Invalid):
        vex.decide(space.path, key, True, "Analyst", "")  # where it came from is required
    vex.decide(space.path, key, True, "Analyst", "Vendor portal")
    for missing in ("evidence", "approver", "expires"):
        assert not ask(space, action="exclude", **space.body(asset, **{missing: ""}))["ok"]
    assert space.decided(asset) == ("unknown", False)


def test_a05_an_approved_match_moves_to_the_history_and_not_to_defer(space):
    asset = space.asset("desk", finding(exposure="small"), record=details())
    other = space.asset("shop", finding(exposure="small"), record=details(SHOP, "a"))
    space.approve(document())
    before = {r["id"]: (r["decision"], r["path"]) for r in space.rows()}
    assert {d for d, _ in before.values()} == {"Defer"}
    assert ask(space, action="exclude", **space.body(asset))["ok"]
    rows = space.rows()
    assert {r["id"]: (r["decision"], r["path"]) for r in rows} == before
    assert [r["target_id"] for r in rows if not r["excluded"]] == [other]
    kept = continuous.state(space.session, "/")["excluded"]
    assert len(kept) == 1
    assert {k: kept[0][k] for k in ("status", "state", "approver", "version", "target")} == dict(
        status="not_affected", state="active", approver="Analyst", version="1.2.0", target="desk")
    assert kept[0]["expires"] and kept[0]["evidence"] and kept[0]["basis"]["candidates"][0]["issuer"] == "Example Vendor"


def excluded_pair(space):
    one = space.asset("desk one", finding(), record=details())
    two = space.asset("desk two", finding(), record=details(SHOP, "a"))
    space.approve(document())
    space.approve(document(product=SHOP, build="a", ident="urn:vex:2"))
    for asset in (one, two):
        space.exclude(asset)
        assert space.decided(asset) == ("not_affected", True)
    return one, two


@pytest.mark.parametrize("change,reason", [
    ("withdraw", "withdrawn or replaced"), ("replace", "withdrawn or replaced"), ("build", "product or build"),
    ("conflict", "another says it does not apply"), ("expire", "review date"), ("sbom", "")])
def test_a06_only_the_affected_exclusion_is_reopened(space, change, reason):
    one, two = excluded_pair(space)
    now = None
    if change == "withdraw":
        key = next(d["hash"] for d in vex.documents(space.path) if d["id"] == "urn:vex:1")
        vex.decide(space.path, key, False, "Analyst", note="The vendor corrected it", seen="approved")
    elif change == "replace":
        vex.add(space.path, document(version=2))
    elif change == "build":
        space.details(one, details(build="c"))
    elif change == "conflict":
        space.approve(document("affected", ident="urn:vex:3", author="Another issuer"))
    elif change == "expire":
        with monitor.db(space.path) as c:
            c.execute("UPDATE determinations SET expires=? WHERE target=?", ("2026-01-01T00:00:00+00:00", one))
    elif change == "sbom":  # the recorded digest shows that it is still the same build
        targets.save_source(one, json.dumps(dict(bomFormat="CycloneDX", specVersion="1.5", components=[])), "cyclonedx",
                            workspace_id=space.session)
        space.capture(one, finding())
        assert space.decided(one) == ("not_affected", True)
        return
    row = space.row(one, now=now)
    assert not row["excluded"] and row["review"] and reason in " ".join(row["reopened"]["why"])
    assert row["applicability"]["status"] == ("conflict" if change == "conflict" else "unknown")
    assert space.decided(two) == ("not_affected", True)
    old = [d for d in evaluation.excluded(space.path, space.assets) if d["target_id"] == one]
    assert [(d["state"], d["approver"], d["evidence"]) for d in old] == [
        ("reopened", "Analyst", "Compared the build hash with the release page")]


def test_a06_a_changed_setting_reopens_only_what_depends_on_it(space):
    def record(enabled, unrelated="a note"):
        return details(components=[dict(component=LIB, cves=[CVE], feature="Upload", feature_enabled=enabled, evidence=["e1"]),
                                   dict(component="something-else", feature=unrelated)], evidence=[evidence()])
    asset = space.asset("desk", finding(), finding("second", cve="CVE-2026-1001"), record=record("no"))
    space.exclude(asset)
    space.details(asset, record("no", "another note"))
    assert space.decided(asset) == ("not_affected", True)
    space.details(asset, record("yes"))
    assert space.decided(asset) == ("unknown", False)
    assert "setting" in " ".join(space.row(asset)["reopened"]["why"])


def test_a06_kev_keeps_the_exclusion_and_asks_for_another_look(space):
    one, two = excluded_pair(space)
    del two
    space.kev()
    row = space.row(one)
    assert row["excluded"]["notices"] and row["review"] and row["kev"]
    space.exclude(one)  # checked again
    row = space.row(one)
    assert row["excluded"] and not row["excluded"]["notices"] and not row["review"]
    assert [d["state"] for d in row["decisions"]] == ["replaced", "active"]


def test_a07_a_waf_never_makes_a_function_unreachable(space):
    waf = [dict(kind="waf", target="/upload", effective="yes", evidence=["n1"])]
    for allowed, expected in (("yes", "possible"), ("no", "unknown")):
        asset = space.asset("web " + allowed, finding(), record=details(
            routes=[route(allowed=allowed, controls=waf, code_path="unknown", input_control="unknown")], routes_complete=ALL,
            evidence=[NETWORK]))
        reach = space.row(asset)["reachability"]
        assert reach["overall"] == reach["routes"][0]["verdict"] == expected
        assert any("WAF" in q for q in reach["questions"]) and space.row(asset)["decision"]


def test_a08_an_internal_database_is_assessed_by_origin(space):
    block = [dict(kind="firewall", target="5432", effective="yes", evidence=["n1"])]
    record = details(routes=[
        route(id="direct", allowed="no", controls=block), route(id="through-web", kind="indirect", entry="Web application"),
        route(id="staff", origin="internal")], routes_complete=ALL, evidence=[NETWORK])
    asset = space.asset("orders database", finding("postgres"), record=record)
    row = space.row(asset)
    verdicts = {r["id"]: (r["origin"], r["verdict"]) for r in row["reachability"]["routes"]}
    assert verdicts["direct"] == ("external", "unreachable") and verdicts["staff"] == ("internal", "reachable")
    assert row["reachability"]["overall"] == "reachable"
    assert any("through another service" in q for r in row["reachability"]["routes"] if r["id"] == "through-web" for q in r["open"])
    plain = space.row(space.asset("plain database", finding("postgres")))
    assert plain["reachability"]["overall"] == "unknown" and not plain["excluded"] and not plain["applicability"]["candidates"]


def test_a08_unreachable_needs_every_origin_a_control_and_this_build():
    product = dict(name="", purl=DESK, version="3.1.0", digest=BUILD["b"], clash=[])
    block = [dict(kind="firewall", target="", effective="yes", evidence=["n1"])]
    def overall(complete=ALL, proof=NETWORK, **more):
        record = deployment.validate(dict(routes=[route(allowed="no", controls=block, **more)], routes_complete=complete,
                                          evidence=[proof]))
        facts = deployment.relevant(record, dict(name="parser", version="1.2.0", purl=LIB), CVE)
        return reachability.evaluate(facts, product, "2027-01-01T00:00:00+00:00")["overall"]
    assert overall() == "unreachable"
    assert overall(complete=dict(ALL, local="unknown")) == "unknown"
    assert overall(complete=dict(ALL, external="no")) == "unknown"
    assert overall(proof=dict(NETWORK, build=BUILD["c"])) == "unknown"
    assert overall(proof=dict(NETWORK, accepted=None, reason="")) == "unknown"
    assert overall(proof=dict(NETWORK, expires="2026-12-31")) == "unknown"


@pytest.mark.parametrize("vector", [LOCAL, CLIENT])
def test_a09_kev_puts_local_and_client_issues_first(space, vector):
    asset = space.asset("laptop", finding(vector=vector, exposure="small"))
    assert space.row(asset)["policy"]["focus"] == "watch"
    space.kev()
    row = space.row(asset)
    assert row["path"].startswith("E:Active") and row["policy"]["focus"] == "first"
    assert row["decision"] == watch.assess(finding(vector=vector, exposure="small", ssvc_inputs=dict(exploitation="active"))).decision_label


def test_a10_an_outage_of_payments_is_never_on_watch(space):
    asset = space.asset("payments", finding(vector=OUTAGE, mission="mef_failure"))
    row = space.row(asset)
    assert row["policy"]["focus"] == "normal" and "essential function" in row["policy"]["reason"]
    evaluation.save_profile(space.path, dict(dos=dict(focus="watch")), "Lead", 0)
    row = space.row(asset)
    assert row["policy"]["focus"] == "normal" and "essential function" in row["policy"]["reason"]
    detail = continuous.vulnerability(space.session, "/?cve=" + CVE)["decisions"][0]
    assert next(p for p in detail["points"] if p["key"] == "mission_impact")["label"] == "MEF Failure"


@pytest.mark.parametrize("complete", ["no", "yes"])
def test_a11_no_call_in_a_period_is_not_proof(space, complete):
    record = details(components=[dict(component=LIB, cves=[CVE], code_path="not_called", evidence=["t1"], observation=dict(
        start="2026-12-01", end="2026-12-08", complete=complete))], routes=[route(code_path="unknown")],
        evidence=[evidence("t1", "runtime"), NETWORK])
    asset = space.asset("desk", finding(), record=record)
    row = space.row(asset)
    assert row["applicability"]["status"] == "unknown" and row["applicability"]["candidates"] == []
    assert row["reachability"]["routes"][0]["code_path"] == "unknown" and row["reachability"]["overall"] == "possible"
    assert not ask(space, action="exclude", **space.body(asset))["ok"]


def test_a_record_about_code_counts_only_for_the_cves_it_names(space):
    part = dict(component=LIB, code_present="no", evidence=["e1"])
    asset = space.asset("desk", finding(), finding(cve="CVE-2026-1001"), record=details(
        components=[dict(part, cves=["CVE-2026-1001"])], routes=[route(cves=[])], evidence=[evidence(), NETWORK]))
    other = space.row(asset)
    assert not other["applicability"]["candidates"] and other["reachability"]["overall"] == "possible"
    assert space.row(asset, "CVE-2026-1001")["applicability"]["candidates"]
    space.details(asset, details(components=[part], evidence=[evidence()]))
    assert not any(r["applicability"]["candidates"] for r in space.rows())
    assert "do not name" in " ".join(space.row(asset)["applicability"]["gaps"])
    space.details(asset, details(components=[dict(component=LIB, present="no", evidence=["e1"])], evidence=[evidence()]))
    assert all(r["applicability"]["candidates"] for r in space.rows())


def test_a_fix_of_another_release_branch_is_not_offered(space):
    for fixes, offered in ((["1.2.5", "2.0.3"], False), (["1.2.5, 2.0.3"], False), (["1.2.5"], True)):
        item = finding(version="2.0.0")
        item.package.fixed_version, item.package.fixed_version_candidates = fixes[0], fixes
        asset = space.asset("desk " + fixes[-1] + str(offered), item)
        assert [c["status"] for c in space.row(asset)["applicability"]["candidates"]] == ["fixed"] * offered


def test_an_odd_sbom_header_does_not_stop_monitoring(space, monkeypatch):
    monkeypatch.setattr(deployment, "record", lambda *_: [].get)
    space.asset("desk", finding())
    assert len(space.rows()) == 1


def test_a13_settings_change_the_order_inside_a_decision_only(space):
    space.asset("one", finding(cve="CVE-2026-1002", vector=LOCAL), finding(cve="CVE-2026-1001", vector=OUTAGE),
                finding(cve="CVE-2026-1003", exposure="small"))
    def order():
        return [(r["cve"], r["decision"], r["path"]) for r in sorted(space.rows(), key=lambda r: r["rank"])]
    before = order()
    settings = dict(dos=dict(focus="first", review_days=5))
    answer = ask(space, action="policy", check=True, classes=settings)
    assert [(c["cve"], c["before"], c["after"]) for c in answer["changes"]] == [("CVE-2026-1001", "Watch", "Act first")]
    assert order() == before and evaluation.profile(space.path)["version"] == 0  # a preview stores nothing
    histories = space.count("history")
    assert ask(space, action="policy", classes=settings, by="Lead", seen=0) == dict(ok=True, version=1)
    after = order()
    assert sorted(after) == sorted(before) and after != before and space.count("history") == histories
    assert [d for _, d, _ in after] == sorted([d for _, d, _ in after], key=lambda d: -watch.DECISIONS.index(d))
    assert after[0][0] == "CVE-2026-1001"


@pytest.mark.parametrize("classes,reason", [
    (dict(dos=dict(decision="Defer")), "unknown setting decision"), (dict(everything=dict(focus="watch")), "Unknown vulnerability class"),
    (dict(dos=dict(focus="ignore")), "focus must be"), (dict(dos=dict(review_days=0)), "review_days"), ([], "one object"),
    (dict(dos="watch"), "give focus"), (dict(dos=dict(focus=["first"])), "focus must be")])
def test_a13_unknown_settings_are_refused_and_the_last_ones_stay(space, classes, reason):
    evaluation.save_profile(space.path, dict(dos=dict(review_days=7)), "Lead", 0)
    answer = ask(space, action="policy", classes=classes, by="Lead", seen=1)
    assert not answer["ok"] and reason in " ".join(answer["errors"])
    assert evaluation.profile(space.path)["classes"] == dict(dos=dict(review_days=7))
    with monitor.db(space.path) as c:
        c.execute("INSERT INTO profiles VALUES(2,'','x','{\"dos\":{\"focus\":\"ignore\"}}')")
    assert evaluation.profile(space.path)["version"] == 1


def test_a13_protections_win_over_settings():
    watch_all = dict(version=1, classes={k: dict(focus="watch") for k in policy.CLASSES})
    for more, expected in ((dict(ssvc_inputs=dict(exploitation="active")), "first"), (dict(ssvc_inputs=dict(exploitation="public_poc")), "normal"),
                           (dict(exposure="unknown"), "first"), (dict(), "watch")):
        item = finding(**more)
        assert policy.evaluate(item, watch.assess(item).model_dump(mode="json"), watch_all)["focus"] == expected


def test_a14_repeats_add_nothing_and_a_return_is_kept(space):
    asset = space.asset("desk", finding(), record=details())
    space.kev()
    counts = (space.rows(), space.count("history"), space.count("contexts"))[1:]
    space.kev()
    space.rows()
    assert (space.count("history"), space.count("contexts")) == counts
    a, b = details(), details(routes=[route()], evidence=[NETWORK])
    for record in (b, b, a, b):
        space.details(asset, record)
        space.rows()
    assert space.count("contexts") == counts[1] + 3 and space.row(asset)["deployment"] == 4
    assert [c["reachability"] for c in evaluation.changes(space.path, space.row(asset)["id"])][:3] == ["reachable", "unknown", "reachable"]


def test_a14_an_outdated_page_cannot_approve(space):
    asset = space.asset("desk", finding(), record=details())
    key = space.approve(document())
    body = space.body(asset)
    space.exclude(asset)
    assert "Reload" in ask(space, action="exclude", **body)["errors"][0]  # somebody else decided first
    body = space.body(asset)
    space.details(asset, details(routes=[route()], evidence=[NETWORK]))
    assert "Reload" in ask(space, action="exclude", **body)["errors"][0]
    body = space.body(asset)
    space.kev()
    assert "Reload" in ask(space, action="exclude", **body)["errors"][0]
    assert not ask(space, action="vex_decide", hash=key, approve=True, by="B", source="x", seen="pending")["ok"]
    assert not ask(space, action="deployment", target=asset, seen=1, data=details())["ok"]
    assert not ask(space, action="policy", classes={}, by="x", seen=3)["ok"]
    assert space.count("determinations") == 1


def test_a14_a_failed_sync_keeps_the_last_result(space):
    asset = space.asset("desk", finding())
    space.kev()
    def broken(*_):
        raise OSError
    assert not monitor.sync(space.feed, "kev", broken)
    run = feeds.overview(space.feed)["runs"]["kev"]
    assert run["success"] and run["state"] != "ok" and space.row(asset)["kev"]


def test_a15_nothing_crosses_workspaces_or_assets(tmp_path, monkeypatch):
    first, second = (Workspace(tmp_path, monkeypatch, n * 32) for n in "12")
    mine = first.asset("desk", finding(), record=details())
    sibling = first.asset("sibling", finding())
    theirs = second.asset("desk", finding(), record=details())
    first.approve(document())
    first.exclude(mine)
    evaluation.save_profile(first.path, dict(dos=dict(review_days=3)), "Lead", 0)
    assert first.decided(mine)[1] and not first.decided(sibling)[1]
    row = second.row(theirs)
    assert not row["excluded"] and row["applicability"]["statements"] == [] and row["decisions"] == []
    view = json.dumps(continuous.state(second.session, "/"))
    assert "Example Vendor" not in view and "release page" not in view and continuous.state(second.session, "/")["profile"]["version"] == 0
    with pytest.raises(ValueError):
        continuous.state(second.session, "/?asset=" + mine)
    assert not ask(second, action="deployment", target=mine, seen=1, data=details())["ok"]
    body = dict(first.body(mine), id=first.row(mine)["id"])
    assert not ask(second, action="exclude", **body)["ok"]


def test_a16_export_and_import_mean_the_same(space, tmp_path, monkeypatch):
    desk = space.asset("desk", finding(), finding("second", cve="CVE-2026-1001"), record=details(
        components=[dict(component="second", cves=["CVE-2026-1001"], patched="yes", evidence=["e1"])], evidence=[evidence()]))
    open_ = space.asset("shop", finding(), record=details(SHOP, "a"))
    bare = space.asset("unknown product", finding())
    space.approve(document())
    space.exclude(desk)
    row = space.row(desk, "CVE-2026-1001")
    fixed = dict(space.body(desk), id=row["id"], at=row["at"], seen=0, status="fixed", candidates=[c["key"] for c in row["applicability"]["candidates"]])
    evaluation.decide(space.path, space.assets, fixed)
    assert not ask(space, action="vex_export", author="")["ok"]
    answer = ask(space, action="vex_export", author="My organization", open=[space.row(open_)["id"], space.row(bare)["id"]])
    assert answer["ok"] and len(answer["left"]) == 1 and "not recorded" in answer["left"][0]
    parsed = vex.parse(answer["text"])
    assert parsed["author"] == "My organization"  # the vendor is named in the notes, not as the author
    assert sorted((s["name"], s["status"], s["justification"]) for s in parsed["statements"]) == [
        (CVE, "not_affected", "vulnerable_code_not_present"), (CVE, "under_investigation", ""), ("CVE-2026-1001", "fixed", "")]
    notes = next(s for s in parsed["statements"] if s["status"] == "not_affected")
    assert "Example Vendor" in notes["status_notes"] and notes["impact_statement"] == space.row(desk)["excluded"]["evidence"]
    other = Workspace(tmp_path, monkeypatch, "2" * 32)
    copy = other.asset("same build", finding(), finding("second", cve="CVE-2026-1001"), record=details())
    shop = other.asset("same shop", finding(), record=details(SHOP, "a"))
    other.approve(answer["text"])
    def offers(asset, cve):
        return [(c["status"], c["justification"]) for c in other.row(asset, cve)["applicability"]["candidates"]]
    assert offers(copy, CVE) == [("not_affected", "vulnerable_code_not_present")] and offers(copy, "CVE-2026-1001") == [("fixed", "")]
    assert offers(shop, CVE) == [] and any("investigating" in g for g in other.row(shop)["applicability"]["gaps"])


def test_a16_an_export_without_a_choice_has_no_open_finding(space):
    space.asset("shop", finding(), record=details(SHOP, "a"))
    assert "Nothing to export" in ask(space, action="vex_export", author="My organization")["errors"][0]


def test_a16_old_workspaces_migrate_and_restore(tmp_path):
    import sqlite3
    path, saved, back = (tmp_path / n for n in ("decisions.sqlite3", "before.sqlite3", "restored.sqlite3"))
    with sqlite3.connect(path) as c:
        c.executescript(baseline.DATABASE.read_text(encoding="utf-8"))
    c.close()
    monitor.backup(path, saved)
    old = json.loads(baseline.FILE.read_text(encoding="utf-8"))["rows"]
    for database in (path, None):
        if database is None:
            monitor.backup(saved, back)
            database = back
        rows = evaluation.rows(database, [baseline.TARGET])
        assert json.loads(json.dumps([{k: r[k] for k in old[0]} for r in rows])) == old
        latest = rows[0]
        assert latest["applicability"]["status"] == "unknown" and latest["reachability"]["collected"] is False
        assert not latest["excluded"] and latest["deployment"] == 0
        with monitor.db(database) as c:
            assert c.execute("SELECT count(*) FROM contexts").fetchone()[0] == 0  # nothing was collected, nothing is claimed
    assert evaluation.replay(back) == (2, [])


def demo_space(space):
    """Two products with the same component and CVE, as in the walkthrough."""
    a = space.asset("storefront", finding(), record=details(SHOP, "a", routes=[route()], evidence=[evidence("n1", "network", "a")]))
    b = space.asset("desktop agent", finding(), record=details())
    space.approve(document())
    space.exclude(b)
    return a, b


def test_a18_stored_inputs_give_the_same_result_offline(space):
    a, b = demo_space(space)
    space.kev()
    evaluation.save_profile(space.path, dict(unauth_rce=dict(review_days=3)), "Lead", 0)
    view = [(r["id"], r["rank"], r["decision"], r["path"], r["policy"], bool(r["excluded"])) for r in space.rows()]
    count, wrong = evaluation.replay(space.path)
    assert count > 4 and wrong == []
    copy = space.path.parent / "copy.sqlite3"
    monitor.backup(space.path, copy)
    again = evaluation.rows(copy, space.assets, latest=True)
    assert [(r["id"], r["rank"], r["decision"], r["path"], r["policy"], bool(r["excluded"])) for r in again] == view
    with monitor.db(copy) as c:
        row = c.execute("SELECT seq,snapshot FROM history ORDER BY seq DESC LIMIT 1").fetchone()
        c.execute("UPDATE history SET snapshot=? WHERE seq=?", (row["snapshot"].replace("E:Active", "E:None"), row["seq"]))
    assert len(evaluation.replay(copy)[1]) == 1
    # In a new process without a network or any provider.
    script = ("import socket,sys;from pathlib import Path;from patchtriage import evaluation\n"
              "def no(*a,**k): raise SystemExit('network')\nsocket.socket.connect=no\n"
              "print(evaluation.replay(Path(sys.argv[1])), any(m in sys.modules for m in ('anthropic','openai')))")
    out = subprocess.run([sys.executable, "-c", script, str(space.path)], capture_output=True, text=True, check=True).stdout
    assert out.strip() == f"(({count}, []), False)".replace("((", "(").replace("), F", ") F").replace("False)", "False")
    del a, b


def test_the_walkthrough(space):
    a, b = demo_space(space)
    assert space.row(a)["reachability"]["overall"] == "reachable" and space.decided(a) == ("unknown", False)
    assert space.decided(b) == ("not_affected", True)
    before = space.row(a)
    space.kev()
    after = space.row(a)
    assert after["path"].startswith("E:Active") and after["policy"]["focus"] == "first" and after["previous"] == before["path"]
    assert space.decided(b) == ("not_affected", True)
    space.details(b, details(build="c"))
    assert space.decided(b) == ("unknown", False) and space.row(b)["review"]
    for kind in ("json", "html"):
        text = ask(space, action="report", kind=kind)["text"]
        assert "product or build of the asset changed" in text and "Analyst" in text and after["path"] in text


def test_reports_escape_what_a_document_says(space):
    asset = space.asset("desk", finding(), record=details())
    space.approve(document(author="<script>alert(1)</script>", status_notes="<img src=x>"))
    space.exclude(asset, evidence="<b>bold</b>")
    text = ask(space, action="report", kind="html")["text"]
    assert "<script>" not in text and "<b>bold" not in text and "&lt;b&gt;bold" in text


def test_exposure_is_offered_and_never_applied(space):
    asset = space.asset("desk", finding(exposure="controlled"), record=details(routes=[route()], evidence=[NETWORK]))
    row = space.row(asset)
    assert row["exposure"] == "controlled" and row["exposure_offer"]["value"] == "open"
    assert row["exposure_offer"]["before"] == row["decision"] and row["exposure_offer"]["after"] in watch.DECISIONS
    assert not applicability.decisions(space.path) and not review.project(space.path, [])


@pytest.mark.parametrize("text,version,expected", [
    (">=1.0.0|<2.0.0", "1.9.9", True), (">=1.0.0|<2.0.0", "2.0.0", False), ("<1.0.0|>=1.5.0|<1.6.0", "1.2.0", False),
    (">=1.10.0", "1.9.0", False), (">=1.0.0|!=1.1.0|<2.0.0", "1.1.0", False), ("1.2.0", "1.2.0", True),
    (">1.0.0|>2.0.0", "3.0.0", None), (">=x", "1.0.0", None)])
def test_ranges_use_the_order_of_the_ecosystem(text, version, expected):
    assert vex.in_range("vers:npm/" + text, version, "npm") is expected


@pytest.mark.parametrize("change,level", [
    (dict(name="GHSA-aaaa-bbbb-cccc", aliases=[CVE]), "insufficient"), (dict(name="CVE-2026-9", aliases=[]), "other")])
def test_an_alias_needs_confirmation(change, level):
    data = json.loads(document())
    data["statements"][0]["vulnerability"] = change
    unit = dict(cve=CVE, aliases=[], component=dict(name="parser", version="1.2.0", purl=LIB),
                product=dict(purl=DESK, version="3.1.0", digest=BUILD["b"]))
    statement = vex.parse(json.dumps(data))["statements"][0]
    assert vex.match(statement, unit)[0] == level
    assert vex.match(statement, dict(unit, aliases=["GHSA-aaaa-bbbb-cccc"]))[0] == ("exact" if level == "insufficient" else "other")
    cpe = json.loads(document())
    cpe["statements"][0]["products"] = [{"identifiers": {"cpe23": "cpe:2.3:a:example:desk:*:*:*:*:*:*:*:*"}}]
    assert vex.match(vex.parse(json.dumps(cpe))["statements"][0], unit)[0] == "insufficient"


def test_due_dates_come_from_the_settings(space):
    asset = space.asset("desk", finding())
    assert space.row(asset)["due"] == ""
    evaluation.save_profile(space.path, dict(unauth_rce=dict(review_days=2)), "Lead", 0)
    assert space.row(asset)["due"] and not space.row(asset)["overdue"]
    assert space.row(asset, now=datetime.now(monitor.UTC) + timedelta(days=3))["overdue"]


assert research  # A12 and the provider mocks of A17 are in test_evidence_validation.py


def test_two_requests_can_extend_a_table_at_once(tmp_path):
    class Late:  # the other request adds the column between the look and the change
        def __init__(self, c):
            self.c = c

        def execute(self, sql):
            found = self.c.execute(sql).fetchall()
            if sql.startswith("PRAGMA"):
                self.c.execute("ALTER TABLE t ADD COLUMN b TEXT")
            return found
    with monitor.db(tmp_path / "x") as c:
        c.execute("CREATE TABLE t(a)")
        monitor.add_column(Late(c), "t", "b TEXT")
        assert [r[1] for r in c.execute("PRAGMA table_info(t)")] == ["a", "b"]
        with pytest.raises(Exception, match="no such table"):
            monitor.add_column(c, "missing", "b TEXT")
