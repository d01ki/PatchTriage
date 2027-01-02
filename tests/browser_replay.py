"""Run with Playwright and an editable install. Only a temporary workspace is used."""
import json
import sys
import tempfile
import threading
from contextlib import ExitStack, contextmanager
from unittest.mock import Mock, patch

from playwright.sync_api import expect, sync_playwright

from patchtriage import monitor, research, review, targets, watch
from patchtriage.models import Finding
from patchtriage.webapp import continuous, server
from test_continuous import catalog, sample

SHOTS = sys.argv[1] if len(sys.argv) > 1 else ""


def shot(page, name):
    if SHOTS:
        page.set_viewport_size({"width": 1440, "height": 1700})
        page.screenshot(path=f"{SHOTS}/{name}.png")


def scenario(page, url):
    page.goto(url)
    expect(page.locator("#monitor h1")).to_have_text("Overview")
    session = next(cookie["value"] for cookie in page.context.cookies()
                   if cookie["name"] == server.SESSION_COOKIE)
    targets.add_target("other-asset", workspace_id=session)
    target = targets.add_target("test-asset", workspace_id=session)
    continuous.register(session, target, [sample()])
    page.reload()
    expect(page.locator("#targetlist .target")).to_have_count(2)
    page.locator('nav button[data-name="Triage"]').click()
    rows = page.locator("#monitor tbody tr")
    expect(rows).to_have_count(1)
    feed = continuous.feed()
    for _ in range(2):
        assert monitor.sync(feed, "kev", monitor.kev, catalog)
        watch.advance(continuous.private(session), feed)
    page.reload()
    expect(rows).to_have_count(1)
    expect(rows).to_contain_text("KEV")
    page.get_by_label("Review status").select_option("review")
    rows.first.get_by_role("button", name=sample().vuln_id).click()
    # The original decision and one KEV change; the second identical sync adds nothing.
    history = page.locator(".history > li")
    expect(history).to_have_count(2)
    expect(page.locator(".route")).to_contain_text("E:Active")
    page.get_by_label("Reachability").select_option("reachable")
    page.get_by_label("Code path").select_option("called")
    page.get_by_placeholder("Trace, configuration or ticket").fill("local test trace")
    with page.expect_response(lambda r: r.request.method == "POST") as response:
        page.get_by_role("button", name="Confirm and reassess").click()
    assert response.value.ok
    expect(page.locator("#monitor main")).to_contain_text("local test trace")
    expect(page.locator(".route")).to_contain_text("E:Active")
    expect(history).to_have_count(2)
    page.get_by_role("button", name="Open in Assets").click()
    expect(page.locator("#new-target")).to_be_visible()
    expect(page.locator("#targetlist .selected .targetname")).to_have_text("test-asset")
    page.go_back()
    expect(page.locator("#monitor h1")).to_have_text(sample().vuln_id)
    print("KEV replay, duplicate suppression and analyst confirmation OK")


def decision_path_layout(page, url):
    page.goto(url + "assets")
    page.locator("#demo").click()
    page.locator("#tab-path").click()
    tree = page.locator(".treebody svg.tree")
    expect(tree.locator(".node.on")).to_have_count(4)
    expect(tree.locator(".leaf.on")).to_have_count(1)
    for width in (1920, 1536, 1152, 1001, 390):
        page.set_viewport_size({"width": width, "height": 800})
        page.evaluate("document.fonts.ready.then(() => new Promise(resolve => "
                      "requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)))))")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        if width > 1000:
            assert page.locator(".treebody .treecanvas").evaluate(
                "el => el.scrollWidth <= el.clientWidth"), width
        else:
            expect(page.locator(".pathsteps")).to_be_visible()
        assert tree.evaluate("""svg => [...svg.querySelectorAll('.node > text, .leaf > text')]
            .every(t => {
                const label = t.getBBox(), box = t.parentElement.querySelector('rect').getBBox()
                return label.x >= box.x && label.x + label.width <= box.x + box.width
            })"""), width
    print("Decision path layout OK")


def suggestions(page, url):
    """An agent answer fills the form. Only the analyst's confirmation changes the decision."""
    cve = "CVE-2026-4321"
    monitor.sync(continuous.feed(), "nvd", lambda *_: {cve: dict(
        description="A local user can gain privileges.", published="2026-05-04T10:00:00.000", status="Analyzed",
        cvss=7.8, vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cwes=["CWE-269"], poc=[],
        url="https://nvd.nist.gov/vuln/detail/" + cve)})
    evidence_id = monitor.read(continuous.feed(), cve)["nvd"]["evidence_id"]
    note = dict(field="automatable", value="no", quote="A local user can gain privileges", confidence="medium",
                assumptions="", missing="Who has shell access", evidence_ids=[evidence_id])
    model = Mock(usage=None)
    model.complete.return_value = {"notes": [note, dict(note, value="yes")]}
    page.goto(url)
    expect(page.locator("#monitor h1")).to_have_text("Overview")
    session = next(c["value"] for c in page.context.cookies() if c["name"] == server.SESSION_COOKIE)
    target = targets.add_target("workstation", workspace_id=session)
    continuous.register(session, target, [Finding(
        key="s", vuln_id=cve, package={"name": "tool", "version": "1"}, asset={"identifier": "workstation"})])
    with patch.dict("os.environ", PATCHTRIAGE_AGENTS="1", PATCHTRIAGE_AI_PROVIDER="openai",
                    PATCHTRIAGE_AI_MODEL="test"), patch("patchtriage.triage.providers.make_provider", lambda *_, **__: model):
        page.goto(url + "vulnerability?cve=" + cve)
        expect(page.locator(".facts")).to_contain_text(["Local access required"])
        before = page.locator(".route").inner_text()
        page.get_by_role("button", name="Suggest assessment").click()
        # One offer from published metrics, one from the agent. The contradicting answer has none.
        offers = page.get_by_role("button", name="Use in review")
        expect(offers).to_have_count(2)
        expect(page.locator("#monitor main")).to_contain_text("Published metrics suggest no")
        assert page.locator(".route").inner_text() == before
        evidence = page.get_by_placeholder("Trace, configuration or ticket")
        evidence.fill("Shell accounts reviewed, ticket 7")
        for offer in (1, 0):  # published metrics, then the agent: neither writes the evidence
            offers.nth(offer).click()
            expect(evidence).to_have_value("Shell accounts reviewed, ticket 7")
        expect(page.get_by_text("Started from a suggestion")).to_have_count(1)
        expect(page.get_by_role("combobox", name="Automatable")).to_have_value("no")
        if SHOTS:
            page.set_viewport_size({"width": 1440, "height": 1500})
            page.screenshot(path=SHOTS + "/review.png")
        page.get_by_role("button", name="Confirm and reassess").click()
        expect(page.locator(".route")).to_contain_text("A:No")
        stored = [r for r in review.project(continuous.private(session), watch.timeline(
            continuous.private(session), targets.load_targets(session)), detail=True) if r["latest"]][0]["reviews"][0]
        assert stored["evidence"] == "Shell accounts reviewed, ticket 7" and stored["adopted"][0]["quote"] == note["quote"]
    print("Suggestion, analyst confirmation and reassessment OK")


def two_assets(context, url, restart):
    """Switching assets, a stale tab, a restart and an exhausted budget."""
    cve, other = "CVE-2026-4322", "CVE-2026-4323"
    text = "A local user can gain privileges when the debug feature is enabled."
    monitor.sync(continuous.feed(), "nvd", lambda *_: {k: dict(
        description=text, published="2026-05-04T10:00:00.000", status="Analyzed", vector="", cwes=[], poc=[],
        url="https://nvd.nist.gov/vuln/detail/" + k) for k in (cve, other)})
    sent = []

    def answer(payload, **_):
        sent.append(json.loads(payload))
        exposure = sent[-1].get("exposure")
        note = dict(quote="local user can gain privileges", confidence="medium", assumptions="", missing="", evidence_ids=[])
        return {"notes": [dict(note, field="system_exposure", value=exposure), dict(note, field="automatable", value="no")]
                if exposure else [dict(note, field="authentication", value="Needs a local account")]}
    model = Mock(usage=None)
    model.complete.side_effect = answer
    page = context.new_page()
    page.goto(url)
    expect(page.locator("#monitor h1")).to_have_text("Overview")
    session = next(c["value"] for c in context.cookies() if c["name"] == server.SESSION_COOKIE)
    for name, exposure, keys in (("front", "open", [cve, other]), ("lab", "small", [cve])):
        target = targets.add_target(name, workspace_id=session)
        continuous.register(session, target, [Finding(
            key=k, vuln_id=k, package={"name": "tool", "version": "1"},
            asset={"identifier": name, "system_exposure": exposure}) for k in keys])
    notes = page.locator(".note")
    with patch.dict("os.environ", PATCHTRIAGE_AGENTS="1", PATCHTRIAGE_AI_PROVIDER="openai", PATCHTRIAGE_AI_MODEL="test",
                    OPENAI_API_KEY="test", PATCHTRIAGE_DAILY_CALLS="3"), \
            patch("patchtriage.triage.providers.make_provider", lambda *_, **__: model):
        page.goto(url + "vulnerability?cve=" + cve)
        expect(page.locator("#monitor main")).to_contain_text("Select an affected asset")
        for name, exposure in (("front", "Open"), ("lab", "Small"), ("front", "Open")):
            page.locator(".asset-row", has_text=name).click()
            expect(page.locator('.asset-row[aria-pressed="true"]')).to_contain_text(name)
            offered = notes.filter(has_text="System exposure: ")
            if len(sent) < 3:
                page.get_by_role("button", name="Suggest assessment").click()
            expect(offered).to_have_count(1)
            expect(offered).to_contain_text("System exposure: " + exposure.lower())
        assert len(sent) == 3, "public research is shared, and returning to an asset asks nothing"
        # The cited record opens from the keyboard with the quoted words marked.
        link = page.get_by_role("button", name="Show the quote in the NVD record").first
        link.focus()
        page.keyboard.press("Enter")
        expect(page.locator("#record-nvd mark")).to_have_text("local user can gain privileges")
        expect(page.locator("#record-nvd")).to_be_focused()

        stale = context.new_page()
        stale.goto(page.url)
        for tab, words in ((page, "first tab"), (stale, "second tab")):
            tab.get_by_label("Reachability").select_option("reachable")
            tab.get_by_placeholder("Trace, configuration or ticket").fill(words)
            tab.get_by_role("button", name="Confirm and reassess").click()
            if tab is page:
                expect(page.locator("#monitor")).to_contain_text("Recorded")
        expect(stale.get_by_text("Another review was saved first")).to_be_visible()
        expect(stale.get_by_placeholder("Trace, configuration or ticket")).to_have_value("second tab")
        shot(stale, "stale-tab")
        stale.get_by_role("button", name="Confirm and reassess").click()
        expect(stale.locator("#monitor")).to_contain_text("All reviews (2)")
        stale.close()

        restart()
        page.goto(url + "activity")
        expect(page.locator("#monitor")).to_contain_text("The daily request limit is reached")
        expect(page.get_by_role("button", name="Research next finding")).to_be_disabled()
        page.locator("details.log").last.locator("summary").click()
        shot(page, "investigations")
        page.goto(url + "vulnerability?cve=" + other)
        page.get_by_role("button", name="Suggest assessment").click()
        expect(page.locator("#monitor")).to_contain_text("The daily request limit is reached")
        assert len(sent) == 3, "nothing is sent over the limit, also after a restart"
        page.goto(url + "vulnerability?cve=" + cve)
        page.locator(".asset-row", has_text="lab").click()
        expect(notes.filter(has_text="System exposure: small")).to_have_count(1)
    print("Two assets, a stale tab, a restart and the daily limit OK")


@contextmanager
def serving(port=0):
    with server._BoundedHTTPServer(("127.0.0.1", port), server.Handler) as httpd:
        worker = threading.Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        try:
            yield httpd
        finally:
            httpd.shutdown()
            worker.join()


def main():
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
        "os.environ", PATCHTRIAGE_CONFIG_DIR=tmp, PATCHTRIAGE_DEPLOYMENT_MODE="local",
        PATCHTRIAGE_COOKIE_SECURE="false", PATCHTRIAGE_ALLOWED_HOSTS="", PATCHTRIAGE_AGENTS="0"
    ), patch.object(continuous, "ACTIVE", True), sync_playwright() as pw, ExitStack() as running:
        monitor.initialize(continuous.feed())
        first = running.enter_context(serving())
        url = f"http://127.0.0.1:{first.server_port}/"

        def restart():
            running.close()
            for local in continuous.feed().parent.glob("sessions/*/targets/decisions.sqlite3"):
                research.interrupted(local)
            running.enter_context(serving(first.server_port))
        browser = pw.chromium.launch()
        scenario(browser.new_page(), url)
        decision_path_layout(browser.new_page(), url)
        suggestions(browser.new_page(), url)
        two_assets(browser.new_context(), url, restart)
        browser.close()


if __name__ == "__main__":
    main()
