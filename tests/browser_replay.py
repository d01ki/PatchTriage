"""Run with Playwright and an editable install. Only a temporary workspace is used."""
import tempfile
import threading
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from patchtriage import monitor, targets, watch
from patchtriage.webapp import continuous, server
from test_continuous import catalog, sample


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
    page.get_by_role("button", name="Triage", exact=True).click()
    expect(page.locator("#monitor details")).to_have_count(1)
    feed = continuous.feed()
    for _ in range(2):
        assert monitor.sync(feed, "kev", monitor.kev, catalog)
        watch.advance(continuous.private(session), feed)
    page.get_by_role("button", name="Refresh").click()
    expect(page.locator("#monitor details")).to_have_count(2)
    page.get_by_label("Review status").select_option("review")
    current = page.locator("#monitor details").first
    current.locator("summary").click()
    expect(current.locator("b")).to_contain_text("E:Active")
    current.get_by_label("Reachability").select_option("reachable")
    current.get_by_label("Code path").select_option("called")
    current.get_by_placeholder("Evidence (required)").fill("local test trace")
    with page.expect_response(lambda r: r.request.method == "POST") as response:
        current.get_by_role("button", name="Confirm and reassess").click()
    assert response.value.ok
    page.get_by_label("Review status").select_option("")
    expect(page.locator("#monitor details")).to_have_count(2)
    current.locator("summary").click()
    expect(current).to_contain_text("local test trace")
    expect(current.locator("b")).to_contain_text("E:Active")
    current.get_by_text("Intelligence →", exact=True).click()
    expect(page.get_by_placeholder("Search CVEs, products or aliases")).to_have_value(sample().vuln_id)
    page.go_back()
    current.locator("summary").click()
    current.get_by_text("Assets →", exact=True).click()
    expect(page.locator("#new-target")).to_be_visible()
    expect(page.locator("#targetlist .selected .targetname")).to_have_text("test-asset")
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


def main():
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
        "os.environ", PATCHTRIAGE_CONFIG_DIR=tmp, PATCHTRIAGE_DEPLOYMENT_MODE="local",
        PATCHTRIAGE_COOKIE_SECURE="false", PATCHTRIAGE_ALLOWED_HOSTS="", PATCHTRIAGE_AGENTS="0"
    ), patch.object(continuous, "ACTIVE", True), sync_playwright() as pw:
        monitor.initialize(continuous.feed())
        with server._BoundedHTTPServer(("127.0.0.1", 0), server.Handler) as httpd:
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            try:
                browser = pw.chromium.launch()
                url = f"http://127.0.0.1:{httpd.server_port}/"
                scenario(browser.new_page(), url)
                decision_path_layout(browser.new_page(), url)
                browser.close()
            finally:
                httpd.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
