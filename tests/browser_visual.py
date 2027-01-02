"""Check every screen, its layout and its states. Run with Playwright and an editable install.

Only a temporary workspace with fixture data is used. Pass a directory to keep
the screenshots: python tests/browser_visual.py --shots out
"""
import argparse
import re
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

import ui_fixture
from patchtriage import monitor
from patchtriage.webapp import continuous, server

PAGES = {"overview": "", "intelligence": "intelligence", "assets": "assets", "triage": "triage",
         "activity": "activity", "settings": "settings", "vulnerability": "vulnerability?cve=CVE-2026-48102",
         "evidence": "evidence"}
DESKTOP = ((1440, 900), (1920, 1080))
SMALL = ((1152, 800), (820, 1100), (390, 844))
SESSION = "a" * 32


class Shots:
    def __init__(self, folder):
        self.folder = Path(folder) if folder else None
        if self.folder:
            self.folder.mkdir(parents=True, exist_ok=True)

    def __call__(self, page, name):
        fits = page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert fits, f"{name} overflows horizontally at {page.viewport_size}"
        if self.folder:
            page.wait_for_timeout(200)
            page.screenshot(path=self.folder / f"{name}-{page.viewport_size['width']}.png")


def ready(page, url):
    page.goto(url)
    # The sidebar state arrives with the first response; the skeleton leaves with it.
    expect(page.locator("#monitor .skeleton")).to_have_count(0)
    expect(page.locator("#monitor h1, #assets-header h1, [role=alert]").locator("visible=true").first).to_be_visible()


def layout(page, url, shot):
    for name, path in PAGES.items():
        ready(page, url + path)
        shot(page, name)
        assert page.locator("main:visible").count() == 1, f"{name} needs one main landmark"
        assert page.locator("main:visible h1").count() == 1, f"{name} needs its heading inside it"
        if name == "triage":
            assert page.locator(".outcome-chip").evaluate_all(
                "els => els.every(e => e.firstChild.getBoundingClientRect().right"
                " < e.lastChild.getBoundingClientRect().left)"), "outcome labels overlap their counts"
    ready(page, url)
    width = page.viewport_size["width"]
    if width < 1440:
        return
    assert page.locator("#monitor").evaluate("el => el.scrollHeight <= el.clientHeight"), "Overview must fit"
    left, right = (page.locator(".charts > *").nth(i).bounding_box()["width"] for i in range(2))
    assert .60 < left / (left + right) < .64, "charts keep the 62:38 split"
    assert len({page.locator(".metric-card").nth(i).bounding_box()["y"] for i in range(4)}) == 1


def overview(page, url):
    ready(page, url)
    expect(page.locator(".metric-value")).to_have_text(["248", "5", "18", "12"])
    expect(page.locator("#urgent")).to_have_text("3")
    expect(page.locator(".decisions")).to_contain_text(re.compile(r"242\s*Findings"))
    page.get_by_label("Date range").select_option("7")
    assert int(page.locator(".metric-value").first.inner_text().replace(",", "")) > 248
    for days in ("7", "90"):
        page.get_by_label("Chart period").select_option(days)
        expect(page.get_by_label("Chart period")).to_have_value(days)
    chart = page.locator(".activity svg").last.bounding_box()
    page.mouse.move(chart["x"] + chart["width"] / 2, chart["y"] + chart["height"] / 2)
    expect(page.locator(".tooltip")).to_be_visible()
    expect(page.locator(".tooltip")).to_contain_text("Published")
    page.locator(".review-bar").click()
    expect(page).to_have_url(url + "triage")
    expect(page.get_by_label("Review status")).to_have_value("review")
    expect(page.locator(".toolbar .count")).to_have_text("27 findings")
    page.go_back()
    page.locator(".queue tbody tr").first.locator("td").nth(1).click()
    expect(page.locator("#monitor h1")).to_have_text("CVE-2026-48102")
    expect(page.get_by_role("heading", name="Why Immediate?")).to_be_visible()
    expect(page.locator(".point")).to_have_count(5)


# Role: selector, family, weight, size, tracking in em. Values of webapp/typography.css.
TYPE = {
    "": [(".wordmark", "Outfit", 700, 24, -.04), ("#monitor h1", "Outfit", 600, 32, -.03),
         ("#monitor h2", "Outfit", 500, 20, -.02), (".metric-title", "Outfit", 500, 16, -.01),
         (".topbar nav button", "Inter", 500, 14, 0), (".metric-value", "Inter", 500, 36, -.03),
         (".ring-label strong", "Inter", 500, 36, -.03), ("#monitor th", "Inter", 500, 13, 0),
         ("#monitor td", "Inter", 400, 14, 0), ("#monitor .btn.run", "Inter", 500, 14, 0),
         ("#monitor .badge", "Inter", 500, 12, 0), (".id-link", "JetBrains Mono", 500, 13, -.02),
         (".gridline span", "Inter", 400, 12, 0), (".tick", "Inter", 400, 12, 0), (".legend", "Inter", 400, 13, 0)],
    "vulnerability?cve=CVE-2026-48102": [
        ("#monitor h1", "Outfit", 600, 32, -.03), ("#monitor code", "JetBrains Mono", 400, 13, 0),
        (".point strong", "Outfit", 500, 16, -.01), (".facts dd span", "Inter", 400, 14, 0)],
    "assets": [
        ("#assets-header h1", "Outfit", 600, 32, -.03), (".targetname", "Outfit", 500, 16, -.01),
        (".targetmeta", "Inter", 400, 13, 0), (".kpi .value", "Inter", 500, 36, -.03),
        (".dropzone strong", "Outfit", 500, 16, -.01), (".workspace .btn", "Inter", 500, 14, 0)],
}
COMPUTED = """e => { const s = getComputedStyle(e); return [s.fontFamily.split(',')[0].replaceAll('"', ''),
 +s.fontWeight, parseFloat(s.fontSize), parseFloat(s.letterSpacing) || 0, s.fontVariantNumeric] }"""
LOADED = "[...document.fonts].filter(f => f.status === 'loaded').map(f => f.family.replaceAll('\"', ''))"


def typography(page, url):
    """The bundled fonts really load, and each role has its specified style."""
    fetched = set()
    page.on("response", lambda r: "/fonts/" in r.url and fetched.add((r.status, r.url.rsplit("/", 1)[1])))
    for path, roles in TYPE.items():
        ready(page, url + path)
        page.evaluate("document.fonts.ready.then(() => null)")
        for selector, family, weight, size, em in roles:
            got = page.locator(selector).first.evaluate(COMPUTED)
            assert got[:3] == [family, weight, size] and abs(got[3] - em * size) < .01, (path, selector, got)
            assert got[4] == "tabular-nums", (path, selector, got)
        assert {"Outfit", "Inter"} <= set(page.evaluate(LOADED)) <= {"Outfit", "Inter", "JetBrains Mono"}
    assert fetched == {(200, "Outfit.woff2"), (200, "Inter.woff2"), (200, "JetBrainsMono.woff2")}, fetched


def states(page, url, shot):
    """A new browser session: no asset yet, a failed server and a hostile address."""
    ready(page, url)
    expect(page.get_by_text("Add your first asset")).to_be_visible()
    expect(page.locator(".metric-value").first).to_have_text("248")
    shot(page, "overview-no-assets")
    ready(page, url + "vulnerability?cve=not-a-cve")
    expect(page.get_by_role("alert").first).to_contain_text("The address is not valid.")
    page.route("**/api/monitor?*", lambda route: route.fulfill(status=500, body="{}"))
    ready(page, url + "triage")
    expect(page.get_by_text("Unable to load this page")).to_be_visible()
    shot(page, "error")
    page.unroute("**/api/monitor?*")
    page.get_by_role("button", name="Retry").click()
    expect(page.get_by_text("No monitored findings yet")).to_be_visible()


def assets(page, url, shot):
    ready(page, url + "assets")
    shot(page, "assets-empty")
    page.locator("#new-target").click()
    shot(page, "ssvc-input")
    page.locator("#f-name").fill("checkout-api")
    page.locator("#f-exposure").select_option("open")
    page.locator("#add").click()
    expect(page.locator(".dropzone")).to_be_visible()
    shot(page, "sbom-upload")
    page.locator("#demo").click()
    for tab in ("path", "actions", "evidence", "review"):
        page.locator("#tab-" + tab).click(timeout=40000)
        shot(page, "result-" + tab)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots")
    parser.add_argument("--scale", type=int, default=1)
    args = parser.parse_args()
    shot = Shots(args.shots)
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
        "os.environ", PATCHTRIAGE_CONFIG_DIR=tmp, PATCHTRIAGE_DEPLOYMENT_MODE="local",
        PATCHTRIAGE_COOKIE_SECURE="false", PATCHTRIAGE_ALLOWED_HOSTS="", PATCHTRIAGE_AGENTS="0", PATCHTRIAGE_SBOM_RECHECK="1",
        PATCHTRIAGE_X_ENABLED="1", X_BEARER_TOKEN="fixture"
    ), patch.object(continuous, "ACTIVE", True), sync_playwright() as pw:
        ui_fixture.seed_feed(continuous.feed(), datetime.now(timezone.utc) - timedelta(seconds=5))
        ui_fixture.seed_workspace(SESSION, continuous)
        with server._BoundedHTTPServer(("127.0.0.1", 0), server.Handler) as httpd:
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            browser = pw.chromium.launch()
            try:
                url = f"http://127.0.0.1:{httpd.server_port}/"
                errors = []

                def tab(size, seeded=True):
                    context = browser.new_context(viewport=dict(width=size[0], height=size[1]),
                                                  device_scale_factor=args.scale)
                    if seeded:
                        context.add_cookies([dict(name=server.SESSION_COOKIE, value=SESSION, url=url)])
                    page = context.new_page()
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.on("request", lambda r: r.url.startswith((url, "data:", "blob:"))
                            or errors.append("external request " + r.url))
                    return page

                for size in DESKTOP + SMALL:
                    layout(tab(size), url, shot)
                    print("layout", *size, "OK", flush=True)
                typography(tab(DESKTOP[0]), url)
                print("typography OK", flush=True)
                overview(tab(DESKTOP[0]), url)
                print("overview interactions OK", flush=True)
                for size in DESKTOP:
                    states(tab(size, False), url, shot)
                    assets(tab(size, False), url, shot)
                    print("states and assets", *size, "OK", flush=True)
                assert not errors, errors
            finally:
                browser.close()
                httpd.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
