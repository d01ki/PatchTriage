"""Run manually against the local Compose GUI with Playwright installed."""
import re
import sys

from playwright.sync_api import expect, sync_playwright


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto("http://127.0.0.1:8765/")
        for name in ("Overview", "Intelligence", "Assets", "Triage", "Agent Activity", "Settings"):
            page.locator(f'nav button[data-name="{name}"]').click()
            expect(page.locator("nav .active")).to_have_attribute("aria-current", "page")
            if name != "Assets":
                expect(page.locator("#monitor h1")).to_have_text(name)
            print(name, "OK", flush=True)
            if name == "Intelligence":
                page.get_by_placeholder("Search CVEs, products or aliases").fill("CVE-0000-0000")
                with page.expect_response("**/api/monitor?*q=CVE-0000-0000*"):
                    page.get_by_role("button", name="Search", exact=True).click()
                expect(page.get_by_text(re.compile("No matching records|Nothing collected yet"))).to_be_visible()
            if name == "Triage" and page.get_by_label("Review status").count():
                page.get_by_label("Decision", exact=True).select_option("Immediate")
                page.get_by_label("Review status").select_option("review")
                expect(page.get_by_label("Decision", exact=True)).to_have_value("Immediate")
            if name == "Assets":
                expect(page.locator("#new-target")).to_be_visible()
                expect(page).to_have_url("http://127.0.0.1:8765/assets")
                page.go_back()
                expect(page.get_by_placeholder("Search CVEs, products or aliases")).to_have_value("CVE-0000-0000")
                page.go_forward()
                expect(page.locator("#new-target")).to_be_visible()
        print(page.locator("#monitor main").inner_text(), flush=True)
        if "--live" in sys.argv:
            for source in ("KEV", "NVD"):
                button = page.get_by_role("button", name="Test connection: " + {"KEV": "CISA KEV"}.get(source, source))
                button.click()
                expect(button.locator("xpath=following-sibling::span")).to_contain_text("Connected", timeout=40000)
                print(source, "OK", flush=True)
        page.reload()
        expect(page.locator("#monitor h1")).to_have_text("Settings")
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
