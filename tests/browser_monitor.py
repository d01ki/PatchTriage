"""Run manually against the local Compose GUI with Playwright installed."""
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
            page.get_by_role("button", name=name, exact=True).click()
            expect(page.locator("nav .active")).to_have_text(name)
            if name != "Assets":
                expect(page.locator("#monitor h1")).to_have_text(name)
            print(name, "OK", flush=True)
            if name == "Intelligence":
                page.get_by_placeholder("CVE・製品名・別名").fill("CVE-0000-0000")
                with page.expect_response("**/api/monitor?*q=CVE-0000-0000*"):
                    page.get_by_role("button", name="検索", exact=True).click()
                expect(page.get_by_text("表示対象なし", exact=False)).to_be_visible()
            if name == "Triage":
                page.get_by_label("判定区分").select_option("Immediate")
                page.get_by_label("確認状態").select_option("review")
                expect(page.get_by_label("判定区分")).to_have_value("Immediate")
            if name == "Assets":
                expect(page.locator("#new-target")).to_be_visible()
                expect(page).to_have_url("http://127.0.0.1:8765/assets")
                page.go_back()
                expect(page.get_by_placeholder("CVE・製品名・別名")).to_have_value("CVE-0000-0000")
                page.go_forward()
                expect(page.locator("#new-target")).to_be_visible()
        print(page.locator("#monitor main").inner_text(), flush=True)
        if "--live" in sys.argv:
            for source in ("KEV", "NVD"):
                button = page.get_by_role("button", name=source + " 接続テスト")
                button.click()
                expect(page.get_by_text(source.lower() + " · 接続成功", exact=True)).to_be_visible(timeout=15000)
                print(source, "OK", flush=True)
        page.reload()
        expect(page.locator("#monitor h1")).to_have_text("Settings")
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
