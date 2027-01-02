"""The evidence walkthrough in a real browser. Synthetic assets in a temporary workspace.

Two products contain the same component and CVE. Product A calls the function
on a public route. A VEX document shows that the code is not in product B.
python tests/browser_evidence.py --shots out   keeps the screenshots.
"""
import argparse
import json
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from browser_replay import serving
from browser_visual import Shots, ready
from patchtriage import evaluation, monitor, targets, watch
from patchtriage.models import Finding
from patchtriage.webapp import continuous, server

EXAMPLES = Path(__file__).parent.parent / "docs" / "examples" / "evidence"
CVE = "CVE-2021-23337"
SIZES = ((1440, 900), (1920, 1080))


def finding():
    return Finding(key="k", vuln_id=CVE, title="Command injection in template",
                   package=dict(name="lodash", version="4.17.20", ecosystem="npm", purl="pkg:npm/lodash@4.17.20"),
                   asset=dict(identifier="a", system_exposure="open", mission_impact="mef_support_crippled", safety_impact="marginal"),
                   enrichment=dict(nvd_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", nvd_cwes=["CWE-94"],
                                   exploit_sources_checked=["nvd"]))


def prepare(session):
    ids = []
    for name in ("storefront", "agent"):
        target = targets.add_target(name.title(), workspace_id=session, system_exposure="open")
        targets.save_source(target["id"], (EXAMPLES / f"{name}.cdx.json").read_text(), "cyclonedx", workspace_id=session)
        continuous.register(session, targets.get_target(target["id"], session), [finding()])
        ids.append(target["id"])
    return ids


def choose(page, label, name):
    with page.expect_file_chooser() as picked:
        page.get_by_role("button", name=label, exact=True).click()
    picked.value.set_files(EXAMPLES / name)


def walkthrough(page, url, session, shot):
    first, second = prepare(session)
    feed, local = continuous.feed(), continuous.private(session)
    main = page.locator("#monitor main")

    # Details of product A, imported from a file.
    ready(page, url + "evidence?asset=" + first)
    choose(page, "Import JSON", "storefront.details.json")
    expect(page.get_by_label("Entry point")).to_have_value("POST /preview")
    shot(page, "1-asset-details")
    page.get_by_role("button", name="Save details").click()
    expect(main).to_contain_text("Revision 1")

    # A wrong value is explained and nothing is saved.
    page.get_by_label("Build digest").first.fill("sha256:short")
    page.get_by_role("button", name="Save details").click()
    expect(page.locator(".form-error").first).to_contain_text("digest")

    # The document has no effect until it is approved, and then only on product B.
    ready(page, url + "evidence")
    choose(page, "Import OpenVEX", "agent.openvex.json")
    expect(main).to_contain_text("Exact matches on 1 asset")
    shot(page, "2-vex-preview")
    page.get_by_role("button", name="Store document").click()
    expect(main).to_contain_text("Not approved")
    assert not any(r["excluded"] for r in evaluation.rows(local, targets.load_targets(session), latest=True))
    page.get_by_label("Obtained from").fill("Vendor portal")
    page.get_by_label("Approved by").fill("Example Analyst")
    page.get_by_role("button", name="Approve document").click()
    expect(page.get_by_role("button", name="Exclude 1 finding")).to_be_visible()
    shot(page, "3-vex-approved")

    # The person records the exclusion on the finding itself.
    page.locator("table.matches tr", has_text="Exact match").locator(".id-link").click()
    expect(main).to_contain_text("Does it apply?")
    shot(page, "4-candidate")
    page.get_by_label("Approved by").fill("Example Analyst")
    page.get_by_label("What you checked").fill("Compared the build hash with the release page")
    page.get_by_role("button", name="Record decision").click()
    expect(main).to_contain_text("Excluded until")
    shot(page, "5-excluded")

    ready(page, url + "triage")
    expect(page.locator("table.findings tbody tr")).to_have_count(1)
    expect(page.locator("table.excluded tbody tr")).to_have_count(1)
    expect(page.locator(".outcome-chip", has_text="Defer")).to_contain_text("0")
    shot(page, "6-queue-and-history")
    with page.expect_download() as download:
        page.get_by_role("button", name="JSON").click()
    report = json.loads(Path(download.value.path()).read_text())
    assert len(report["findings"]) == len(report["excluded"]) == 1

    # KEV raises product A. Product B stays excluded and asks for another look.
    assert monitor.sync(feed, "kev", lambda *_: {CVE: dict(product="lodash", vendor="Lodash", description="Known exploited.",
                                                            added="2026-12-30", title="Lodash command injection", url=monitor.KEV)})
    while watch.advance(local, feed):
        pass
    ready(page, url + "triage")
    expect(page.locator("table.findings tbody tr")).to_contain_text("Act first")
    page.locator("table.findings .id-link").click()
    expect(main).to_contain_text("E:Active")
    expect(main).to_contain_text("Reachable")
    shot(page, "7-product-a-after-kev")

    # A new build of product B: the document no longer matches, and the finding returns.
    ready(page, url + "evidence?asset=" + second)
    page.get_by_label("Build digest").first.fill("sha256:" + "c" * 64)
    page.get_by_role("button", name="Save details").click()
    expect(main).to_contain_text("Revision 1")
    ready(page, url + "triage")
    expect(page.locator("table.findings tbody tr")).to_have_count(2)
    expect(page.locator("table.excluded")).to_contain_text("Reopened")
    shot(page, "8-returned-to-review")
    page.locator("table.excluded .id-link").click()
    expect(main).to_contain_text("The product or build of the asset changed")

    # Settings change the attention inside a decision only, after a preview.
    ready(page, url + "settings")
    page.get_by_label("Review days for Requires an account").fill("7")
    page.get_by_role("button", name="Preview").click()
    expect(main).to_contain_text("Every SSVC decision stays the same")
    shot(page, "9-organization-settings")
    assert evaluation.replay(local)[1] == []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--shots")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(
            "os.environ", PATCHTRIAGE_CONFIG_DIR=tmp, PATCHTRIAGE_DEPLOYMENT_MODE="local", PATCHTRIAGE_AGENTS="0"
    ), patch.object(continuous, "ACTIVE", True), sync_playwright() as pw, ExitStack() as running:
        monitor.initialize(continuous.feed())
        url = f"http://127.0.0.1:{running.enter_context(serving()).server_port}/"
        browser = pw.chromium.launch()
        errors = []
        for n, (width, height) in enumerate(SIZES):
            session = str(n + 1) * 32
            context = browser.new_context(viewport=dict(width=width, height=height))
            context.add_cookies([dict(name=server.SESSION_COOKIE, value=session, url=url)])
            page = context.new_page()
            page.set_default_timeout(8000)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda r: r.url.startswith((url, "data:", "blob:")) or errors.append("external request " + r.url))
            walkthrough(page, url, session, Shots(args.shots))
            print("evidence walkthrough", width, height, "OK", flush=True)
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
