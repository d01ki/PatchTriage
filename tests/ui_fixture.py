"""Deterministic records for browser checks. Never imported by the product.

Everything goes through the shipped sync, capture and SSVC code, so a screen
rendered from this data exercises the same path as live collectors.
"""
import math
from datetime import datetime, timedelta

from patchtriage import feeds, monitor, targets, watch
from patchtriage.models import Finding

# name, package, count, exposure, mission, safety, automatable
PRODUCTS = [
    ("edge-gateway", "VPN Gateway", 1, "open", "mission_failure", "critical", "yes"),
    ("public-web", "Web Server", 2, "open", "mission_failure", "critical", "yes"),
    ("order-app", "App Server", 12, "controlled", "mission_failure", "catastrophic", "yes"),
    ("batch-worker", "Library", 41, "controlled", "mef_failure", "marginal", "yes"),
    ("internal-tools", "Utility", 186, "small", "degraded", "negligible", "no"),
]
VECTORS = ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
           "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"]
# Named rows match the design reference: identifier, KEV, PoC, reachability.
NAMED = {
    "edge-gateway": [("CVE-2026-48102", True, True, "reachable")],
    "public-web": [("CVE-2026-39128", True, True, "possible"), ("CVE-2026-39140", True, False, "reachable")],
    "order-app": [("CVE-2026-29016", False, True, "reachable")],
    "batch-worker": [("CVE-2026-18342", False, True, "unknown")],
}


def cve(number):
    return f"CVE-2026-{number}"


def seed_feed(path, now):
    """Replay 90 daily synchronizations so first-observed dates are genuine."""
    monitor.initialize(path)
    number = 50000
    for age in reversed(range(90)):
        at = now - timedelta(days=age)
        step = 89 - age
        # A window rather than a literal per-day table: growth plus a weekly dip.
        count = int(70 + max(0, step - 58) * 5.6 + 14 * math.sin(step / 2.1))
        if not age:
            count = 248
        rows = {}
        # Same local time of day in every JST day, never later than "now".
        local = at.astimezone(monitor.JST)
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        for i in range(count):
            number += 1
            rows[cve(number)] = dict(
                description="Improper input validation in an example component allows remote impact.",
                published=(midnight + (local - midnight) * (i + .5) / count).astimezone(monitor.UTC).strftime("%Y-%m-%dT%H:%M:%S.000"),
                status="Analyzed", cvss=5.0 + (i % 50) / 10, vector=VECTORS[i % len(VECTORS)], cwes=[],
                poc=[f"https://example.org/advisories/{number}"] if i < (18 if not age else 5 + step // 9 + step % 4) else [],
                url="https://nvd.nist.gov/vuln/detail/" + cve(number))
        if not age:
            for group in NAMED.values():
                for key, _, poc, _ in group:
                    rows[key] = dict(description="An unauthenticated attacker can execute code through a crafted request.",
                                     published="2026-05-04T10:00:00.000", status="Analyzed", cvss=9.8,
                                     vector=VECTORS[0], cwes=["CWE-78"],
                                     poc=["https://example.org/exploits/" + key] if poc else [],
                                     url="https://nvd.nist.gov/vuln/detail/" + key)
        assert monitor.sync(path, "nvd", lambda *_: rows, now=at)
        additions = {}
        for day in range(step + 1):
            date = str((now - timedelta(days=89 - day)).date())
            for i in range((day * 7 % 5) // 2 if day != 89 else 2):
                additions[cve(10000 + day * 10 + i)] = dict(
                    product="Example Appliance", vendor="Example", description="Known exploited vulnerability.",
                    added=date, title="Example Appliance command injection", url=monitor.KEV)
        if not age:
            for group in NAMED.values():
                for key, kev, _, _ in group:
                    if kev:
                        additions[key] = dict(product="VPN Gateway", vendor="Example", added=str(now.date()),
                                              description="Exploited in the wild.", title="Example VPN Gateway authentication bypass",
                                              url=monitor.KEV)
        assert monitor.sync(path, "kev", lambda *_: additions, now=at)
        trending = 3 + step // 11 + step % 3
        assert monitor.sync(path, "x", lambda *_: {
            cve(50001 + i): dict(today=9, previous=2, partial=False, url="https://api.x.com/2/tweets/search/recent")
            for i in range(12 if not age else trending)}, now=at)
    for source in ("github", "epss", "cve", "exploitdb"):
        assert monitor.sync(path, source, lambda *_: {}, now=now)


def seed_workspace(session, continuous):
    from patchtriage import review
    number, reach = 51000, {}
    for name, package, count, exposure, mission, safety, auto in PRODUCTS:
        target = targets.add_target(name, workspace_id=session, system_exposure=exposure,
                                    mission_impact=mission, safety_impact=safety)
        findings = []
        named = NAMED.get(name, [])
        for i in range(count):
            if i < len(named):
                key = named[i][0]
                reach[key] = named[i][3]
            else:
                number += 1
                key = cve(number)
            finding = Finding(
                key=f"{package}-{i}", vuln_id=key, package={"name": package, "version": f"{1 + i % 4}.{i % 10}.0"},
                asset={"identifier": name, "system_exposure": exposure, "mission_impact": mission,
                       "safety_impact": safety, "automatable": auto},
                enrichment={"exploit_sources_checked": ["nvd", "exploitdb"], "retrieval_status": {"kev": "not_listed"}},
                ssvc_inputs={"automatable": auto, "exploitation": "public_poc"} if name == "order-app"
                else {"automatable": auto})
            findings.append(finding)
        continuous.register(session, target, findings)
    local = continuous.private(session)
    assets = targets.load_targets(session)
    valid = {(t["id"], t.get("input_revision", 0)) for t in assets}
    rows = [r for r in review.project(local, watch.timeline(local, assets)) if r["latest"]]
    skipped = 0
    for row in rows:
        known = reach.get(row["cve"])
        if known == "unknown" or not known and skipped < 25:
            skipped += 1
            continue  # left open for an analyst
        review.confirm(local, continuous.feed(), row["id"], row["at"], known or "unreachable",
                       "Fixture network trace", valid, code_path="called" if known else "not_called")
