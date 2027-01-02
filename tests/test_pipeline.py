import json
import re
from pathlib import Path

import pytest

from patchtriage.dedup import dedup
from patchtriage.ingest.parsers import load_file, sniff_format
from patchtriage.models import Asset, Enrichment, VendorAdvisory
from patchtriage.triage.engine import RulesBackend

FIX = Path(__file__).parent / "fixtures"


def _load_all():
    return (load_file(FIX / "trivy_sample.json"),
            load_file(FIX / "grype_sample.json"))


def test_sniff_format():
    assert sniff_format(json.loads((FIX / "trivy_sample.json").read_text())) == "trivy"
    assert sniff_format(json.loads((FIX / "grype_sample.json").read_text())) == "grype"
    assert sniff_format({"results": []}) == "osv"


def test_trivy_parse():
    trivy, _ = _load_all()
    assert len(trivy) == 4
    xz = next(f for f in trivy if f.vuln_id == "CVE-2024-3094")
    assert xz.severity.value == "critical"
    assert xz.cvss_score == 10.0
    assert xz.package.fixed_version.startswith("5.6.1")


def test_grype_ghsa_canonicalized_to_cve():
    _, grype = _load_all()
    lodash = next(f for f in grype if f.package.name == "lodash")
    assert lodash.vuln_id == "CVE-2021-23337"       # CVE preferred over GHSA
    assert "GHSA-35jh-r3h4-6jhm" in lodash.aliases


def test_dedup_merges_cross_scanner():
    trivy, grype = _load_all()
    findings = dedup(trivy + grype)
    # 7 raw -> 4 unique (lodash, libc6 and spring-beans overlap across scanners)
    assert len(findings) == 4
    lodash = next(f for f in findings if f.package.name == "lodash")
    assert sorted(lodash.reported_by) == ["grype", "trivy"]
    libc = next(f for f in findings if "libc" in f.package.name)
    assert sorted(libc.reported_by) == ["grype", "trivy"]
    assert libc.cvss_score == 7.8                    # max kept
    # Trivy calls the ecosystem "jar", Grype "java-archive": same Maven package
    spring = next(f for f in findings if "spring-beans" in f.package.name)
    assert sorted(spring.reported_by) == ["grype", "trivy"]


def test_rules_backend_uses_kev_as_active_ssvc_evidence():
    trivy, _ = _load_all()
    findings = dedup(trivy)
    f = findings[0]
    f.asset = Asset(
        identifier="x", system_exposure="open", automatable="yes",
        mission_impact="mef_failure", safety_impact="critical",
    )
    f.enrichment = Enrichment(in_cisa_kev=True, epss_score=0.9)
    result = RulesBackend().triage(f)
    assert result["priority"] == "P1"
    assert result["action"] == "patch_immediately"
    assert result["ssvc"]["exploitation"]["value"] == "active"


def test_rules_backend_low_signal_is_low_priority():
    trivy, _ = _load_all()
    findings = dedup(trivy)
    f = findings[-1]
    f.enrichment = Enrichment(epss_score=0.001, nvd_cvss_score=4.0)
    result = RulesBackend().triage(f)
    assert result["priority"] in ("P3", "P4")


def test_rules_backend_keeps_runtime_as_supplemental_evidence():
    trivy, _ = _load_all()
    f = dedup(trivy)[0]
    f.asset.system_exposure = "controlled"
    f.asset.automatable = "no"
    f.asset.mission_impact = "degraded"
    f.asset.safety_impact = "negligible"
    f.asset.runtime_observed = True
    f.enrichment = Enrichment(epss_score=0.6, nvd_cvss_score=8.0)
    result = RulesBackend().triage(f)
    assert result["priority"] == "P4"
    assert result["ssvc"]["supplemental"]["runtime_observed"] is True


# ---------------------------------------------------------------- new layers
from patchtriage.context import apply_context, load_inventory
from patchtriage.evalcmp import evaluate
from patchtriage.plan import build_plan
from patchtriage.presentation import (
    evaluation_outcome,
    priority_basis,
    priority_definition,
    priority_evidence,
)
from patchtriage.report.html import render_html


def _triaged_findings():
    trivy, grype = _load_all()
    findings = dedup(trivy + grype)
    for f in findings:
        f.asset.internet_exposed = True
        f.asset.criticality = "critical"
        f.asset.system_exposure = "open"
        f.asset.automatable = "yes"
        f.asset.mission_impact = "mef_failure"
        f.asset.safety_impact = "critical"
    libc = next(f for f in findings if "libc" in f.package.name)
    libc.enrichment = Enrichment(in_cisa_kev=True, kev_ransomware=True,
                                 epss_score=0.856, nvd_cvss_score=7.8)
    xz = next(f for f in findings if f.package.name == "xz-utils")
    xz.enrichment = Enrichment(epss_score=0.372, nvd_cvss_score=10.0)
    lodash = next(f for f in findings if f.package.name == "lodash")
    lodash.enrichment = Enrichment(epss_score=0.018, nvd_cvss_score=7.2)
    from patchtriage.triage.engine import RulesBackend, run_triage
    return run_triage(findings, RulesBackend())


def test_context_apply(tmp_path):
    inv = tmp_path / "assets.yaml"
    inv.write_text(
        "assets:\n  - match: 'web-frontend*'\n    criticality: critical\n"
        "    internet_exposed: true\n    reachable: true\n"
        "    runtime_observed: true\n    context_sources: [otel, falco]\n"
        "    system_exposure: open\n    automatable: yes\n"
        "    mission_impact: mef_failure\n    safety_impact: marginal\n"
        "    owner: platform-team\n    notes: customer checkout\n")
    trivy, _ = _load_all()
    findings = dedup(trivy)
    n = apply_context(findings, load_inventory(inv))
    assert n == len(findings)
    assert all(f.asset.criticality == "critical" for f in findings)
    assert all(f.asset.internet_exposed for f in findings)
    assert all(f.asset.reachable for f in findings)
    assert all(f.asset.runtime_observed for f in findings)
    assert all(f.asset.context_sources == ["otel", "falco"] for f in findings)
    assert all(f.asset.system_exposure == "open" for f in findings)
    assert all(f.asset.automatable == "yes" for f in findings)
    assert all(f.asset.mission_impact == "mef_failure" for f in findings)
    assert all(f.asset.safety_impact == "marginal" for f in findings)
    assert all(f.asset.owner == "platform-team" for f in findings)


def test_plan_ranks_kev_action_first():
    findings = _triaged_findings()
    actions = build_plan(findings)
    assert actions[0].package == "libc6"          # KEV beats CVSS 10.0
    assert actions[0].kev_count == 1
    assert actions[0].kind == "upgrade"
    assert "2.36-9+deb12u3" in actions[0].summary


def test_eval_patchtriage_beats_cvss_at_k1():
    findings = _triaged_findings()
    rows = evaluate(findings, budgets=[1])
    assert rows[0].kev_baseline == 0              # CVSS order misses the KEV
    assert rows[0].kev_epss == 1                  # strongest simple baseline
    assert rows[0].kev_patchtriage == 1           # we catch it
    assert rows[0].epss_epss == 0.856
    assert rows[0].epss_patchtriage > rows[0].epss_baseline


def test_eval_empty_inventory_has_no_comparison_rows():
    assert evaluate([]) == []


def test_eval_flags_a_budget_boundary_that_falls_inside_a_tie():
    from patchtriage.models import Enrichment

    findings = _triaged_findings()
    for finding in findings:
        finding.enrichment = Enrichment()  # identical signals everywhere
        finding.cvss_score = 5.0
    row = evaluate(findings, budgets=[1])[0]
    # With every key equal, which finding is "first" is input order alone.
    assert {"cvss", "epss", "kev"} <= set(row.boundary_ties)
    assert evaluate(findings, budgets=[len(findings)])[0].boundary_ties == []


def test_eval_tie_is_not_reported_when_order_cannot_change_counts():
    from patchtriage.models import Enrichment

    findings = _triaged_findings()
    for finding in findings:
        finding.enrichment = Enrichment()
        finding.cvss_score = 5.0
        finding.triage["priority"] = "P4"  # same KEV, urgency and EPSS
    assert evaluate(findings, budgets=[1])[0].boundary_ties == []


def test_eval_context_counts_unresolved_kev_lookups():
    from patchtriage.evalcmp import evaluation_context

    findings = _triaged_findings()
    for finding in findings:
        if not finding.enrichment.in_cisa_kev:
            finding.enrichment.retrieval_status["kev"] = "failed"
    context = evaluation_context(findings)
    assert context["kev_unknown"] == sum(
        not f.enrichment.in_cisa_kev for f in findings)
    html = render_html(findings, build_plan(findings), evaluate(findings),
                       eval_context={**context, "findings": 999})
    assert "Denominator: 999 findings" in html
    assert "unresolved KEV lookup" in html


def test_eval_context_records_denominators_and_missing_signals():
    from patchtriage.evalcmp import evaluation_context

    findings = _triaged_findings()
    findings[0].enrichment.epss_score = None
    context = evaluation_context(findings)
    assert context["findings"] == len(findings)
    assert context["epss_missing"] >= 1
    assert context["kev_listed"] == sum(
        f.enrichment.in_cisa_kev for f in findings)
    assert "not independent" in context["urgent_label"]


def test_ssvc_urgent_column_is_a_reference_not_a_winner():
    findings = _triaged_findings()
    html = render_html(findings, build_plan(findings), evaluate(findings))
    assert "self-consistency" in html
    # The last cell of each evaluation row is SSVC's own urgent count.
    cells = re.findall(
        r'<td class="([^"]*)" title="Reference: SSVC\'s own urgent '
        r'decisions">\d+/\d+</td></tr>', html)
    assert cells and all("win" not in classes for classes in cells)
    assert "Urgent · SSVC (reference)" in html


def test_priority_is_explained_in_plain_language_and_evidence():
    findings = _triaged_findings()
    libc = next(f for f in findings if "libc" in f.package.name)
    assert priority_definition("P1")["label"] == "Immediate"
    assert priority_basis(libc).startswith("The SSVC Deployer path")
    checks = {check["label"]: check for check in priority_evidence(libc)}
    assert checks["Exploitation"]["status"] == "confirmed"
    assert "Active" in checks["Exploitation"]["value"]
    assert checks["Fix readiness"]["status"] == "confirmed"


def test_evaluation_is_presented_as_user_outcomes():
    findings = _triaged_findings()
    row = evaluate(findings, budgets=[1])[0]
    outcome = evaluation_outcome(row, len(findings))
    assert outcome["review_reduction_pct"] == 75.0
    assert outcome["kev_coverage_pct"] == 100.0
    assert outcome["kev_gain_points"] == 100.0
    assert outcome["additional_kev_vs_cvss"] == 1


def test_html_report_renders():
    findings = _triaged_findings()
    actions = build_plan(findings)
    html = render_html(findings, actions, evaluate(findings))
    # Embedded font data is random text that can contain any word.
    html = re.sub(r"data:font/woff2;base64,[A-Za-z0-9+/=]+", "", html)
    assert "<!doctype html>" in html
    assert "CVE-2023-4911" in html
    assert "Remediation plan" in html
    assert "Why Immediate" in html
    assert ">Immediate<" in html
    assert "Why P1" not in html
    assert all(code not in html for code in ("P1", "P2", "P3", "P4"))
    assert 'class="evidence"' in html
    assert "Exploitation" in html
    assert "smaller first-pass queue" in html
    assert "environment context decides" in html
    assert "cdn" not in html.lower()              # must stay self-contained


def test_html_report_renders_vendor_evidence():
    findings = _triaged_findings()
    findings[0].enrichment.vendor_sources_checked = ["debian"]
    findings[0].enrichment.vendor_advisories = [VendorAdvisory(
        source="debian", advisory_id=findings[0].vuln_id,
        title="Debian tracker record",
        url=f"https://security-tracker.debian.org/tracker/{findings[0].vuln_id}",
        products=["libc6 (bookworm: resolved)"],
        fixed_versions=["libc6 bookworm: 2.36-9+deb12u3"],
    )]
    html = render_html(findings, build_plan(findings), evaluate(findings))
    assert "Official vendor advisories" in html
    assert "DEBIAN" in html
    assert "2.36-9+deb12u3" in html


def test_html_report_explains_empty_input_without_a_false_comparison():
    html = render_html([], [], evaluate([]))
    assert "No vulnerability records were reported" in html
    assert "No SSVC assessment was required" in html
    assert "Outcome at a top-" not in html


def test_html_report_surfaces_incomplete_coverage_instead_of_clean_result():
    html = render_html(
        [], [], evaluate([]),
        coverage={
            "status": "incomplete", "complete": False,
            "total_components": 2, "failed_components": 2,
            "errors": ["OSV query failed"],
        },
        coverage_warnings=["Provider scope could not be verified."],
    )
    assert "evidence coverage is limited" in html
    assert "Status: incomplete" in html
    assert "OSV query failed" in html
    assert "Provider scope could not be verified" in html
    assert "No vulnerabilities found" not in html


# ---------------------------------------------------------------- audit layer
from patchtriage.triage.audit import audit_all, audit_finding
from patchtriage.triage.engine import RulesBackend as _RB


def test_audit_verifies_clean_decisions():
    findings = _triaged_findings()
    summary = audit_all(findings)
    assert summary["verified"] == summary["total"] == len(findings)
    assert all(f.triage["audit"]["verified"] for f in findings)


def test_audit_catches_fabricated_number():
    findings = _triaged_findings()
    f = findings[0]
    f.triage["rationale"] = "EPSS of 0.99 demands urgency."   # real epss differs
    result = audit_finding(f, _RB())
    assert not result["verified"]
    assert any(fl.startswith("fabricated_number") for fl in result["flags"])


def test_audit_catches_ssvc_priority_mismatch():
    findings = _triaged_findings()
    libc = next(f for f in findings if "libc" in f.package.name)
    libc.triage["priority"] = "P4"
    libc.triage["rationale"] = "seems fine"
    result = audit_finding(libc, _RB())
    assert any(fl.startswith("ssvc_priority_mismatch") for fl in result["flags"])


def test_audit_catches_patch_without_fix():
    findings = _triaged_findings()
    f = findings[0]
    f.package.fixed_version = ""
    f.triage["action"] = "patch_immediately"
    f.triage["rationale"] = "patch it"
    result = audit_finding(f, _RB())
    assert "patch_without_fix" in result["flags"]


def test_audit_catches_ssvc_action_and_deadline_mismatch():
    findings = _triaged_findings()
    f = findings[0]
    f.triage["action"] = "monitor"
    f.triage["suggested_deadline_days"] = 999
    result = audit_finding(f, _RB())
    assert any(flag.startswith("ssvc_action_mismatch") for flag in result["flags"])
    assert any(flag.startswith("ssvc_deadline_mismatch") for flag in result["flags"])


# ---------------------------------------------------------------- sbom input
def test_empty_sbom_reports_no_components(tmp_path):
    # A populated SBOM is resolved online via OSV.dev (see test_sbom.py); an
    # empty one has nothing to resolve, and the error should say exactly that.
    spdx = tmp_path / "sbom.json"
    spdx.write_text('{"spdxVersion": "SPDX-2.3", "packages": []}',
                    encoding="utf-8")
    with pytest.raises(ValueError, match="no components"):
        load_file(spdx)


def _identity_raw(name, ecosystem, purl="", vuln="CVE-2024-1111"):
    from patchtriage.models import Asset, Package, RawFinding, Severity
    return RawFinding(
        vuln_id=vuln, source_scanner="test",
        package=Package(name=name, version="1.0.0", ecosystem=ecosystem,
                        purl=purl),
        asset=Asset(identifier="repo"), severity=Severity.HIGH)


def test_npm_names_are_exact_identities():
    findings = dedup([_identity_raw(name, "npm") for name in
                      ("foo-bar", "foobar", "foo_bar", "@a/foo", "@b/foo")])
    assert len(findings) == 5


def test_pypi_spelling_variants_are_one_project():
    findings = dedup([_identity_raw(name, "pypi") for name in
                      ("python-dateutil", "python_dateutil", "Python.Dateutil")])
    assert len(findings) == 1


def test_maven_namespace_is_preserved():
    findings = dedup([
        _identity_raw("a.b:core", "maven"), _identity_raw("a-b:core", "maven")])
    assert len(findings) == 2


def test_purl_and_plain_scoped_npm_correlate():
    findings = dedup([
        _identity_raw("@acme/ui", "npm"),
        _identity_raw("@acme/ui", "npm", purl="pkg:npm/%40acme/ui@1.0.0")])
    assert len(findings) == 1


def test_finding_without_ecosystem_joins_pypi_peer():
    findings = dedup([_identity_raw("python_dateutil", ""),
                      _identity_raw("python-dateutil", "pypi")])
    assert len(findings) == 1


def test_legacy_key_maps_to_the_old_normalized_form():
    from patchtriage.dedup import legacy_finding_key
    assert legacy_finding_key(
        "CVE-1|pypi||python-dateutil|2.0|host|a") == (
        "CVE-1|pypi||pythondateutil|2.0|host|a")


def test_empty_ecosystem_keeps_npm_case_when_joining_a_peer():
    findings = dedup([_identity_raw("JSONStream", "npm"),
                      _identity_raw("JSONStream", "")])
    assert len(findings) == 1


def _alias_raw(vuln, aliases=(), scanner="test"):
    raw = _identity_raw("lodash", "npm", vuln=vuln)
    return raw.model_copy(update={"aliases": list(aliases),
                                  "source_scanner": scanner})


def _by_id(findings):
    return {f.vuln_id: f for f in findings}


def test_advisory_with_two_cves_is_split_per_cve():
    findings = _by_id(dedup([
        _alias_raw("GHSA-aaaa-bbbb-cccc", ["CVE-2024-2", "CVE-2024-1"])]))
    assert set(findings) == {"CVE-2024-1", "CVE-2024-2"}
    for cve, other in (("CVE-2024-1", "CVE-2024-2"),
                       ("CVE-2024-2", "CVE-2024-1")):
        assert findings[cve].aliases == ["GHSA-aaaa-bbbb-cccc"]
        assert findings[cve].related_ids == [other]


def test_split_advisory_merges_with_each_scanners_cve_row():
    findings = _by_id(dedup([
        _alias_raw("CVE-2024-1", scanner="trivy"),
        _alias_raw("GHSA-aaaa-bbbb-cccc", ["CVE-2024-1", "CVE-2024-2"],
                   scanner="osv"),
        _alias_raw("CVE-2024-2", scanner="trivy"),
    ]))
    assert set(findings) == {"CVE-2024-1", "CVE-2024-2"}
    assert findings["CVE-2024-1"].reported_by == ["osv", "trivy"]
    assert findings["CVE-2024-2"].reported_by == ["osv", "trivy"]


def test_advisory_only_row_counts_toward_each_cve_it_is_linked_to():
    # Neither CVE absorbs the advisory-only row alone, and no CVE-less
    # duplicate finding (which enrichment could not match) is left behind.
    rows = [
        _alias_raw("CVE-2024-1", ["GHSA-aaaa-bbbb-cccc"]),
        _alias_raw("CVE-2024-2", ["GHSA-aaaa-bbbb-cccc"]),
        _alias_raw("GHSA-aaaa-bbbb-cccc", scanner="ghsa-only"),
    ]
    for ordered in (rows, rows[::-1]):
        findings = _by_id(dedup(ordered))
        assert set(findings) == {"CVE-2024-1", "CVE-2024-2"}
        assert findings["CVE-2024-1"].reported_by == ["ghsa-only", "test"]
        assert findings["CVE-2024-1"].related_ids == ["CVE-2024-2"]


def test_record_reported_as_a_cve_is_not_split_by_its_cve_aliases():
    raw = _alias_raw("CVE-2024-1", ["CVE-2024-2"]).model_copy(
        update={"source_id": "CVE-2024-1"})
    findings = dedup([raw])
    assert [f.vuln_id for f in findings] == ["CVE-2024-1"]
    assert findings[0].related_ids == ["CVE-2024-2"]
    assert findings[0].aliases == []


def test_scanner_canonicalized_advisory_is_still_split():
    # Grype/OSV parsers put a CVE in vuln_id; source_id keeps the GHSA.
    raw = _alias_raw("CVE-2024-1", ["CVE-2024-2", "GHSA-aaaa-bbbb-cccc"]
                     ).model_copy(update={"source_id": "GHSA-aaaa-bbbb-cccc"})
    assert sorted(f.vuln_id for f in dedup([raw])) == [
        "CVE-2024-1", "CVE-2024-2"]


def test_distribution_bundle_ids_do_not_link_unrelated_advisories():
    findings = _by_id(dedup([
        _alias_raw("GHSA-aaaa-aaaa-aaaa", ["RHSA-2024:1", "CVE-2024-1"]),
        _alias_raw("GHSA-bbbb-bbbb-bbbb", ["RHSA-2024:1", "CVE-2024-2"]),
        _alias_raw("GHSA-aaaa-aaaa-aaaa", scanner="ghsa-only"),
    ]))
    assert set(findings) == {"CVE-2024-1", "CVE-2024-2"}
    assert "ghsa-only" in findings["CVE-2024-1"].reported_by
    assert "ghsa-only" not in findings["CVE-2024-2"].reported_by


def test_two_step_alias_chain_reaches_the_cve():
    findings = dedup([
        _alias_raw("GHSA-aaaa-bbbb-cccc", ["PYSEC-2024-1"], scanner="a"),
        _alias_raw("PYSEC-2024-1", ["CVE-2024-1"], scanner="b"),
        _alias_raw("CVE-2024-1", scanner="c"),
    ])
    assert [f.vuln_id for f in findings] == ["CVE-2024-1"]
    assert findings[0].reported_by == ["a", "b", "c"]
    assert findings[0].aliases == ["GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1"]


def test_dedup_result_does_not_depend_on_input_order():
    rows = [
        _alias_raw("GHSA-aaaa-bbbb-cccc", ["CVE-2024-2", "CVE-2024-1"]),
        _alias_raw("PYSEC-2024-1", ["GHSA-aaaa-bbbb-cccc"]),
        _alias_raw("CVE-2024-1", ["GHSA-xxxx-yyyy-zzzz"]),
        _alias_raw("GHSA-xxxx-yyyy-zzzz"),
    ]

    def snapshot(findings):
        return sorted((f.key, tuple(f.aliases), tuple(f.related_ids),
                       tuple(f.reported_by)) for f in findings)

    assert snapshot(dedup(rows)) == snapshot(dedup(rows[::-1]))
