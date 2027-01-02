"""What an AI explanation may receive, for every input format and provider."""
import json
import logging

import pytest

from patchtriage.dedup import dedup
from patchtriage.ingest import parsers, sbom
from patchtriage.models import Asset
from patchtriage.triage import engine
from test_agent_queue import endpoint

SECRET = "acme-billing-core"
CVE = "CVE-2026-1000"


def trivy():
    return parsers.parse_trivy({"SchemaVersion": 2, "ArtifactName": SECRET, "Results": [{
        "Target": SECRET + "/package-lock.json", "Type": "npm", "Vulnerabilities": [{
            "VulnerabilityID": CVE, "PkgName": SECRET, "InstalledVersion": "1.0-" + SECRET, "FixedVersion": "2.0",
            "Title": SECRET + " flaw", "Description": "Seen in " + SECRET, "Severity": "HIGH"}]}]})


def grype():
    return parsers.parse_grype({"matches": [{
        "vulnerability": {"id": CVE, "severity": "High", "description": "Seen in " + SECRET, "fix": {"versions": ["2.0"]}},
        "artifact": {"name": SECRET, "version": "1.0", "type": "npm", "purl": "pkg:npm/" + SECRET + "@1.0"}}],
        "source": {"target": SECRET}})


def osv():
    return parsers.parse_osv({"results": [{"source": {"path": "/" + SECRET}, "packages": [{
        "package": {"name": SECRET, "version": "1.0", "ecosystem": "npm"},
        "vulnerabilities": [{"id": CVE, "summary": SECRET, "details": SECRET}]}]}]})


def internal_id():
    for raw in grype():
        yield raw.model_copy(update=dict(vuln_id=SECRET.upper() + "-1", source_id=SECRET))


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
@pytest.mark.parametrize("source", [trivy, grype, osv, internal_id])
def test_names_from_a_scan_file_stay_here(monkeypatch, caplog, capsys, provider, source):
    if provider == "anthropic":
        pytest.importorskip("anthropic")
    caplog.set_level(logging.DEBUG)
    findings = dedup(list(source()))
    assert findings and SECRET in findings[0].package.name
    with endpoint(monkeypatch, provider, 400) as sent:
        engine.run_triage(findings, engine.get_backend("ai"))
    assert sent and "ssvc_assessment" in sent[0]
    assert SECRET not in "".join(sent).lower()
    assert SECRET not in caplog.text + "".join(capsys.readouterr())


def test_a_package_matched_by_osv_dev_is_public():
    vuln = dict(id="GHSA-xxxx", aliases=[CVE], summary="Prototype pollution in lodash", affected=[])
    package = sbom.Package(name="lodash", version="4.17.20", ecosystem="npm", purl="pkg:npm/lodash@4.17.20")
    finding = dedup([sbom.raw_from_osv_vuln(vuln, package, Asset(identifier=SECRET))])[0]
    payload = json.loads(engine._finding_payload(finding))
    assert payload["package"]["name"] == "lodash" and payload["package"]["version"] == "4.17.20"
    assert payload["title"] == "Prototype pollution in lodash" and SECRET not in str(payload)
    fork = finding.model_copy(update={"package": package.model_copy(update={"version": "4.17.20-" + SECRET})})
    assert SECRET not in engine._finding_payload(fork)


def test_a_package_named_by_a_vendor_advisory_is_public():
    finding = dedup(list(grype()))[0]
    finding.package.name = "openssl"
    assert "openssl" not in engine._finding_payload(finding)
    from patchtriage.models import VendorAdvisory
    fields = {k: "x" for k, v in VendorAdvisory.model_fields.items() if v.is_required()}
    finding.enrichment.vendor_advisories = [VendorAdvisory(**dict(fields, products=["openssl 3.0"]))]
    payload = json.loads(engine._finding_payload(finding))
    assert payload["package"]["name"] == "openssl" and payload["description"] == ""



@pytest.mark.parametrize("value,public", [
    (CVE, True), ("GHSA-35jh-r3h4-6jhm", True), ("RHSA-2024:1234", True), ("DSA-5555-1", True), ("PYSEC-2024-12", True),
    ("UBUNTU-CVE-2024-3094", True), ("ALAS2-2024-1234", True), ("SUSE-SU-2024:1234-1", True), ("GO-2024-1234", True),
    ("GO-ACME-BILLING", False), ("OSV-ACME", False), ("CVE-2026-1000-ACME", False), ("GHSA-acme-billing-core", False)])
def test_only_the_shape_of_a_real_advisory_id_is_public(value, public):
    finding = dedup(list(grype()))[0].model_copy(update={"vuln_id": value})
    assert (json.loads(engine._finding_payload(finding))["vuln_id"] == value) is public
