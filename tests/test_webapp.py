"""End-to-end GUI API test against a live localhost server (no browser).

Exercises the full flow: add target -> attach SBOM -> run -> fetch report.
The SBOM flow runs offline against a mocked OSV.dev; only the
network-marked variant contacts the live providers.
"""

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from patchtriage.assess import combine_coverage as _combine_coverage
from patchtriage.webapp.server import Handler

FIX = Path(__file__).parent / "fixtures"
_OPENERS = {}


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path / "cfg"))
    for key in (
        "PATCHTRIAGE_AI_PROVIDER",
        "PATCHTRIAGE_AI_API_KEY",
        "PATCHTRIAGE_AI_BASE_URL",
        "PATCHTRIAGE_AI_MODEL",
        "PATCHTRIAGE_AI_SCREEN_MODEL",
        "PATCHTRIAGE_AI_DEEP_MODEL",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    port = _free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    _OPENERS.pop(base, None)
    yield base
    _OPENERS.pop(base, None)
    httpd.shutdown()
    httpd.server_close()


def _new_opener():
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar()))


def _request(opener, method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    request_headers = {"Content-Type": "application/json"}
    request_headers.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=request_headers)
    try:
        with opener.open(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _req(method, url, body=None, headers=None):
    parsed = urlsplit(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    opener = _OPENERS.setdefault(base, _new_opener())
    return _request(opener, method, url, body, headers)


def test_config_lists_rules_backend(server):
    status, cfg = _req("GET", server + "/api/config")
    assert status == 200
    assert cfg["backends"] == ["rules"]
    assert cfg["has_key"] is False
    assert "offline-demo" in cfg["capabilities"]
    assert "ssvc-deployer" in cfg["capabilities"]
    assert "kev-baseline" in cfg["capabilities"]
    assert "vendor-advisories" in cfg["capabilities"]


def test_config_lists_provider_neutral_ai_backends(
        server, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_AI_PROVIDER", "ollama")
    monkeypatch.setenv("PATCHTRIAGE_AI_MODEL", "local-security-model")
    status, cfg = _req("GET", server + "/api/config")
    assert status == 200
    assert cfg["backends"] == ["rules", "ai", "cascade"]
    assert cfg["has_ai"] is True
    assert cfg["ai_provider"] == "openai-compatible"
    assert cfg["data_isolation"] == "anonymous-session"
    assert cfg["retention_hours"] == 6
    assert cfg["connectors"] == {
        "msrc": "public", "rhsa": "public", "usn": "public",
        "debian": "public", "ghsa": "public-rate-limit",
    }


def test_provider_coverage_boundary_cannot_be_overwritten_by_parser_success():
    coverage = _combine_coverage(
        {"status": "no_package_inventory", "complete": False},
        {"source_type": "scanner:osv", "complete": True, "records": 0},
        "no_package_inventory",
    )
    assert coverage["status"] == "no_package_inventory"
    assert coverage["complete"] is False


def test_add_and_delete_target(server):
    status, t = _req("POST", server + "/api/targets",
                     {"name": "checkout", "url": "https://example.com",
                      "criticality": "critical", "internet_exposed": True,
                      "system_exposure": "open",
                      "mission_impact": "mef_failure",
                      "safety_impact": "marginal",
                      "reachable": True, "runtime_observed": True,
                      "context_sources": ["otel"]})
    assert status == 201
    assert t["name"] == "checkout" and t["url"] == "https://example.com"
    assert t["reachable"] is True and t["runtime_observed"] is True
    assert t["system_exposure"] == "open"
    assert t["automatable"] == "unknown"
    assert t["mission_impact"] == "mef_failure"
    assert t["safety_impact"] == "marginal"
    assert t["context_sources"] == ["otel"]
    _, targets = _req("GET", server + "/api/targets")
    assert len(targets) == 1
    status, _ = _req("DELETE", server + f"/api/targets/{t['id']}")
    assert status == 204
    _, targets = _req("GET", server + "/api/targets")
    assert targets == []


def test_anonymous_browser_sessions_are_isolated(server):
    first = _new_opener()
    second = _new_opener()
    status, target = _request(
        first, "POST", server + "/api/targets", {"name": "private-target"})
    assert status == 201
    _, first_targets = _request(first, "GET", server + "/api/targets")
    _, second_targets = _request(second, "GET", server + "/api/targets")
    assert [item["id"] for item in first_targets] == [target["id"]]
    assert second_targets == []


def test_rejects_unsafe_target_url(server):
    status, response = _req(
        "POST", server + "/api/targets",
        {"name": "unsafe", "url": "javascript:alert(1)"},
    )
    assert status == 400
    assert "http:// or https://" in response["error"]

    status, response = _req(
        "POST", server + "/api/targets",
        {"name": "secret", "url": "https://user:token@example.com/runbook"},
    )
    assert status == 400
    assert "embedded credentials" in response["error"]


def test_rejects_cross_origin_mutation(server):
    status, response = _req(
        "POST", server + "/api/targets", {"name": "cross-site"},
        headers={"Origin": "https://attacker.example"},
    )
    assert status == 403
    assert "cross-origin" in response["error"]


def test_security_headers_are_present(server):
    with urllib.request.urlopen(server + "/") as response:
        page = response.read().decode("utf-8")
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        assert "HttpOnly" in response.headers["Set-Cookie"]
        assert "SameSite=Strict" in response.headers["Set-Cookie"]
    assert "Run the offline demo" in page
    assert "Patch what matters" in page
    assert "Severity informs. Your environment decides." in page
    assert "What are attackers doing?" in page
    assert "How reachable is this system?" in page
    assert "Can exploitation be automated?" in page
    assert "What happens if exploitation succeeds?" in page
    assert "SSVC · A" in page
    assert "SSVC · HI" in page
    assert "<strong>A</strong>" not in page
    assert "<strong>HI</strong>" not in page
    assert "Immediate decisions" in page
    assert "Upload SBOM" in page
    assert "Upload evidence" not in page
    assert "Import repository" in page
    assert "CycloneDX/SPDX JSON" in page
    assert "Categorical outcome — no aggregate SSVC score" in page
    assert "belong to the vulnerability rather than the system" in page
    assert 'id="f-automatable"' not in page
    assert "CERT/CC SSVC" in page
    assert "not a numeric risk score" in page
    assert "PatchTriage stores it as missing" in page
    # The target form states the conservative fallback for each unanswered
    # decision point, and derives Human Impact from the published table
    # instead of asking for it.
    assert "Falls back to " in page
    assert 'fallback:"open"' in page
    assert 'fallback:"mef_support_crippled"' in page
    assert 'fallback:"marginal"' in page
    assert '"marginal|mef_failure": "medium"' in page
    assert "EXP 1.0.1" in page
    assert "MI 2.0.0" in page
    assert "SI 2.0.1" in page
    assert "HI 2.0.2" in page
    # BOD 26-04 inputs and supporting evidence share one optional section.
    assert page.count('<details class="advanced"') == 1
    assert "Optional context · CISA BOD 26-04 policy and supporting evidence" in page
    assert "Supporting context evidence" in page
    assert "Evidence sources" in page
    assert "Review vulnerability-specific SSVC inputs" in page
    assert 'id="backend-static"' in page
    assert 'aria-label="Decision engine" hidden' in page
    assert "const canChoose=available.length>1" in page
    assert "Black Hat" not in page
    assert "Arsenal" not in page
    assert "LOCAL DECISION ENGINE" not in page
    assert "v0.6.0" not in page
    assert all(code not in page for code in ("P1", "P2", "P3", "P4"))


def test_updates_and_validates_ssvc_context(server):
    _, target = _req("POST", server + "/api/targets", {"name": "context"})
    status, updated = _req(
        "POST", server + f"/api/targets/{target['id']}/context",
        {"system_exposure": "controlled",
         "mission_impact": "mef_support_crippled",
         "safety_impact": "critical", "context_sources": ["CMDB"]},
    )
    assert status == 200
    assert updated["system_exposure"] == "controlled"
    assert updated["automatable"] == "unknown"
    assert updated["mission_impact"] == "mef_support_crippled"
    assert updated["safety_impact"] == "critical"
    assert updated["context_sources"] == ["CMDB"]

    status, response = _req(
        "POST", server + f"/api/targets/{target['id']}/context",
        {"system_exposure": "internet-ish"},
    )
    assert status == 400
    assert "system_exposure" in response["error"]


def test_reject_non_scan_non_sbom(server):
    _, t = _req("POST", server + "/api/targets", {"name": "x"})
    status, resp = _req("POST", server + f"/api/targets/{t['id']}/source",
                        {"content": '{"hello": "world"}', "filename": "x.json"})
    assert status == 400
    assert "unrecognized" in resp["error"]


def test_source_requires_existing_target(server):
    status, response = _req(
        "POST", server + "/api/targets/000000000000/source",
        {"content": '{"hello": "world"}', "filename": "x.json"},
    )
    assert status == 404
    assert response["error"] == "no such target"


def test_source_detects_sbom_format(server):
    _, t = _req("POST", server + "/api/targets", {"name": "x"})
    content = (FIX / "sbom_spdx.json").read_text(encoding="utf-8")
    status, resp = _req("POST", server + f"/api/targets/{t['id']}/source",
                        {"content": content, "filename": "sbom_spdx.json"})
    assert status == 200
    assert resp["format"] == "spdx"


def test_empty_scan_is_reported_as_no_vulnerabilities(server):
    _, target = _req("POST", server + "/api/targets", {"name": "empty-scan"})
    content = json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": "empty:latest",
        "ArtifactType": "container_image",
        "Results": [],
    })
    status, _ = _req(
        "POST", server + f"/api/targets/{target['id']}/source",
        {"content": content, "filename": "empty-trivy.json"},
    )
    assert status == 200
    status, summary = _req(
        "POST", server + f"/api/targets/{target['id']}/run",
        {"backend": "rules"},
    )
    assert status == 200
    assert summary["total"] == 0
    assert summary["actions"] == 0
    assert summary["result_state"] == "coverage_incomplete"
    # An empty scanner result carries no component inventory, so the message
    # can only state the boundary: the provider chose the scope.
    assert "not independently verified" in summary["result_message"]
    assert "provider" in summary["result_message"]
    assert summary["source"]["coverage_status"] == "provider_reported"
    assert summary["top_ssvc_decision"] == ""
    assert summary["comparison"] is None


def test_offline_demo_runs_end_to_end(server):
    status, target = _req("POST", server + "/api/demo", {})
    assert status == 201
    assert target["demo"] is True
    status, summary = _req(
        "POST", server + f"/api/targets/{target['id']}/run",
        {"backend": "rules"},
    )
    assert status == 200
    assert summary["total"] == 4
    assert summary["kev"] == 2
    assert summary["vendor_advisories"] == 0
    assert summary["vendor_sources"] == []
    assert summary["comparison"]["kev"] == {
        "cvss": 0, "epss": 1, "kev": 1, "ssvc": 1,
        "patchtriage": 1,
    }
    assert summary["comparison"]["outcome"] == {
        "reviewed": 1,
        "review_reduction_pct": 75.0,
        # k is one quarter of four findings, so a single reviewed finding can
        # only ever reach one of the two known-exploited entries.
        "kev_coverage_pct": 50.0,
        "kev_gain_points": 50.0,
        "additional_kev_vs_cvss": 1,
        "kev_lift_vs_cvss": None,
        "urgent_coverage_pct": 50.0,
    }
    assert summary["comparison"]["urgent"] == {
        "total": 2, "cvss": 0, "epss": 1, "kev": 1, "ssvc": 1,
    }
    # The demo deliberately contains both halves of the Vulnrichment story.
    # CVE-2022-22965 is KEV-listed and CISA publishes Automatable = Yes, so an
    # Open, high-human-impact deployment lands on Immediate. CVE-2023-4911 is
    # equally KEV-listed but CISA publishes Automatable = No (local privilege
    # escalation is not automatable at scale), so it lands on Out-of-Cycle
    # instead of the Immediate produced by the conservative "assume Yes"
    # default: an authoritative input correcting an over-prioritization.
    assert summary["outcomes"] == {
        "immediate": 1, "out_of_cycle": 1, "scheduled": 2, "defer": 0,
    }
    assert summary["top_ssvc_decision"] == "Immediate"
    assert summary["ssvc_confirmation_fields"] == ["automatable"]
    assert summary["top_deadline_days"] == 3
    assert summary["explanation"]["vuln_id"] == "CVE-2022-22965"
    assert summary["explanation"]["outcome_label"] == "Immediate"
    assert summary["explanation"]["basis"].startswith(
        "The SSVC Deployer path"
    )
    assert summary["evaluated_context"] == {
        "system_exposure": "open",
        "mission_impact": "mef_failure", "safety_impact": "critical",
        "context_sources": ["OpenTelemetry", "Falco"],
        # The demo does not opt into CISA BOD 26-04, so it stays a reference
        # result and the SSVC deadline remains effective.
        "publicly_exposed": "unknown",
        "bod2604_applicability": "unknown",
    }
    assert summary["response_policy"]["applied"] is False
    assert summary["action_queue"][0]["effective_rule"] == "ssvc_only"
    assert (summary["action_queue"][0]["effective_deadline_days"]
            == summary["top_deadline_days"])
    assert summary["explanation"]["ssvc"]["decision"] == "immediate"
    assert (summary["explanation"]["ssvc"]["automatable"]["source"]
            == "CISA Vulnrichment")
    assert summary["explanation"]["checks"][0]["status"] == "confirmed"
    assert summary["explanation"]["ssvc"]["supplemental"]["runtime_observed"] is True
    assert len(summary["ssvc_inputs"]) == 4
    assert all("exploitation" in item and "automatable" in item
               for item in summary["ssvc_inputs"])
    assert summary["duration_ms"] >= 0
    status, same_target = _req("POST", server + "/api/demo", {})
    assert status == 200
    assert same_target["id"] == target["id"]
    _, targets = _req("GET", server + "/api/targets")
    assert len(targets) == 1


def test_analyst_can_confirm_per_vulnerability_ssvc_inputs(server):
    _, target = _req("POST", server + "/api/demo", {})
    _, first = _req(
        "POST", server + f"/api/targets/{target['id']}/run",
        {"backend": "rules"},
    )
    finding = next(
        item for item in first["ssvc_inputs"]
        if item["exploitation"]["value"] != "active"
    )
    status, saved = _req(
        "POST", server + f"/api/targets/{target['id']}/ssvc-inputs",
        {"inputs": [{
            "finding_key": finding["finding_key"],
            "exploitation": "none",
            "automatable": "no",
        }]},
    )
    assert status == 200
    assert saved["overrides"] == 1
    _, rerun = _req(
        "POST", server + f"/api/targets/{target['id']}/run",
        {"backend": "rules"},
    )
    updated = next(
        item for item in rerun["ssvc_inputs"]
        if item["finding_key"] == finding["finding_key"]
    )
    assert updated["exploitation"]["value"] == "none"
    assert updated["automatable"]["value"] == "no"
    assert updated["exploitation"]["source"] == "analyst-confirmed SSVC input"
    assert updated["automatable"]["source"] == "analyst-confirmed SSVC input"


def test_sbom_run_end_to_end_with_stubbed_providers(server, monkeypatch,
                                                    tmp_path):
    """The SBOM flow over HTTP, with OSV mocked and enrichment skipped.

    Keeps add -> attach SBOM -> run -> report covered in CI; the live
    variant below is network-marked and runs outside the required checks.
    """
    import httpx

    import patchtriage.assess as assessmod

    vuln_id = "GHSA-35jh-r3h4-6jhm"
    record = {
        "id": vuln_id,
        "aliases": ["CVE-2021-23337"],
        "summary": "Command injection in lodash",
        "affected": [{
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER",
                        "events": [{"introduced": "0"},
                                   {"fixed": "4.17.21"}]}],
        }],
    }
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": vuln_id}]}
                if "lodash" in json.dumps(q) else {}
                for q in queries
            ]})
        if request.url.path == f"/v1/vulns/{vuln_id}":
            return httpx.Response(200, json=record)
        return httpx.Response(404, json={})

    real_client = httpx.Client
    monkeypatch.setattr(
        httpx, "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler),
                                     **kwargs))
    monkeypatch.setattr(assessmod, "enrich", lambda findings, **kwargs: None)
    monkeypatch.setenv("PATCHTRIAGE_CACHE_DIR", str(tmp_path / "cache"))

    _, t = _req("POST", server + "/api/targets",
                {"name": "demo", "url": "https://example.com",
                 "criticality": "high", "internet_exposed": True})
    content = (FIX / "sbom_spdx.json").read_text(encoding="utf-8")
    st, _ = _req("POST", server + f"/api/targets/{t['id']}/source",
                 {"content": content, "filename": "sbom_spdx.json"})
    assert st == 200
    st, summary = _req("POST", server + f"/api/targets/{t['id']}/run",
                       {"backend": "rules"})
    assert st == 200, summary
    assert "/v1/querybatch" in seen
    assert summary["total"] == 1
    assert summary["result_state"] != "coverage_incomplete"
    assert summary["report_url"] == f"/report/{t['id']}"
    with _OPENERS[server].open(server + f"/report/{t['id']}") as r:
        html = r.read().decode()
    assert "<!doctype html>" in html
    assert "CVE-2021-23337" in html


@pytest.mark.network
def test_full_run_over_sbom(server):
    """add -> attach SPDX -> run (OSV) -> report. Needs network.

    Uses the GUI's asynchronous /runs + polling flow: a cold live run takes
    over a minute (Exploit-DB alone answers each search in ~6 s), longer
    than one synchronous HTTP read should wait.
    """
    _, t = _req("POST", server + "/api/targets",
                {"name": "demo", "url": "https://example.com",
                 "criticality": "high", "internet_exposed": True})
    content = (FIX / "sbom_spdx.json").read_text(encoding="utf-8")
    st, _ = _req("POST", server + f"/api/targets/{t['id']}/source",
                 {"content": content, "filename": "sbom_spdx.json"})
    assert st == 200
    st, job = _req("POST", server + f"/api/targets/{t['id']}/runs",
                   {"backend": "rules"})
    assert st == 202, job
    deadline = time.monotonic() + 240
    while job["state"] in {"queued", "running"}:
        assert time.monotonic() < deadline, f"live run exceeded 240 s: {job}"
        time.sleep(2)
        st, job = _req("GET", server + f"/api/jobs/{job['job_id']}")
        assert st == 200, job
    if job["state"] != "succeeded":
        pytest.skip(f"OSV unreachable: {job.get('error')}")
    summary = job["summary"]
    if summary["result_state"] == "coverage_incomplete":
        pytest.skip(
            "OSV lookup incomplete: "
            + " | ".join(
                ((summary.get("source") or {}).get("provenance") or {})
                .get("coverage", {}).get("errors", [])))
    assert summary["total"] > 0
    assert summary["report_url"] == f"/report/{t['id']}"
    # report is now fetchable
    # Reports belong to the same anonymous browser session as the API calls.
    # Reuse its cookie-aware opener instead of starting a new session.
    with _OPENERS[server].open(server + f"/report/{t['id']}") as r:
        html = r.read().decode()
    assert "<!doctype html>" in html
    assert "1E3A31" not in html  # no green in the redesigned palette


@pytest.mark.parametrize(
    "document",
    [[], {"results": ["x"]}, {"results": [{"packages": "x"}]},
     {"descriptor": {}, "matches": ["x"]}],
)
def test_structurally_invalid_scanner_upload_is_a_400(server, document):
    _, target = _req("POST", server + "/api/targets", {"name": "bad-scan"})
    status, payload = _req(
        "POST", server + f"/api/targets/{target['id']}/source",
        {"content": json.dumps(document), "filename": "scan.json"})
    assert status == 400
    assert payload["error"]


def test_partially_broken_scanner_upload_is_accepted(server):
    document = {"descriptor": {}, "matches": ["bad", {
        "vulnerability": {"id": "CVE-2024-0002"},
        "artifact": {"name": "lodash", "version": "4.0.0"}}]}
    _, target = _req("POST", server + "/api/targets", {"name": "partial-scan"})
    status, _ = _req(
        "POST", server + f"/api/targets/{target['id']}/source",
        {"content": json.dumps(document), "filename": "scan.json"})
    assert status == 200


def test_clearing_an_override_also_removes_its_legacy_key(server):
    _, target = _req("POST", server + "/api/targets", {"name": "legacy"})
    url = server + f"/api/targets/{target['id']}/ssvc-inputs"
    legacy = "CVE-1|npm||foobar|1.0.0|repo"
    current = "CVE-1|npm||foo-bar|1.0.0|repo"
    _, saved = _req("POST", url, {"inputs": [
        {"finding_key": legacy, "exploitation": "auto", "automatable": "yes"}]})
    assert saved["overrides"] == 1
    status, cleared = _req("POST", url, {"inputs": [
        {"finding_key": current, "exploitation": "auto",
         "automatable": "auto"}]})
    assert status == 200
    assert cleared["overrides"] == 0


def test_target_name_must_be_text_without_control_characters(server):
    for name in (123, ["a"], {"x": 1}):
        status, body = _req("POST", f"{server}/api/targets", {"name": name})
        assert status == 400, name
        assert "text" in body["error"]
    status, body = _req("POST", f"{server}/api/targets",
                        {"name": "line\nbreak"})
    assert status == 400
    assert "control characters" in body["error"]
    status, body = _req("POST", f"{server}/api/targets",
                        {"name": "ok", "url": 5})
    assert status == 400


def test_malformed_ssvc_inputs_are_a_400_not_a_500(server):
    _, target = _req("POST", f"{server}/api/targets", {"name": "svc"})
    url = f"{server}/api/targets/{target['id']}/ssvc-inputs"
    for item in (
        {"finding_key": "k", "exploitation": ["active"]},
        {"finding_key": "k", "automatable": {"yes": True}},
        {"finding_key": {"k": 1}},
        {"finding_key": 7},
    ):
        status, body = _req("POST", url, {"inputs": [item]})
        assert status == 400, item
        assert "error" in body


def test_fleet_import_rejects_an_infinite_limit(server):
    req = urllib.request.Request(
        f"{server}/api/fleet/import",
        data=b'{"owner_url": "https://github.com/example", "limit": 1e400}',
        method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            status, body = response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        status, body = error.code, json.loads(error.read())
    assert status == 400
    assert body["error"] == "limit must be a number"


def test_synchronous_run_without_evidence_is_a_clear_400(server):
    _, target = _req("POST", f"{server}/api/targets", {"name": "bare"})
    status, body = _req("POST", f"{server}/api/targets/{target['id']}/run", {})
    assert status == 400
    assert body["error"] == "no scan, SBOM, or repository evidence attached"


def test_structurally_invalid_sbom_upload_is_a_400(server):
    _, target = _req("POST", f"{server}/api/targets", {"name": "sbom"})
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": ["not-a-component"]}
    status, body = _req(
        "POST", f"{server}/api/targets/{target['id']}/source",
        {"content": json.dumps(document), "filename": "bom.json"})
    assert status == 400
    assert "bom.components[0] must be an object" in body["error"]
