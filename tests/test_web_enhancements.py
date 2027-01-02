"""Deterministic regression tests for the enhanced browser API.

These tests deliberately use a real localhost ``ThreadingHTTPServer`` while
mocking the only repository network boundary.  They cover browser/session
contracts that unit tests of the target store alone cannot exercise.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from patchtriage.repository import (
    RepositoryProvenance,
    RepositoryReference,
    RepositorySbom,
)
from patchtriage.webapp import runner as webrunner
from patchtriage.webapp import server as webserver


FIXTURES = Path(__file__).parent / "fixtures"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar()))


def _api(opener, method: str, url: str, body: dict | None = None,
         headers: dict[str, str] | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request_headers = {"Content-Type": "application/json"}
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url, data=data, method=method, headers=request_headers)
    try:
        with opener.open(request, timeout=15) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            payload: object = json.loads(raw)
        except json.JSONDecodeError:
            payload = raw.decode("utf-8", errors="replace")
        return exc.code, payload


def _report_status(opener, base: str, target_id: str) -> int:
    try:
        with opener.open(f"{base}/report/{target_id}", timeout=15) as response:
            response.read()
            return response.status
    except urllib.error.HTTPError as exc:
        exc.read()
        return exc.code


def _poll_job(opener, base: str, job_id: str) -> dict:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status, job = _api(opener, "GET", f"{base}/api/jobs/{job_id}")
        assert status == 200
        assert isinstance(job, dict)
        if job["state"] in {"succeeded", "failed"}:
            return job
        time.sleep(0.01)
    pytest.fail("assessment job did not finish within ten seconds")


@pytest.fixture()
def enhanced_server(tmp_path, monkeypatch):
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
    monkeypatch.delenv("PATCHTRIAGE_COOKIE_SECURE", raising=False)
    with webserver._JOB_LOCK:
        webserver._JOBS.clear()
        webserver._IMPORTS.clear()
    with webserver._RUN_LOCKS_GUARD:
        webserver._RUN_LOCKS.clear()

    port = _free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), webserver.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=2)
    with webserver._JOB_LOCK:
        webserver._JOBS.clear()
        webserver._IMPORTS.clear()


def _poll_import(opener, base: str, import_id: str) -> dict:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status, job = _api(opener, "GET", f"{base}/api/imports/{import_id}")
        assert status == 200
        assert isinstance(job, dict)
        if job["state"] not in {"queued", "running"}:
            return job
        time.sleep(0.01)
    pytest.fail("import job did not finish within ten seconds")


def _create_demo(opener, base: str) -> dict:
    status, target = _api(opener, "POST", base + "/api/demo", {})
    assert status == 201
    assert isinstance(target, dict)
    return target


def _run_demo(opener, base: str, target_id: str) -> dict:
    status, summary = _api(
        opener, "POST", f"{base}/api/targets/{target_id}/run",
        {"backend": "rules"},
    )
    assert status == 200
    assert isinstance(summary, dict)
    return summary


def test_summary_is_rehydrated_by_refresh_api(enhanced_server):
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    completed = _run_demo(opener, enhanced_server, target["id"])

    # A page refresh retains the anonymous session cookie and reconstructs
    # RESULTS from this endpoint rather than from an in-memory JavaScript Map.
    status, summaries = _api(opener, "GET", enhanced_server + "/api/summaries")
    assert status == 200
    assert isinstance(summaries, list) and len(summaries) == 1
    restored = summaries[0]
    assert restored["target_id"] == target["id"]
    assert restored["total"] == completed["total"]
    assert restored["source_sha256"] == target["source_sha256"]
    assert isinstance(restored["input_revision"], int)
    assert restored["assessed_at"] > 0
    assert _report_status(opener, enhanced_server, target["id"]) == 200


def test_all_input_changes_invalidate_summary_and_report(enhanced_server):
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    target_id = target["id"]
    _run_demo(opener, enhanced_server, target_id)

    status, _ = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target_id}/context",
        {"system_exposure": "controlled", "context_sources": ["CMDB"]},
    )
    assert status == 200
    assert _api(opener, "GET", enhanced_server + "/api/summaries") == (200, [])
    assert _report_status(opener, enhanced_server, target_id) == 404

    _run_demo(opener, enhanced_server, target_id)
    replacement = (FIXTURES / "trivy_sample.json").read_text(encoding="utf-8")
    status, _ = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target_id}/source",
        {"content": replacement, "filename": "replacement-trivy.json"},
    )
    assert status == 200
    assert _api(opener, "GET", enhanced_server + "/api/summaries") == (200, [])
    assert _report_status(opener, enhanced_server, target_id) == 404

    summary = _run_demo(opener, enhanced_server, target_id)
    finding_key = summary["ssvc_inputs"][0]["finding_key"]
    status, saved = _api(
        opener, "POST",
        f"{enhanced_server}/api/targets/{target_id}/ssvc-inputs",
        {"inputs": [{"finding_key": finding_key, "automatable": "no"}]},
    )
    assert status == 200 and saved == {"ok": True, "overrides": 1}
    assert _api(opener, "GET", enhanced_server + "/api/summaries") == (200, [])
    assert _report_status(opener, enhanced_server, target_id) == 404


def test_async_demo_job_can_be_polled_and_persists_result(enhanced_server):
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    status, job = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target['id']}/runs",
        {"backend": "rules"},
    )
    assert status == 202
    assert isinstance(job, dict)
    assert job["state"] in {"queued", "running", "succeeded"}
    assert "workspace" not in job

    finished = _poll_job(opener, enhanced_server, job["job_id"])
    assert finished["state"] == "succeeded", finished.get("error")
    assert finished["summary"]["target_id"] == target["id"]
    assert finished["summary"]["total"] == 4
    with webserver._JOB_LOCK:
        assert "summary" not in webserver._JOBS[job["job_id"]]
    status, summaries = _api(opener, "GET", enhanced_server + "/api/summaries")
    assert status == 200
    assert [summary["target_id"] for summary in summaries] == [target["id"]]


def test_jobs_are_isolated_by_anonymous_session(enhanced_server):
    owner = _opener()
    stranger = _opener()
    target = _create_demo(owner, enhanced_server)
    status, job = _api(
        owner, "POST", f"{enhanced_server}/api/targets/{target['id']}/runs",
        {"backend": "rules"},
    )
    assert status == 202

    status, response = _api(
        stranger, "GET", f"{enhanced_server}/api/jobs/{job['job_id']}")
    assert status == 404
    assert response == {"error": "no such job"}
    assert _poll_job(owner, enhanced_server, job["job_id"])["state"] == "succeeded"


def test_latest_jobs_recovers_completed_run_without_leaking_sessions(enhanced_server):
    owner, stranger = _opener(), _opener()
    target = _create_demo(owner, enhanced_server)
    _, job = _api(owner, "POST", enhanced_server +
                  f"/api/targets/{target['id']}/runs", {"backend": "rules"})
    _poll_job(owner, enhanced_server, job["job_id"])
    assert _api(owner, "GET", enhanced_server + "/api/jobs") == (200, [])
    status, latest = _api(owner, "GET", enhanced_server + "/api/jobs?latest=1")
    assert status == 200 and len(latest) == 1
    assert latest[0]["summary"]["total"] == 4
    assert "workspace" not in latest[0]
    assert _api(stranger, "GET", enhanced_server + "/api/jobs?latest=1") == (200, [])
    _api(owner, "POST", enhanced_server + f"/api/targets/{target['id']}/context",
         {"system_exposure": "controlled"})
    assert _api(owner, "GET", enhanced_server + "/api/jobs?latest=1") == (200, [])


def test_latest_jobs_preserves_failure_and_replaces_it_after_retry(
        enhanced_server, monkeypatch):
    owner = _opener()
    target = _create_demo(owner, enhanced_server)
    real_run = webserver.run_target

    def fail_run(*args, **kwargs):
        raise RuntimeError("fixture pipeline failed")

    monkeypatch.setattr(webserver, "run_target", fail_run)
    path = enhanced_server + f"/api/targets/{target['id']}/runs"
    _, job = _api(owner, "POST", path, {"backend": "rules"})
    assert _poll_job(owner, enhanced_server, job["job_id"])["state"] == "failed"
    _, latest = _api(owner, "GET", enhanced_server + "/api/jobs?latest=1")
    assert latest[0]["state"] == "failed"
    assert "fixture pipeline failed" in latest[0]["error"]
    monkeypatch.setattr(webserver, "run_target", real_run)
    _, retry = _api(owner, "POST", path, {"backend": "rules"})
    _poll_job(owner, enhanced_server, retry["job_id"])
    _, latest = _api(owner, "GET", enhanced_server + "/api/jobs?latest=1")
    assert len(latest) == 1 and latest[0]["job_id"] == retry["job_id"]
    assert latest[0]["summary"]["total"] == 4


def test_uploaded_source_exposes_filename_hash_and_size(enhanced_server):
    opener = _opener()
    status, target = _api(
        opener, "POST", enhanced_server + "/api/targets",
        {"name": "metadata"},
    )
    assert status == 201
    content = (FIXTURES / "trivy_sample.json").read_text(encoding="utf-8")
    expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    expected_size = len(content.encode("utf-8"))
    status, attached = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target['id']}/source",
        {"content": content, "filename": "scanner-output.json"},
    )
    assert status == 200
    assert attached == {
        "ok": True,
        "format": "trivy",
        "filename": "scanner-output.json",
        "sha256": expected_hash,
        "size": expected_size,
    }

    status, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert status == 200
    stored = targets[0]
    assert stored["source_file"] is True
    assert stored["source_name"] == "scanner-output.json"
    assert stored["source_sha256"] == expected_hash
    assert stored["source_size"] == expected_size
    assert stored["source_kind"] == "upload"
    assert stored["source_provenance"]["filename"] == "scanner-output.json"
    assert stored["source_provenance"]["coverage_status"] == "provider_reported"
    assert stored["source_provenance"]["coverage"]["status"] == "provider_reported"


def test_source_size_and_workspace_quota_are_enforced(
        enhanced_server, monkeypatch):
    opener = _opener()
    content = (FIXTURES / "trivy_sample.json").read_text(encoding="utf-8")
    size = len(content.encode("utf-8"))
    status, first = _api(
        opener, "POST", enhanced_server + "/api/targets", {"name": "first"})
    assert status == 201

    monkeypatch.setattr(webserver, "MAX_SOURCE_BYTES", size - 1)
    status, response = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{first['id']}/source",
        {"content": content, "filename": "too-large.json"},
    )
    assert status == 413
    assert "byte limit" in response["error"]

    monkeypatch.setattr(webserver, "MAX_SOURCE_BYTES", size + 1)
    monkeypatch.setattr(webserver, "MAX_SESSION_SOURCE_BYTES", size)
    status, _ = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{first['id']}/source",
        {"content": content, "filename": "first.json"},
    )
    assert status == 200
    status, second = _api(
        opener, "POST", enhanced_server + "/api/targets", {"name": "second"})
    assert status == 201
    status, response = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{second['id']}/source",
        {"content": content, "filename": "second.json"},
    )
    assert status == 413
    assert response == {"error": "anonymous workspace evidence quota exceeded"}


def test_target_quota_is_enforced(enhanced_server, monkeypatch):
    monkeypatch.setattr(webserver, "MAX_TARGETS_PER_SESSION", 1)
    opener = _opener()
    assert _api(
        opener, "POST", enhanced_server + "/api/targets", {"name": "one"})[0] == 201
    status, response = _api(
        opener, "POST", enhanced_server + "/api/targets", {"name": "two"})
    assert status == 429
    assert response == {"error": "target limit reached (1)"}


def test_cookie_secure_flag_uses_forwarded_proto_not_host(
        enhanced_server, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_ALLOWED_HOSTS",
                       "localhost,192.168.1.50,patch-triage.example")

    def cookie_for(headers: dict[str, str]) -> str:
        request = urllib.request.Request(enhanced_server + "/", headers=headers)
        with urllib.request.urlopen(request, timeout=15) as response:
            response.read()
            return response.headers["Set-Cookie"]

    assert "; Secure" not in cookie_for({"Host": "localhost:8765"})
    assert "; Secure" not in cookie_for({"Host": "192.168.1.50:8765"})
    assert "; Secure" in cookie_for({
        "Host": "patch-triage.example", "X-Forwarded-Proto": "https",
    })


def test_repository_endpoint_saves_source_and_provenance(
        enhanced_server, monkeypatch):
    opener = _opener()
    status, target = _api(
        opener, "POST", enhanced_server + "/api/targets",
        {"name": "repository"},
    )
    assert status == 201
    content = (FIXTURES / "sbom_spdx.json").read_text(encoding="utf-8")
    provenance = RepositoryProvenance(
        provider="github_dependency_graph",
        repository="acme/widgets",
        ref="default_branch",
        resolved_url="https://github.com/acme/widgets",
        api_url="https://api.github.test/repos/acme/widgets/dependency-graph/sbom",
        format="spdx",
        component_count=2,
        coverage_status="provider_reported",
        warnings=("Dependency Graph coverage boundary.",),
        retrieved_at="2026-07-18T00:00:00+00:00",
    )
    captured = {}

    def fake_fetch(reference, **kwargs):
        captured["reference"] = reference
        captured.update(kwargs)
        return RepositorySbom(content=content, provenance=provenance)

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setattr(
        "patchtriage.repository.fetch_repository_sbom", fake_fetch)
    status, job = _api(
        opener, "POST",
        f"{enhanced_server}/api/targets/{target['id']}/repository",
        {"repository_url": "https://github.com/acme/widgets/tree/release/v1"},
    )
    assert status == 202
    assert job["kind"] == "repository"
    assert job["target_id"] == target["id"]
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "succeeded"
    imported = finished["result"]
    reference = captured.pop("reference")
    assert isinstance(reference, RepositoryReference)
    assert reference.normalized_url == "https://github.com/acme/widgets"
    assert reference.ref == "release/v1"
    assert captured == {
        "github_token": "test-token", "max_bytes": webserver.MAX_SOURCE_BYTES,
    }
    expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert imported["format"] == "spdx"
    assert imported["filename"] == "acme_widgets.spdx.json"
    assert imported["sha256"] == expected_hash
    assert imported["size"] == len(content.encode("utf-8"))
    assert imported["provenance"] == provenance.to_dict()

    status, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert status == 200
    stored = targets[0]
    assert stored["source_file"] is True
    assert stored["source_kind"] == "repository"
    assert stored["source_format"] == "spdx"
    assert stored["source_name"] == "acme_widgets.spdx.json"
    assert stored["source_sha256"] == expected_hash
    assert stored["source_provenance"] == provenance.to_dict()


class _BlockingFetch:
    """Repository fetch that waits until the test releases it."""

    def __init__(self, error: Exception | None = None):
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0
        self.error = error
        self.content = (FIXTURES / "sbom_spdx.json").read_text(
            encoding="utf-8")

    def __call__(self, reference, **_kwargs):
        self.calls += 1
        self.started.set()
        assert self.release.wait(10)
        if self.error is not None:
            raise self.error
        return RepositorySbom(content=self.content, provenance=RepositoryProvenance(
            provider="github_dependency_graph", repository="acme/widgets",
            ref="default_branch", resolved_url="https://github.com/acme/widgets",
            api_url="test://sbom", format="spdx", component_count=2,
            coverage_status="provider_reported", warnings=(),
            retrieved_at="2026-07-18T00:00:00+00:00"))


def _start_repository_import(opener, base, target_id,
                             url="https://github.com/acme/widgets"):
    return _api(opener, "POST", f"{base}/api/targets/{target_id}/repository",
                {"repository_url": url})


def _new_target(opener, base, name="repository"):
    status, target = _api(opener, "POST", base + "/api/targets",
                          {"name": name})
    assert status == 201
    return target


def test_repository_import_returns_before_a_slow_provider_finishes(
        enhanced_server, monkeypatch):
    fetch = _BlockingFetch()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    status, job = _start_repository_import(opener, enhanced_server,
                                           target["id"])
    assert status == 202
    assert fetch.started.wait(5)
    # The import is still running, yet other requests are answered.
    status, active = _api(opener, "GET", enhanced_server + "/api/imports")
    assert status == 200
    assert [item["import_id"] for item in active] == [job["import_id"]]
    assert "workspace" not in active[0] and "deadline" not in active[0]
    assert active[0]["elapsed_seconds"] >= 0
    # Submitting the same import again joins it; a different one is refused.
    status, again = _start_repository_import(opener, enhanced_server,
                                             target["id"])
    assert status == 202 and again["import_id"] == job["import_id"]
    status, other = _start_repository_import(
        opener, enhanced_server, target["id"], "https://github.com/acme/other")
    assert status == 409
    fetch.release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "succeeded"
    assert fetch.calls == 1


def test_import_status_is_private_to_its_workspace(
        enhanced_server, monkeypatch):
    fetch = _BlockingFetch()
    fetch.release.set()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    owner = _opener()
    target = _new_target(owner, enhanced_server)
    _, job = _start_repository_import(owner, enhanced_server, target["id"])
    _poll_import(owner, enhanced_server, job["import_id"])
    stranger = _opener()
    status, _ = _api(stranger, "GET",
                     f"{enhanced_server}/api/imports/{job['import_id']}")
    assert status == 404
    status, _ = _api(stranger, "DELETE",
                     f"{enhanced_server}/api/imports/{job['import_id']}")
    assert status == 404


def test_import_past_its_deadline_saves_nothing_and_frees_the_slot(
        enhanced_server, monkeypatch):
    monkeypatch.setattr(webserver, "IMPORT_DEADLINE_SECONDS", 0.05)
    fetch = _BlockingFetch()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    _, job = _start_repository_import(opener, enhanced_server, target["id"])
    assert fetch.started.wait(5)
    time.sleep(0.1)
    fetch.release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "failed"
    assert finished["error_status"] == 504
    assert "time budget" in finished["error"]
    _, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert targets[0]["source_file"] is False

    # Every slot is free again, and a retry with more time succeeds.
    monkeypatch.setattr(webserver, "IMPORT_DEADLINE_SECONDS", 60)
    for _ in range(3):
        assert webserver._IMPORT_SLOTS.acquire(blocking=False)
        webserver._IMPORT_SLOTS.release()
    _, retry = _start_repository_import(opener, enhanced_server, target["id"])
    assert _poll_import(opener, enhanced_server,
                        retry["import_id"])["state"] == "succeeded"


def test_failed_import_reports_provider_status_and_can_be_retried(
        enhanced_server, monkeypatch):
    from patchtriage.repository import RepositoryNotFoundError

    fetch = _BlockingFetch(RepositoryNotFoundError("no dependency graph"))
    fetch.release.set()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    _, job = _start_repository_import(opener, enhanced_server, target["id"])
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "failed"
    assert finished["error_status"] == 404
    assert "no dependency graph" in finished["error"]
    fetch.error = None
    _, retry = _start_repository_import(opener, enhanced_server, target["id"])
    assert retry["import_id"] != job["import_id"]
    assert _poll_import(opener, enhanced_server,
                        retry["import_id"])["state"] == "succeeded"


def test_older_import_never_overwrites_newer_uploaded_evidence(
        enhanced_server, monkeypatch):
    fetch = _BlockingFetch()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    _, job = _start_repository_import(opener, enhanced_server, target["id"])
    assert fetch.started.wait(5)
    upload = (FIXTURES / "trivy_sample.json").read_text(encoding="utf-8")
    status, uploaded = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target['id']}/source",
        {"content": upload, "filename": "trivy.json"})
    assert status == 200
    fetch.release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "failed"
    assert finished["error_status"] == 409
    _, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert targets[0]["source_sha256"] == uploaded["sha256"]
    assert targets[0]["source_name"] == "trivy.json"


def test_deleting_the_target_during_an_import_discards_the_result(
        enhanced_server, monkeypatch):
    fetch = _BlockingFetch()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    _, job = _start_repository_import(opener, enhanced_server, target["id"])
    assert fetch.started.wait(5)
    status, _ = _api(opener, "DELETE",
                     f"{enhanced_server}/api/targets/{target['id']}")
    assert status == 204
    fetch.release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "failed"
    assert finished["error_status"] == 404
    _, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert targets == []


def test_cancelled_import_saves_nothing(enhanced_server, monkeypatch):
    fetch = _BlockingFetch()
    monkeypatch.setattr("patchtriage.repository.fetch_repository_sbom", fetch)
    opener = _opener()
    target = _new_target(opener, enhanced_server)
    _, job = _start_repository_import(opener, enhanced_server, target["id"])
    assert fetch.started.wait(5)
    status, _ = _api(opener, "DELETE",
                     f"{enhanced_server}/api/imports/{job['import_id']}")
    assert status == 202
    fetch.release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "cancelled"
    _, targets = _api(opener, "GET", enhanced_server + "/api/targets")
    assert targets[0]["source_file"] is False


def test_fleet_import_runs_as_a_background_job(enhanced_server, monkeypatch):
    calls = {}

    def fake_import_fleet(owner_url, **kwargs):
        calls.update(kwargs, owner_url=owner_url)
        assert kwargs["should_stop"]() == ""
        return {"owner": "acme", "imported": 0, "already_imported": 0,
                "failed": 0, "not_attempted": 0, "stopped_reason": "",
                "results": [], "imported_target_ids": []}

    monkeypatch.setattr(webserver.fleetmod, "import_fleet", fake_import_fleet)
    opener = _opener()
    status, job = _api(opener, "POST", enhanced_server + "/api/fleet/import",
                       {"owner_url": "https://github.com/acme", "limit": 3})
    assert status == 202
    assert job["kind"] == "fleet"
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "succeeded"
    assert finished["result"]["owner"] == "acme"
    assert calls["owner_url"] == "https://github.com/acme"
    assert calls["limit"] == 3
    status, invalid = _api(opener, "POST",
                           enhanced_server + "/api/fleet/import",
                           {"owner_url": "https://github.com/acme/repo"})
    assert status == 400


def test_cancelled_fleet_import_reports_cancelled_with_what_was_kept(
        enhanced_server, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def fake_import_fleet(owner_url, **kwargs):
        started.set()
        assert release.wait(10)
        reason = kwargs["should_stop"]()
        return {"owner": "acme", "imported": 1, "already_imported": 0,
                "failed": 0, "not_attempted": 2, "stopped_reason": reason,
                "results": [], "imported_target_ids": []}

    monkeypatch.setattr(webserver.fleetmod, "import_fleet", fake_import_fleet)
    opener = _opener()
    _, job = _api(opener, "POST", enhanced_server + "/api/fleet/import",
                  {"owner_url": "https://github.com/acme"})
    assert started.wait(5)
    status, _ = _api(opener, "DELETE",
                     f"{enhanced_server}/api/imports/{job['import_id']}")
    assert status == 202
    release.set()
    finished = _poll_import(opener, enhanced_server, job["import_id"])
    assert finished["state"] == "cancelled"
    assert finished["result"]["imported"] == 1
    assert finished["result"]["stopped_reason"] == "import was cancelled"


@pytest.mark.parametrize("value, expected", [
    ("120", 120.0), ("0", 600.0), ("-5", 600.0), ("soon", 600.0)])
def test_import_deadline_setting_is_bounded(monkeypatch, value, expected):
    monkeypatch.setenv("PATCHTRIAGE_IMPORT_DEADLINE_SECONDS", value)
    assert webserver._env_seconds(
        "PATCHTRIAGE_IMPORT_DEADLINE_SECONDS", 600.0) == expected


def test_public_deployment_never_passes_service_token_to_repository_import(
        monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "public")
    monkeypatch.setenv("GITHUB_TOKEN", "service-account-secret")
    assert webserver._github_import_token() == ""

    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "local")
    assert webserver._github_import_token() == "service-account-secret"


def test_public_deployment_disables_legacy_synchronous_run(
        enhanced_server, monkeypatch):
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "public")
    status, response = _api(
        opener, "POST",
        f"{enhanced_server}/api/targets/{target['id']}/run",
        {"backend": "rules"},
    )
    assert status == 410
    assert "use /runs" in response["error"]


def test_job_pruning_never_removes_active_workers(monkeypatch):
    old = time.time() - webserver.SESSION_TTL_SECONDS - 60
    monkeypatch.setattr(webserver, "MAX_RETAINED_JOBS", 10)
    with webserver._JOB_LOCK:
        webserver._JOBS.clear()
        webserver._JOBS.update({
            "a" * 24: {
                "job_id": "a" * 24, "workspace": "w",
                "target_id": "1" * 12, "backend": "rules",
                "state": "running", "created_at": old,
            },
            "b" * 24: {
                "job_id": "b" * 24, "workspace": "w",
                "target_id": "2" * 12, "backend": "rules",
                "state": "succeeded", "created_at": old,
                "finished_at": old,
            },
        })
        webserver._prune_jobs_locked()
        assert "a" * 24 in webserver._JOBS
        assert "b" * 24 not in webserver._JOBS
        webserver._JOBS.clear()


def test_ui_exposes_repository_context_privacy_and_async_contract(
        enhanced_server):
    with urllib.request.urlopen(enhanced_server + "/", timeout=15) as response:
        page = response.read().decode("utf-8")
    assert 'id="repodialog"' in page
    assert "Import a repository" in page
    assert "repository code and package managers are never executed" in page
    assert "Supporting context evidence" in page
    assert 'id="privacy-note"' in page
    assert "Do not upload confidential scanner output" in page
    assert page.index('id="privacy-note"') < page.index('id="targetform"')
    assert 'api("GET","/api/summaries")' in page
    assert "/api/targets/${id}/runs" in page
    assert "/api/jobs/${jobId}" in page


def test_summary_action_queue_matches_report_actions_for_gui(enhanced_server):
    """The GUI action queue renders only these server-computed fields.

    The browser must not recompute outcomes, so each queue row has to carry
    the SSVC outcome label, its workflow target, and the findings it closes.
    """
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    _, job = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target['id']}/runs",
        {"backend": "rules"},
    )
    summary = _poll_job(opener, enhanced_server, job["job_id"])["summary"]
    queue = summary["action_queue"]
    assert len(queue) == summary["actions"] and queue
    assert summary["action_queue_truncated"] is False
    allowed = {"Immediate", "Out-of-Cycle", "Scheduled", "Defer"}
    for row in queue:
        assert row["outcome_label"] in allowed
        assert row["kind"] in {"upgrade", "mitigate"}
        assert row["finding_count"] >= len(row["cves"]) >= 1
        assert isinstance(row["deadline_days"], int)
    # Highest outcome first, matching the report's action ordering.
    rank = {"Immediate": 0, "Out-of-Cycle": 1, "Scheduled": 2, "Defer": 3}
    ranks = [rank[row["outcome_label"]] for row in queue]
    assert ranks == sorted(ranks)
    assert queue[0]["summary"] == summary["top_action"]


def test_ui_renders_action_queue_and_persistent_run_failures(enhanced_server):
    with urllib.request.urlopen(enhanced_server + "/", timeout=15) as response:
        page = response.read().decode("utf-8")
    assert "summary.action_queue" in page
    assert "Workflow target" in page
    assert "not an SSVC or regulatory deadline" in page
    # A failed job must leave a visible, retryable state instead of only a
    # transient toast, and must not display an older decision as current.
    assert "Assessment failed:" in page
    assert "retry-run" in page
    assert 'role="alert"' in page
    # The self-contained report can be saved directly from the console.
    assert "Download HTML report" in page
    assert 'download="${esc(reportFilename(summary))}"' in page


def test_bod2604_context_is_separate_invalidates_and_reaches_report(
        enhanced_server):
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    target_id = target["id"]
    before = _run_demo(opener, enhanced_server, target_id)
    assert before["response_policy"]["applied"] is False

    status, error = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target_id}/context",
        {"bod2604_applicability": "maybe"},
    )
    assert status == 400 and "bod2604_applicability" in error["error"]

    status, updated = _api(
        opener, "POST", f"{enhanced_server}/api/targets/{target_id}/context",
        {"bod2604_applicability": "voluntary", "publicly_exposed": "yes"},
    )
    assert status == 200
    assert updated["bod2604_applicability"] == "voluntary"
    # Policy inputs are decision inputs: the old result must disappear.
    assert _api(opener, "GET", enhanced_server + "/api/summaries") == (200, [])
    assert _report_status(opener, enhanced_server, target_id) == 404

    after = _run_demo(opener, enhanced_server, target_id)
    # The SSVC Deployer result is unchanged by adopting the policy.
    assert after["outcomes"] == before["outcomes"]
    assert after["top_ssvc_decision"] == before["top_ssvc_decision"]
    assert after["explanation"]["ssvc"] == before["explanation"]["ssvc"]
    policy = after["response_policy"]
    assert policy["applied"] is True and policy["evaluated"] == after["total"]
    assert policy["policy"] == "cisa:DT_BOD2604:1.0.0"
    top = after["action_queue"][0]
    assert top["bod2604"]["applied"] is True
    assert top["effective_rule"] != "ssvc_only"
    assert after["explanation"]["bod2604"]["inputs"]["publicly_exposed"][
        "value"] == "yes"

    with opener.open(f"{enhanced_server}/report/{target_id}",
                     timeout=15) as response:
        report = response.read().decode("utf-8")
    assert "CISA BOD 26-04 response policy (separate from SSVC)" in report
    assert html.escape(top["bod2604"]["label"]) in report
    assert "not a compliance attestation" in report


def test_decision_paths_come_from_the_engine_table(enhanced_server):
    """The GUI tree draws server-computed branches; it never recomputes SSVC."""
    from patchtriage.ssvc import (
        Automatable, Exploitation, HumanImpact, SystemExposure,
        deployer_decision)

    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    summary = _run_demo(opener, enhanced_server, target["id"])
    paths = summary["decision_paths"]
    assert len(paths) == summary["total"]
    assert summary["decision_paths_truncated"] is False
    for path in paths:
        points = path["points"]
        assert path["asset"] == "Demo"
        assert path["model"] == "ssvc:DT_DP:1.0.0"
        assert [b["human_impact"] for b in path["branches"]] == [
            "low", "medium", "high", "very_high"]
        for branch in path["branches"]:
            assert branch["decision"] == deployer_decision(
                Exploitation(points["exploitation"]["value"]),
                SystemExposure(points["system_exposure"]["value"]),
                Automatable(points["automatable"]["value"]),
                HumanImpact(branch["human_impact"])).value
        chosen = next(b for b in path["branches"]
                      if b["human_impact"] == points["human_impact"]["value"])
        assert chosen["decision"] == path["decision"]
        assert path["evidence"][0]["source"] == "NVD"
        assert path["evidence"][0]["url"].startswith(
            "https://nvd.nist.gov/vuln/detail/CVE-")
    counts = {}
    for path in paths:
        counts[path["decision"]] = counts.get(path["decision"], 0) + 1
    assert {k: v for k, v in summary["outcomes"].items() if v} == counts


def test_overview_rows_mirror_engine_values_and_link_to_paths(enhanced_server):
    """The overview lists every finding with the engine's decision points."""
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    summary = _run_demo(opener, enhanced_server, target["id"])
    rows, paths = summary["overview"], summary["decision_paths"]
    assert summary["overview_truncated"] is False
    assert len(rows) == summary["total"]
    keys = ("exploitation", "system_exposure", "automatable", "human_impact")
    for row in rows:
        # Each row links to the decision path of the same finding.
        path = paths[row["path"]]
        assert row["finding_key"] == path["finding_key"]
        assert row["decision"] == path["decision"]
        for key in keys:
            assert row[key] == path["points"][key]["value"]
        assert row["assumed"] == [
            key for key in keys if path["points"][key]["needs_confirmation"]]
        assert isinstance(row["kev"], bool)
    # Assumed inputs stay visible rather than reading as confirmed.
    assert any(row["assumed"] for row in rows)
    assert any(row["kev"] for row in rows)


def test_overview_is_capped_and_omits_links_past_the_path_limit(
        enhanced_server, monkeypatch):
    monkeypatch.setattr(webrunner, "MAX_DECISION_PATHS", 1)
    monkeypatch.setattr(webrunner, "MAX_OVERVIEW_ROWS", 2)
    opener = _opener()
    target = _create_demo(opener, enhanced_server)
    summary = _run_demo(opener, enhanced_server, target["id"])
    assert summary["total"] > 2
    assert summary["overview_truncated"] is True
    assert summary["decision_paths_truncated"] is True
    first, second = summary["overview"]
    assert first["path"] == 0
    assert first["finding_key"] == summary["decision_paths"][0]["finding_key"]
    # No full path was serialized for this finding, so nothing to open.
    assert "path" not in second


def test_ui_has_outcome_donut_and_decision_tree(enhanced_server):
    with urllib.request.urlopen(enhanced_server + "/", timeout=15) as response:
        page = response.read().decode("utf-8")
    assert 'id="outcomesummary"' in page
    assert "function donutSvg" in page and "function treeSvg" in page
    assert "Decision path · why each finding reached its SSVC outcome" in page
    # The browser draws the branches it is given instead of a local table.
    assert "path.branches" in page
    assert "_DEPLOYER_TABLE" not in page
    # The GUI theme is flat: solid fills and lines, no gradient washes.
    assert "gradient(" not in page.lower()
    assert "<lineargradient" not in page.lower()
    assert "<radialgradient" not in page.lower()


def test_bundled_fonts_are_served_offline_without_session_cookie(enhanced_server):
    with urllib.request.urlopen(enhanced_server + "/", timeout=15) as response:
        page = response.read().decode("utf-8")
    fonts = sorted(set(re.findall(r'url\("/fonts/([^"]+\.woff2)"\)', page)))
    assert fonts, "theme must reference bundled fonts"
    # Every referenced font is local; the page never reaches a font CDN.
    assert "fonts.googleapis" not in page and "fonts.gstatic" not in page
    for name in fonts:
        with urllib.request.urlopen(f"{enhanced_server}/fonts/{name}", timeout=15) as response:
            assert response.status == 200
            assert response.headers["Content-Type"] == "font/woff2"
            assert response.headers.get("Set-Cookie") is None
            assert response.read(4) == b"wOF2"
    for bad in ("missing.woff2", "..%2Fserver.py", "OFL.txt", "%2E%2E/page.py"):
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(f"{enhanced_server}/fonts/{bad}", timeout=15)
        assert excinfo.value.code == 404


def test_only_three_licensed_font_families_are_bundled_and_used():
    from importlib.resources import files

    web = files("patchtriage") / "webapp"
    names = sorted(p.name for p in (web / "fonts").iterdir())
    assert names == ["Inter-OFL.txt", "Inter.woff2", "JetBrainsMono-OFL.txt", "JetBrainsMono.woff2",
                     "Outfit-OFL.txt", "Outfit.woff2"]
    for name in names:
        if name.endswith("OFL.txt"):
            assert "SIL OPEN FONT LICENSE Version 1.1" in (web / "fonts" / name).read_text(encoding="utf-8")
    faces = (web / "typography.css").read_text(encoding="utf-8")
    assert faces.count("@font-face") == faces.count("font-display:swap") == 3
    # Families are named only in the shared tokens.
    for sheet in ("page.css", "dashboard.css"):
        css = (web / sheet).read_text(encoding="utf-8")
        assert not re.search(r"@font-face|IBM Plex|Segoe|Menlo|Consolas|system-ui|Roboto|[^-]monospace", css)


def test_reports_embed_their_fonts_and_need_no_network():
    from patchtriage.report.evidence import render_html as evidence
    from patchtriage.report.fleet import render_fleet_html
    from patchtriage.report.html import render_html

    empty = dict(at="2026-01-01T00:00:00", rows=[], excluded=[], profile="", changes={})
    for page in (render_html([], []), render_fleet_html({}), evidence(empty)):
        assert page.count("data:font/woff2;base64,") == 3
        assert "/fonts/" not in page and "@import" not in page
        assert len(page) < 250_000
    assert "font-src data:" in evidence(empty)


def test_public_import_request_carries_no_authorization(monkeypatch):
    import httpx
    import pytest as _pytest

    from patchtriage.repository import RepositoryError, fetch_github_sbom

    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "public")
    monkeypatch.setenv("GITHUB_TOKEN", "service-account-secret")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(404, json={"message": "not found"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with _pytest.raises(RepositoryError):
            fetch_github_sbom(
                "https://github.com/acme/widget", client=client,
                github_token=webserver._github_import_token())
    assert seen and "authorization" not in seen[0].headers


def test_the_stylesheet_has_no_rules_for_removed_parts():
    """Every class of page.css still occurs in the markup or a script of the interface."""
    from patchtriage.webapp.dashboard import _SCRIPTS
    web = Path(webserver.__file__).parent
    css = re.sub(r"/\*.*?\*/|url\([^)]*\)", "", (web / "page.css").read_text(encoding="utf-8"), flags=re.S)
    selectors = " ".join(re.findall(r"([^{};]+)\{", css))
    used = "".join((web / name).read_text(encoding="utf-8") for name in ("page.py", "dashboard.py", *_SCRIPTS))
    missing = {c for c in re.findall(r"\.([a-zA-Z][\w-]*)", selectors) if not re.search(rf"(?<![\w-]){c}(?![\w-])", used)}
    assert missing <= {"out-of-cycle"}, missing  # built from the decision value
