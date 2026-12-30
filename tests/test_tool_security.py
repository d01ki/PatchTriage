"""Regressions from the security assessment of PatchTriage itself (docs/SECURITY.md)."""
import http.client
import json
import threading

import pytest

from patchtriage import policy
from patchtriage.cli import _plain
from patchtriage.ingest.parsers import load_file_with_metadata
from patchtriage.plan import compare_versions
from patchtriage.webapp import server
from patchtriage.webapp.dashboard import PAGE
from patchtriage.webapp.page import INDEX_HTML


@pytest.mark.parametrize("ecosystem", ["npm", "pypi", "maven", "deb", "rpm", "golang", ""])
@pytest.mark.parametrize("value", ["9" * 6000, "1." + "9" * 6000, "9" * 6000 + ":1", "²", "1.²", "1-" + "9" * 6000])
def test_absurd_versions_do_not_stop_a_run(ecosystem, value):
    assert compare_versions(value, "1.0.0", ecosystem) in (-1, 0, 1)
    assert compare_versions("1.0.0", value, ecosystem) in (-1, 0, 1)


def test_nested_document_is_an_input_error(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text("[" * 100_000, encoding="utf-8")
    with pytest.raises(ValueError):
        load_file_with_metadata(path)
    assert server._detect_format("[" * 100_000) == ""


def test_incomplete_vector_is_not_low_impact():
    for vector in ("CVSS:3.1/AV:N", "AV:N/AC:L/PR:N/UI:N/C:N/I:N", "AV:X/C:N/I:N/A:H"):
        assert policy.classify(vector, ["CWE-" + "9" * 9000, "CWE-²", None])["key"] == "unknown"


def test_terminal_output_is_plain_text():
    from rich.console import Console
    hostile = "[/red][link=https://evil.example]demo[/link]\x1b]0;owned\x07\x1b[2J"
    console = Console(force_terminal=True, highlight=False, width=200)
    with console.capture() as output:
        console.print(f"[red]{_plain(hostile)}[/red]")
    shown = output.get()
    assert "\x1b]" not in shown and "\x1b[2J" not in shown and "[link=" in shown


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.5", ""])
def test_local_console_refuses_a_network_address(monkeypatch, host):
    for name in ("PATCHTRIAGE_DEPLOYMENT_MODE", "PATCHTRIAGE_LOCAL_CONTAINER", "PATCHTRIAGE_ALLOWED_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit, match="Refusing"):
        server._require_safe_bind(host)
    server._require_safe_bind("127.0.0.1")
    for name, value in (("PATCHTRIAGE_LOCAL_CONTAINER", "1"), ("PATCHTRIAGE_ALLOWED_HOSTS", "a.example"),
                        ("PATCHTRIAGE_DEPLOYMENT_MODE", "public")):
        with monkeypatch.context() as scope:
            scope.setenv(name, value)
            server._require_safe_bind(host)


def test_only_shipped_scripts_may_run(monkeypatch, tmp_path):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "local")
    assert server._script_hashes(PAGE).count("sha256-") == PAGE.count("<script") == 2
    assert server._script_hashes(INDEX_HTML).count("sha256-") == INDEX_HTML.count("<script") == 1
    with server._BoundedHTTPServer(("127.0.0.1", 0), server.Handler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        policies = {}
        for path in ("/", "/reports/none"):
            connection = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=10)
            connection.request("GET", path)
            response = connection.getresponse()
            response.read()
            policies[path] = response.getheader("Content-Security-Policy")
        httpd.shutdown()
    script = lambda value: next(part for part in value.split("; ") if part.startswith("script-src"))
    assert "unsafe-inline" not in script(policies["/"]) and "sha256-" in script(policies["/"])
    assert script(policies["/reports/none"]) == "script-src 'none'"


def test_deep_request_body_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("PATCHTRIAGE_DEPLOYMENT_MODE", "local")
    with server._BoundedHTTPServer(("127.0.0.1", 0), server.Handler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        connection = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=10)
        connection.request("POST", "/api/targets", "[" * 50_000, {"Content-Type": "application/json"})
        response = connection.getresponse()
        assert response.status == 400 and "error" in json.loads(response.read())
        httpd.shutdown()
