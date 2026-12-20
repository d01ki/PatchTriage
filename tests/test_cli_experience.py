"""Regression tests for paths and explanations shown by the guided CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchtriage import cli
from patchtriage.assess import Assessment


def test_pasted_path_quotes_are_removed(monkeypatch):
    monkeypatch.setattr(cli, "_running_under_wsl", lambda: False)
    assert cli._normalize_input_pattern('"scans/my sbom.json"') == (
        "scans/my sbom.json"
    )


def test_windows_path_is_translated_when_running_under_wsl(monkeypatch):
    monkeypatch.setattr(cli, "_running_under_wsl", lambda: True)
    monkeypatch.setattr(cli, "_in_container", lambda: False)
    assert cli._normalize_input_pattern(
        '"C:\\Users\\analyst\\Downloads\\aibom.cdx.json"'
    ) == "/mnt/c/Users/analyst/Downloads/aibom.cdx.json"


def test_windows_path_is_not_misrepresented_as_visible_in_container(
        monkeypatch):
    monkeypatch.setattr(cli, "_running_under_wsl", lambda: True)
    monkeypatch.setattr(cli, "_in_container", lambda: True)
    value = "C:\\Users\\analyst\\Downloads\\aibom.cdx.json"
    assert cli._normalize_input_pattern(value) == value


def test_outcome_table_prints_the_fraction_legend():
    with cli.console.capture() as capture:
        cli._print_eval([])
    output = capture.get()
    assert "How to read x/y" in output
    assert "one of the two target findings" in output


def test_run_passes_bod2604_inputs_separately_from_ssvc(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    captured = {}

    def fake_pipeline(files, fmt, override, *args, **kwargs):
        captured["override"] = override
        return Assessment([], [], [], [], {})

    monkeypatch.setattr(cli, "_pipeline", fake_pipeline)
    monkeypatch.setattr(cli, "_emit", lambda *args, **kwargs: None)
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    scan = tmp_path / "scan.json"
    scan.write_text('{"SchemaVersion": 2, "ArtifactName": "app", "Results": []}',
                    encoding="utf-8")
    result = CliRunner().invoke(cli.app, [
        "run", str(scan), "--bod2604", "voluntary",
        "--publicly-exposed", "yes",
    ])
    assert result.exit_code == 0, result.output
    asset = captured["override"]
    assert asset.bod2604_applicability == "voluntary"
    assert asset.publicly_exposed == "yes"
    # Publicly Exposed never fills the SSVC System Exposure decision point.
    assert asset.system_exposure == "unknown"


def test_start_accepts_a_repository_url_like_the_gui(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    from patchtriage.repository import RepositoryEvidence, RepositoryError

    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli.cfgmod, "config_path", lambda: config)
    monkeypatch.setattr(cli.cfgmod, "apply_to_env", lambda: None)
    monkeypatch.setattr(cli.cfgmod, "load", lambda: {})
    monkeypatch.setattr(cli, "has_ai_configuration", lambda: False)
    monkeypatch.setattr(cli, "_offer_browser", lambda html: None)
    provenance = {
        "provider": "github", "repository": "acme/widgets",
        "coverage_status": "provider_reported",
        "warnings": ["Dependency Graph coverage boundary."],
    }
    requested = []

    def fake_acquire(url):
        requested.append(url)
        if "missing" in url:
            raise RepositoryError("repository not found")
        return RepositoryEvidence('{"spdxVersion": "SPDX-2.3"}', "spdx",
                                  provenance)

    captured = {}

    def fake_pipeline(files, fmt, override, *args, **kwargs):
        captured["content"] = Path(files[0]).read_text(encoding="utf-8")
        captured["override"] = override
        captured.update(kwargs)
        return Assessment([], [], [], [], {})

    def fake_emit(result, output, html, coverage_warnings=()):
        captured["warnings"] = list(coverage_warnings)

    monkeypatch.setattr(cli, "_acquire_repository", fake_acquire)
    monkeypatch.setattr(cli, "_pipeline", fake_pipeline)
    monkeypatch.setattr(cli, "_emit", fake_emit)
    monkeypatch.chdir(tmp_path)
    answers = "\n".join([
        "https://github.com/acme/missing",   # error, asked again
        "https://github.com/acme/widgets",
        "", "open", "", "", "", "", "n", "n",  # context
        "", "n", "", "",                     # backend, NVD, reports
    ]) + "\n"

    result = CliRunner().invoke(cli.app, ["start"], input=answers)

    assert result.exit_code == 0, result.output
    assert "repository not found" in result.output
    assert requested == ["https://github.com/acme/missing",
                         "https://github.com/acme/widgets"]
    assert captured["content"] == '{"spdxVersion": "SPDX-2.3"}'
    assert captured["provider_status"] == "provider_reported"
    assert captured["warnings"] == ["Dependency Graph coverage boundary."]
    assert captured["override"].identifier == "acme/widgets"
    assert captured["override"].system_exposure == "open"


def _wizard_asset(monkeypatch, tmp_path, context):
    """Run the guided flow far enough to capture its asset override."""
    captured = {}

    def fake_pipeline(files, fmt, asset, *args, **kwargs):
        captured["asset"] = asset
        return Assessment([], [], [], [], {})

    monkeypatch.setattr(cli, "_pipeline", fake_pipeline)
    monkeypatch.setattr(cli, "_emit", lambda *a, **k: None)
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scan.json").write_text('{"results": []}', encoding="utf-8")
    answers = "\n".join([
        "n", "scan.json", "", *context, "n", "n", "", "n", "", "", "n",
    ]) + "\n"
    result = CliRunner().invoke(cli.app, ["start"], input=answers)
    assert result.exception is None or isinstance(
        result.exception, SystemExit), result.output
    return captured["asset"], result.output


def test_wizard_records_bod_inputs_without_touching_ssvc(monkeypatch, tmp_path):
    asset, _ = _wizard_asset(
        monkeypatch, tmp_path, ["", "", "", "required", "yes"])
    assert asset.bod2604_applicability == "required"
    assert asset.publicly_exposed == "yes"
    assert asset.system_exposure == "unknown"


def test_wizard_leaves_bod_unknown_by_default(monkeypatch, tmp_path):
    asset, _ = _wizard_asset(monkeypatch, tmp_path, ["", "", "", "", ""])
    assert asset is None


def test_wizard_reprompts_for_invalid_bod_answer(monkeypatch, tmp_path):
    asset, output = _wizard_asset(
        monkeypatch, tmp_path, ["", "", "", "maybe", "voluntary", "unknown"])
    assert "pick one of" in output
    assert asset.bod2604_applicability == "voluntary"


@pytest.mark.parametrize("value", ["0", "-1"])
def test_limit_must_be_positive(tmp_path, value):
    scan = tmp_path / "s.json"
    scan.write_text('{"results": []}', encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["run", str(scan), "--limit", value])
    assert result.exit_code == 2


def test_version_flag_prints_the_installed_version():
    result = CliRunner().invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.startswith("patchtriage ")


def test_unwritable_report_path_gives_a_fix_not_a_traceback(tmp_path):
    import typer

    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(typer.Exit) as stopped:
        cli._write_report(blocker / "report.html", "<html></html>")
    assert stopped.value.exit_code == 1


def test_report_error_escapes_markup_in_the_path(tmp_path, capsys):
    import typer

    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(typer.Exit):
        cli._write_report(blocker / "[draft]" / "r.html", "x")
    assert "[draft]" in capsys.readouterr().out


def test_demo_writes_nothing_to_the_current_folder(tmp_path, monkeypatch):
    # From a read-only clone or /work the demo may only write its outputs.
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    out = tmp_path / "out"
    result = CliRunner().invoke(cli.app, [
        "demo", "--html", str(out / "d.html"), "--output", str(out / "d.json")])
    assert result.exit_code == 0, result.stdout
    assert list(cwd.iterdir()) == []
    assert (out / "d.html").exists()


def test_permission_error_in_docker_names_the_host_fix(tmp_path, monkeypatch,
                                                      capsys):
    import typer

    def denied(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(cli, "_in_container", lambda: True)
    monkeypatch.setattr(cli.Path, "write_text", denied)
    with pytest.raises(typer.Exit):
        cli._write_report(tmp_path / "r.html", "x")
    out = capsys.readouterr().out
    assert '  sudo chown -R "$(id -u):$(id -g)" out\n' in out


@pytest.mark.parametrize("content, expected", [
    (None, "no such file"),
    ("{not json", "invalid JSON"),
    ('{"hello": "world"}', "not Trivy/Grype/OSV scanner JSON"),
    ('{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": ["x"]}',
     "bom.components[0] must be an object"),
])
def test_run_reports_unusable_evidence_without_a_traceback(
        tmp_path, monkeypatch, content, expected):
    def no_pipeline(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("the pipeline ran on unusable evidence")

    monkeypatch.setattr(cli, "_pipeline", no_pipeline)
    evidence = tmp_path / "evidence.json"
    if content is not None:
        evidence.write_text(content, encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["run", str(evidence), "--no-nvd"])
    assert result.exit_code == 1
    assert expected in " ".join(result.output.split())
    assert "Traceback" not in result.output


def test_run_rejects_an_unknown_forced_format(tmp_path):
    evidence = tmp_path / "evidence.json"
    evidence.write_text("{}", encoding="utf-8")
    result = CliRunner().invoke(
        cli.app, ["run", str(evidence), "--fmt", "nessus"])
    assert result.exit_code == 2
    assert "--fmt must be one of" in result.output
