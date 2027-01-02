"""Backup, replay and OpenVEX checks from the command line."""
from pathlib import Path

from typer.testing import CliRunner

from evidence_workspace import Workspace, details, document, finding
from patchtriage import evaluation, monitor
from patchtriage.cli import app

EXAMPLES = Path(__file__).parent.parent / "docs" / "examples" / "evidence"


def run(*args):
    return CliRunner().invoke(app, [str(a) for a in args])


def test_a_backup_restores_every_decision(tmp_path, monkeypatch):
    space = Workspace(tmp_path / "data", monkeypatch)
    asset = space.asset("desk", finding(), record=details(), sbom={"bomFormat": "CycloneDX"})
    space.approve(document())
    space.exclude(asset)
    before = evaluation.excluded(space.path, space.assets)
    (tmp_path / "data" / "config.json").write_text('{"NVD_API_KEY":"secret"}')
    assert run("replay").exit_code == 0
    assert run("backup", tmp_path / "copy").exit_code == 0
    names = {p.name for p in (tmp_path / "copy").rglob("*") if p.is_file()}
    assert "config.json" not in names and {"intelligence.sqlite3", "decisions.sqlite3"} <= names and len(names) > 3
    assert run("backup", tmp_path / "copy").exit_code == 1 and run("backup", tmp_path / "data" / "x").exit_code == 1
    with monitor.db(space.path) as c:
        c.execute("DELETE FROM determinations")
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path / "copy"))
    restored = Workspace(tmp_path / "copy", monkeypatch)
    assert evaluation.excluded(restored.path, restored.assets) == before and restored.decided(asset) == ("not_affected", True)
    with monitor.db(restored.path) as c:
        c.execute("UPDATE contexts SET snapshot=replace(snapshot,'\"overall\":\"unknown\"','\"overall\":\"reachable\"')")
    result = run("replay", "--folder", tmp_path / "copy")
    assert result.exit_code == 1 and "differs" in result.output
    with monitor.db(restored.path) as c:
        c.execute("UPDATE contexts SET snapshot=replace(snapshot,'\"facts\"','\"lost\"')")
    result = run("replay", "--folder", tmp_path / "copy")
    assert result.exit_code == 1 and "cannot be repeated" in result.output


def test_vex_check_names_every_problem(tmp_path):
    assert "1 statements by Example Agent" in run("vex-check", EXAMPLES / "agent.openvex.json").output
    bad = tmp_path / "bad.json"
    bad.write_text(document(author="", justification=""))
    result = run("vex-check", bad)
    assert result.exit_code == 1 and "author" in result.output and "justification" in result.output
    bad.write_bytes(b"\xff\xfe")
    assert run("vex-check", bad).exit_code == 1
