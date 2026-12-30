"""Config: save/load roundtrip, env precedence, key masking."""

import json
import os

from patchtriage import config as cfg


def test_save_load_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    path = cfg.save({"ANTHROPIC_API_KEY": "sk-ant-test", "default_backend": "cascade"})
    assert path.exists()
    loaded = cfg.load()
    assert loaded["ANTHROPIC_API_KEY"] == "sk-ant-test"
    assert loaded["default_backend"] == "cascade"


def test_apply_to_env_does_not_override_existing_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    cfg.save({"ANTHROPIC_API_KEY": "from-config"})
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-env")
    cfg.apply_to_env()
    assert os.environ["ANTHROPIC_API_KEY"] == "from-env"


def test_apply_to_env_fills_missing_key(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    cfg.save({"ANTHROPIC_API_KEY": "from-config"})
    cfg.apply_to_env()
    assert os.environ["ANTHROPIC_API_KEY"] == "from-config"
    os.environ.pop("ANTHROPIC_API_KEY", None)


def test_apply_to_env_supports_provider_neutral_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    for key in (
        "PATCHTRIAGE_AI_PROVIDER",
        "PATCHTRIAGE_AI_BASE_URL",
        "PATCHTRIAGE_AI_MODEL",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    cfg.save({
        "PATCHTRIAGE_AI_PROVIDER": "openai-compatible",
        "PATCHTRIAGE_AI_BASE_URL": "https://inference.example/v1",
        "PATCHTRIAGE_AI_MODEL": "security-model",
        "OPENAI_API_KEY": "provider-key",
    })
    cfg.apply_to_env()
    assert os.environ["PATCHTRIAGE_AI_PROVIDER"] == "openai-compatible"
    assert os.environ["PATCHTRIAGE_AI_BASE_URL"] == (
        "https://inference.example/v1"
    )
    assert os.environ["PATCHTRIAGE_AI_MODEL"] == "security-model"
    assert os.environ["OPENAI_API_KEY"] == "provider-key"
    for key in (
        "PATCHTRIAGE_AI_PROVIDER",
        "PATCHTRIAGE_AI_BASE_URL",
        "PATCHTRIAGE_AI_MODEL",
        "OPENAI_API_KEY",
    ):
        os.environ.pop(key, None)


def test_load_survives_corrupt_file(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    cfg.config_dir().mkdir(parents=True, exist_ok=True)
    cfg.config_path().write_text("{not json", encoding="utf-8")
    assert cfg.load() == {}


def test_damaged_file_is_reported_and_kept(tmp_path, monkeypatch):
    """A typo must not silently drop the saved keys, or destroy them on save."""
    from typer.testing import CliRunner

    from patchtriage.cli import app
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    damaged = '{"NVD_API_KEY": "secret-value"'
    cfg.config_path().write_text(damaged, encoding="utf-8")
    result = CliRunner().invoke(app, ["demo", "--output", str(tmp_path / "r.json"),
                                      "--html", str(tmp_path / "r.html")])
    assert result.exit_code == 0
    assert "config.json" in result.output and "setup" in result.output
    assert "secret-value" not in result.output
    cfg.save({"PATCHTRIAGE_AI_PROVIDER": "openai"})
    assert cfg.load() == {"PATCHTRIAGE_AI_PROVIDER": "openai"}
    assert (tmp_path / "config.json.damaged").read_text(encoding="utf-8") == damaged


def test_load_accepts_the_byte_order_mark_windows_editors_add(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    cfg.config_path().write_text('{"NVD_API_KEY": "abc"}', encoding="utf-8-sig")
    assert cfg.load() == {"NVD_API_KEY": "abc"}


def test_wrong_value_type_is_named(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    cfg.config_path().write_text('{"NVD_API_KEY": 123, "default_backend": "rules"}', encoding="utf-8")
    assert "NVD_API_KEY" in cfg.problem() and "123" not in cfg.problem()
    cfg.config_path().write_text("[]", encoding="utf-8")
    assert cfg.problem() and cfg.load() == {}
    cfg.config_path().unlink()
    assert cfg.problem() == ""


def test_setup_repairs_a_wrong_value_type(tmp_path, monkeypatch):
    """The warning recommends setup, so setup must cope with what it reports."""
    from typer.testing import CliRunner

    from patchtriage.cli import app
    monkeypatch.setenv("PATCHTRIAGE_CONFIG_DIR", str(tmp_path))
    cfg.config_path().write_text('{"NVD_API_KEY": 123, "GITHUB_TOKEN": "kept-token"}', encoding="utf-8")
    result = CliRunner().invoke(app, ["setup"], input="rules\n\n\n")
    assert result.exit_code == 0, result.output
    assert cfg.problem() == ""
    assert cfg.load() == {"GITHUB_TOKEN": "kept-token", "default_backend": "rules"}


def test_mask_hides_middle():
    assert cfg.mask("sk-ant-api03-abcdefgh1234") == "sk-ant-...1234"
    assert cfg.mask("short") == "*****"
