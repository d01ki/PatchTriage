"""User configuration — created by `patchtriage setup`, loaded on startup.

Stored as JSON at ~/.config/patchtriage/config.json (0600 on POSIX; override
the directory with PATCHTRIAGE_CONFIG_DIR). Precedence: environment variables
always win over the config file, so CI pipelines and containers that inject
keys via env keep working unchanged.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

# Values mirrored into the environment for provider/enrichment clients.
ENV_KEYS = (
    "PATCHTRIAGE_AI_PROVIDER",
    "PATCHTRIAGE_AI_API_KEY",
    "PATCHTRIAGE_AI_BASE_URL",
    "PATCHTRIAGE_AI_MODEL",
    "PATCHTRIAGE_AI_SCREEN_MODEL",
    "PATCHTRIAGE_AI_DEEP_MODEL",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "NVD_API_KEY",
    "GITHUB_TOKEN",
)

ANTHROPIC_MODELS_URL = "https://api.anthropic.com/v1/models"
OPENAI_MODELS_URL = "https://api.openai.com/v1/models"


def filesystem_path(path: Path) -> Path:
    """Allow the config store's nested artifacts to exceed Windows MAX_PATH."""
    if os.name != "nt":
        return path
    value = os.path.abspath(path)
    if value.startswith("\\\\?\\"):
        return Path(value)
    if value.startswith("\\\\"):
        return Path("\\\\?\\UNC\\" + value[2:])
    return Path("\\\\?\\" + value)


def config_dir() -> Path:
    override = os.environ.get("PATCHTRIAGE_CONFIG_DIR")
    if override:
        return filesystem_path(Path(override))
    return filesystem_path(Path.home() / ".config" / "patchtriage")


def config_path() -> Path:
    return config_dir() / "config.json"


def _read() -> tuple[dict, str]:
    """The saved settings, and why the file is unusable when it is."""
    p = config_path()
    if not p.exists():
        return {}, ""
    try:
        # utf-8-sig: Windows editors may add a byte order mark.
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        return {}, f"cannot be read ({type(exc).__name__})"
    except (ValueError, RecursionError):
        return {}, "is not valid JSON"
    if not isinstance(data, dict):
        return {}, "is not a JSON object"
    return data, ""


def load() -> dict:
    return _read()[0]


def problem() -> str:
    """What is wrong with the saved settings, or "". Never includes a value."""
    data, reason = _read()
    if reason:
        return f"{config_path()} {reason}, so the saved settings are not used"
    wrong = [key for key in ENV_KEYS if data.get(key) is not None and not isinstance(data[key], str)]
    return f"{config_path()}: {', '.join(wrong)} must be text and is not used" if wrong else ""


def save(cfg: dict) -> Path:
    d = config_dir()
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    p = config_path()
    damaged = bool(_read()[1])
    # mkstemp creates the file 0600, so keys are never briefly world-readable,
    # and the rename means a crash cannot leave a half-written config.
    descriptor, temporary = tempfile.mkstemp(dir=d, prefix=".config-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(cfg, handle, indent=2)
        if damaged:  # it may still hold keys worth recovering by hand
            os.replace(p, p.with_name(p.name + ".damaged"))
        os.replace(temporary, p)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return p


def apply_to_env(cfg: dict | None = None) -> None:
    """Export saved keys into the process env unless already set there."""
    cfg = load() if cfg is None else cfg
    for key in ENV_KEYS:
        value = cfg.get(key)
        if isinstance(value, str) and value and not os.environ.get(key):
            os.environ[key] = value


def validate_anthropic_key(key: str) -> tuple[bool, str]:
    """Check a key against the API without spending tokens (GET /v1/models)."""
    import httpx

    try:
        r = httpx.get(ANTHROPIC_MODELS_URL, timeout=15,
                      headers={"x-api-key": key,
                               "anthropic-version": "2023-06-01"})
    except httpx.HTTPError as exc:
        return False, f"network error: {exc}"
    if r.status_code == 200:
        return True, "key is valid"
    if r.status_code == 401:
        return False, "authentication failed (401) - check the key"
    return False, f"unexpected response: HTTP {r.status_code}"


def validate_openai_key(key: str) -> tuple[bool, str]:
    """Check an OpenAI key against the models endpoint without inference."""
    import httpx

    try:
        r = httpx.get(
            OPENAI_MODELS_URL,
            timeout=15,
            headers={"Authorization": f"Bearer {key}"},
        )
    except httpx.HTTPError as exc:
        return False, f"network error: {exc}"
    if r.status_code == 200:
        return True, "key is valid"
    if r.status_code == 401:
        return False, "authentication failed (401) - check the key"
    return False, f"unexpected response: HTTP {r.status_code}"


def validate_nvd_key(key: str) -> tuple[bool, str]:
    """One record is enough: NVD answers an unknown key with 404."""
    import httpx

    from .monitor import NVD
    try:
        r = httpx.get(NVD, timeout=30, params={"resultsPerPage": 1},
                      headers={"apiKey": key})
    except UnicodeEncodeError:
        return False, "the key contains characters that no NVD key has - copy it again"
    except httpx.HTTPError as exc:
        return False, f"network error: {type(exc).__name__}"
    if r.status_code == 200:
        return True, "key is valid"
    if r.status_code == 404:
        return False, "NVD does not know this key (404) - check the key"
    return False, f"unexpected response: HTTP {r.status_code}"


def mask(secret: str) -> str:
    if len(secret) <= 10:
        return "*" * len(secret)
    return f"{secret[:7]}...{secret[-4:]}"
