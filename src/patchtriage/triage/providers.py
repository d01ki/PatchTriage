"""Provider adapters for optional AI-assisted triage.

The triage engine depends on this small protocol instead of a vendor SDK.
Anthropic remains supported for backwards compatibility, while the
OpenAI-compatible adapter also works with OpenAI and local gateways such as
Ollama when a compatible ``/v1/chat/completions`` endpoint is configured.
"""

from __future__ import annotations

import json
import os
from typing import Any, Protocol

import httpx


ANTHROPIC_DEFAULT_MODEL = "claude-opus-4-8"
ANTHROPIC_DEFAULT_SCREEN_MODEL = "claude-haiku-4-5"
OPENAI_DEFAULT_BASE_URL = "https://api.openai.com/v1"
OLLAMA_DEFAULT_BASE_URL = "http://localhost:11434/v1"

_PROVIDER_ALIASES = {
    "anthropic": "anthropic",
    "claude": "anthropic",
    "openai": "openai-compatible",
    "openai-compatible": "openai-compatible",
    "ollama": "openai-compatible",
}


class AIProvider(Protocol):
    """Minimal inference boundary consumed by the triage engine."""

    name: str

    def complete(self, *, model: str, system_prompt: str, payload: str,
                 tool: dict) -> dict:
        """Return the structured arguments for the requested tool call."""


def normalize_provider_name(name: str) -> str:
    normalized = name.strip().lower().replace("_", "-")
    try:
        return _PROVIDER_ALIASES[normalized]
    except KeyError as exc:
        choices = ", ".join(sorted(_PROVIDER_ALIASES))
        raise ValueError(
            f"Unknown AI provider {name!r}; choose one of: {choices}"
        ) from exc


def resolve_provider_name(name: str | None = None) -> str:
    """Resolve an explicit provider or infer the only configured provider."""
    explicit = name or os.environ.get("PATCHTRIAGE_AI_PROVIDER")
    if explicit:
        return normalize_provider_name(explicit)

    configured: list[str] = []
    if os.environ.get("ANTHROPIC_API_KEY"):
        configured.append("anthropic")
    if (os.environ.get("OPENAI_API_KEY")
            or os.environ.get("PATCHTRIAGE_AI_API_KEY")
            or os.environ.get("PATCHTRIAGE_AI_BASE_URL")):
        configured.append("openai-compatible")
    if len(configured) == 1:
        return configured[0]
    if len(configured) > 1:
        raise RuntimeError(
            "Multiple AI providers are configured; set "
            "PATCHTRIAGE_AI_PROVIDER explicitly"
        )
    raise RuntimeError(
        "No AI provider is configured. Set PATCHTRIAGE_AI_PROVIDER and the "
        "provider API key/base URL, or use the deterministic 'rules' backend."
    )


def resolve_model(provider: str, requested: str | None = None,
                  *, tier: str = "deep") -> str:
    """Resolve a model without hard-coding another vendor's model catalog."""
    if requested:
        return requested
    if tier == "screen":
        configured = os.environ.get("PATCHTRIAGE_AI_SCREEN_MODEL")
    else:
        configured = (os.environ.get("PATCHTRIAGE_AI_DEEP_MODEL")
                      or os.environ.get("PATCHTRIAGE_AI_MODEL"))
    if configured:
        return configured
    if provider == "anthropic":
        return (
            ANTHROPIC_DEFAULT_SCREEN_MODEL
            if tier == "screen"
            else ANTHROPIC_DEFAULT_MODEL
        )
    raise RuntimeError(
        "An AI model is required for an OpenAI-compatible provider. Pass "
        "--model or set PATCHTRIAGE_AI_MODEL; cascade can additionally use "
        "PATCHTRIAGE_AI_SCREEN_MODEL and PATCHTRIAGE_AI_DEEP_MODEL."
    )


def has_ai_configuration() -> bool:
    """Return whether the environment can construct a usable AI backend."""
    try:
        provider = resolve_provider_name()
        resolve_model(provider, tier="deep")
        if provider == "anthropic":
            return bool(os.environ.get("ANTHROPIC_API_KEY"))
        configured_name = os.environ.get(
            "PATCHTRIAGE_AI_PROVIDER", ""
        ).strip().lower()
        base_url = os.environ.get("PATCHTRIAGE_AI_BASE_URL")
        return bool(
            base_url
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("PATCHTRIAGE_AI_API_KEY")
            or configured_name == "ollama"
        )
    except (RuntimeError, ValueError):
        return False


# Monitor agents count requests against a daily limit, so one call must be one
# request. They wait and try again on their own.
AGENT_TIMEOUT = 600


def _anthropic_client(**options):
    try:
        import anthropic
    except ImportError as exc:
        raise RuntimeError(
            "The Anthropic provider requires its SDK: "
            "pip install 'patchtriage[anthropic]'"
        ) from exc
    try:
        return anthropic.Anthropic(**options)
    except Exception as exc:
        raise RuntimeError(
            "Could not create an Anthropic client. Set ANTHROPIC_API_KEY and "
            "retry."
        ) from exc


# Limits that strict tool schemas do not support. Providers answer them with
# HTTP 400, so every caller validates length and size again after the call.
_UNSUPPORTED = {"minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems",
                "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
                "title", "default"}


def strict_schema(node):
    """The JSON Schema subset that strict tool calling accepts."""
    if isinstance(node, list):
        return [strict_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for key, value in node.items():
        if key in ("properties", "$defs"):  # names chosen by us, not keywords
            out[key] = {name: strict_schema(item) for name, item in value.items()}
        elif key not in _UNSUPPORTED:
            out[key] = strict_schema(value)
    if out.get("type") == "object":
        out["additionalProperties"] = False
    return out


def anthropic_request(model: str, system_prompt: str, payload: str, tool: dict) -> dict:
    """One Messages API request. Shared by single calls and batches.

    Current models reject a forced ``tool_choice``, so the prompt names the
    tool and the strict schema guarantees its shape. Thinking counts toward
    ``max_tokens``; a small limit would cut the tool call short.
    """
    return {
        "model": model,
        "max_tokens": 16000,
        "system": [{
            "type": "text",
            "text": system_prompt + f"\nAlways answer by calling the `{tool['name']}` tool exactly once.",
            "cache_control": {"type": "ephemeral"},
        }],
        "messages": [{"role": "user", "content": payload}],
        "tools": [{**tool, "strict": True, "input_schema": strict_schema(tool["input_schema"])}],
        "tool_choice": {"type": "auto"},
    }


def anthropic_tool_input(message, name: str) -> dict:
    """The tool call of a finished message. A cut-off or refused one is discarded."""
    stop = getattr(message, "stop_reason", None)
    if stop in ("refusal", "max_tokens", "model_context_window_exceeded", "schema_enforcement_failed"):
        raise RuntimeError(f"Anthropic stopped without a usable answer: {stop}")
    for block in message.content:
        if block.type == "tool_use" and block.name == name:
            if not isinstance(block.input, dict):
                raise RuntimeError("AI provider returned a non-object recommendation")
            return dict(block.input)
    raise RuntimeError(f"Anthropic returned no {name} tool call")


class AnthropicProvider:
    """Anthropic Messages API adapter."""

    name = "anthropic"

    def __init__(self, client=None):
        self.client = client or _anthropic_client()

    def complete(self, *, model: str, system_prompt: str, payload: str,
                 tool: dict) -> dict:
        self.usage = None
        response = self.client.messages.create(
            **anthropic_request(model, system_prompt, payload, tool))
        usage = getattr(response, "usage", None)
        if usage is not None:
            self.usage = (usage.input_tokens + (getattr(usage, "cache_creation_input_tokens", 0) or 0)
                          + (getattr(usage, "cache_read_input_tokens", 0) or 0), usage.output_tokens)
        return anthropic_tool_input(response, tool["name"])

    def check(self, model: str) -> None:
        """Confirm the key and the model without a paid request."""
        self.client.models.retrieve(model, timeout=20)


class OpenAICompatibleProvider:
    """Adapter for OpenAI-compatible Chat Completions APIs."""

    name = "openai-compatible"

    def __init__(self, *, api_key: str | None = None,
                 base_url: str | None = None, client=None,
                 timeout: float | None = None):
        configured_name = (
            os.environ.get("PATCHTRIAGE_AI_PROVIDER", "").strip().lower()
        )
        if base_url:
            resolved_base_url = base_url
        elif os.environ.get("PATCHTRIAGE_AI_BASE_URL"):
            resolved_base_url = os.environ["PATCHTRIAGE_AI_BASE_URL"]
        elif configured_name == "ollama":
            resolved_base_url = OLLAMA_DEFAULT_BASE_URL
        else:
            resolved_base_url = OPENAI_DEFAULT_BASE_URL
        self.base_url = resolved_base_url.rstrip("/")
        self.api_key = (
            api_key
            or os.environ.get("PATCHTRIAGE_AI_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or ""
        )
        if self.base_url == OPENAI_DEFAULT_BASE_URL and not self.api_key:
            raise RuntimeError(
                "OPENAI_API_KEY or PATCHTRIAGE_AI_API_KEY is required for "
                "the default OpenAI endpoint"
            )
        # A model on the user's own computer can need minutes for one answer.
        self.client = client or httpx.Client(
            timeout=min(timeout or 300, 60 if self.base_url == OPENAI_DEFAULT_BASE_URL else 300))

    def check(self, model: str) -> None:
        """Confirm the key and the model without a paid request."""
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        response = self.client.get(f"{self.base_url}/models", headers=headers, timeout=20)
        response.raise_for_status()
        names = [item.get("id") for item in response.json().get("data") or []]
        if names and model not in names and f"{model}:latest" not in names:
            raise LookupError(model)

    def complete(self, *, model: str, system_prompt: str, payload: str,
                 tool: dict) -> dict:
        function = {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": strict_schema(tool["input_schema"]),
            "strict": bool(tool.get("strict", True)),
        }
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": payload},
            ],
            "tools": [{"type": "function", "function": function}],
            "tool_choice": {
                "type": "function",
                "function": {"name": tool["name"]},
            },
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        self.usage = None
        response = self.client.post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json=body,
        )
        response.raise_for_status()
        try:
            result = response.json()
            message = result["choices"][0]["message"]
            usage = result.get("usage")
            if isinstance(usage, dict):
                self.usage = (usage.get("prompt_tokens"), usage.get("completion_tokens"))
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise RuntimeError(
                "OpenAI-compatible endpoint returned an invalid response"
            ) from exc
        for call in message.get("tool_calls") or []:
            function_call = call.get("function") or {}
            if function_call.get("name") != tool["name"]:
                continue
            arguments: Any = function_call.get("arguments")
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(
                        "OpenAI-compatible endpoint returned invalid tool JSON"
                    ) from exc
            if isinstance(arguments, dict):
                return arguments
        raise RuntimeError(
            "OpenAI-compatible endpoint returned no triage tool call"
        )


def check_provider() -> dict:
    """Test the configured provider. The answer never contains its error text."""
    try:
        name = resolve_provider_name()
        make_provider(name).check(resolve_model(name))
    except LookupError:
        return {"ok": False, "detail": "The model is not available"}
    except Exception as exc:
        code = (getattr(exc, "status_code", None)
                or getattr(getattr(exc, "response", None), "status_code", None))
        if code in (401, 403):
            return {"ok": False, "detail": "API key rejected"}
        if code == 404:
            return {"ok": False, "detail": "The model or address was not found"}
        if isinstance(exc, (RuntimeError, ValueError)) and not code:
            return {"ok": False, "detail": "Not configured completely"}
        return {"ok": False, "detail": f"HTTP {code}" if code else "No connection"}
    return {"ok": True, "detail": "Connected, model available"}


def make_provider(name: str | None = None, *,
                  base_url: str | None = None, single: bool = False) -> AIProvider:
    """``single`` turns off the retries of an SDK."""
    resolved = resolve_provider_name(name)
    if resolved == "anthropic":
        return AnthropicProvider(_anthropic_client(max_retries=0, timeout=AGENT_TIMEOUT) if single else None)
    if name and name.strip().lower() == "ollama" and not base_url:
        base_url = OLLAMA_DEFAULT_BASE_URL
    return OpenAICompatibleProvider(base_url=base_url, timeout=AGENT_TIMEOUT if single else None)
