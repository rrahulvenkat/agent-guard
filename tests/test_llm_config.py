"""Provider selection for agent_llm.py (no network calls)."""

import pytest

from llm_config import LLMConfigError, build_client, resolve_llm_config


def test_openai_by_key():
    cfg = resolve_llm_config({"OPENAI_API_KEY": "sk-openai"})
    assert (cfg.provider, cfg.base_url, cfg.model) == ("openai", None, "gpt-4o-mini")


def test_openrouter_by_key():
    cfg = resolve_llm_config({"OPENROUTER_API_KEY": "sk-or-x"})
    assert cfg.provider == "openrouter"
    assert cfg.base_url == "https://openrouter.ai/api/v1"
    assert cfg.model == "openai/gpt-4o-mini"


def test_explicit_provider_wins_when_both_keys_present():
    env = {"OPENAI_API_KEY": "sk-openai", "OPENROUTER_API_KEY": "sk-or-x"}
    assert resolve_llm_config(env).provider == "openai"
    assert resolve_llm_config({**env, "LLM_PROVIDER": "OpenRouter"}).provider == "openrouter"


def test_model_override():
    env = {"OPENROUTER_API_KEY": "sk-or-x", "LLM_MODEL": "anthropic/claude-sonnet-4.5"}
    assert resolve_llm_config(env).model == "anthropic/claude-sonnet-4.5"


@pytest.mark.parametrize("env, match", [
    ({}, "No LLM API key"),
    ({"LLM_PROVIDER": "openrouter", "OPENAI_API_KEY": "sk"}, "OPENROUTER_API_KEY is not set"),
    ({"LLM_PROVIDER": "azure", "OPENAI_API_KEY": "sk"}, "Unknown LLM_PROVIDER"),
])
def test_config_errors(env, match):
    with pytest.raises(LLMConfigError, match=match):
        resolve_llm_config(env)


def test_key_never_in_repr():
    cfg = resolve_llm_config({"OPENROUTER_API_KEY": "sk-or-secret"})
    assert "sk-or-secret" not in repr(cfg)


def test_client_points_at_provider():
    client = build_client(resolve_llm_config({"OPENROUTER_API_KEY": "sk-or-x"}))
    assert str(client.base_url).rstrip("/") == "https://openrouter.ai/api/v1"
