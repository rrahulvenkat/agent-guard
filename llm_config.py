"""
LLM provider selection for agent_llm.py.

Both providers speak the OpenAI Chat Completions API, so the same `openai`
client is used; only the base URL, API key and model naming differ.

Environment variables (env or .env):
  LLM_PROVIDER        "openai" or "openrouter". Optional: if unset, the provider
                      is inferred from which API key is present (OpenAI first).
  OPENAI_API_KEY      key for api.openai.com
  OPENROUTER_API_KEY  key for openrouter.ai
  LLM_MODEL           optional model override. Defaults: "gpt-4o-mini" (OpenAI),
                      "openai/gpt-4o-mini" (OpenRouter). The model must support
                      tool / function calling.
"""

import os
from dataclasses import dataclass

PROVIDERS = {
    "openai": {
        "key_env": "OPENAI_API_KEY",
        "base_url": None,  # library default: https://api.openai.com/v1
        "default_model": "gpt-4o-mini",
    },
    "openrouter": {
        "key_env": "OPENROUTER_API_KEY",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "openai/gpt-4o-mini",
    },
}


class LLMConfigError(Exception):
    pass


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    api_key: str
    base_url: str | None
    model: str

    def __repr__(self) -> str:  # never print the key
        return f"LLMConfig(provider={self.provider!r}, base_url={self.base_url!r}, model={self.model!r})"


def resolve_llm_config(env=None) -> LLMConfig:
    env = os.environ if env is None else env
    provider = (env.get("LLM_PROVIDER") or "").strip().lower()

    if not provider:
        provider = next((name for name, p in PROVIDERS.items() if env.get(p["key_env"])), "")
        if not provider:
            raise LLMConfigError(
                "No LLM API key found. Set OPENAI_API_KEY or OPENROUTER_API_KEY "
                "(and optionally LLM_PROVIDER)."
            )
    if provider not in PROVIDERS:
        raise LLMConfigError(f"Unknown LLM_PROVIDER {provider!r}; use one of {sorted(PROVIDERS)}")

    spec = PROVIDERS[provider]
    api_key = (env.get(spec["key_env"]) or "").strip()
    if not api_key:
        raise LLMConfigError(f"LLM_PROVIDER is {provider!r} but {spec['key_env']} is not set")

    model = (env.get("LLM_MODEL") or "").strip() or spec["default_model"]
    return LLMConfig(provider=provider, api_key=api_key, base_url=spec["base_url"], model=model)


def build_client(config: LLMConfig):
    from openai import OpenAI

    return OpenAI(api_key=config.api_key, base_url=config.base_url)
