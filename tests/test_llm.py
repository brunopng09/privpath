"""Cliente LLM: configuração por ambiente e protocolo OpenAI, sem rede."""

import json

import httpx
import pytest

from privpath.llm import (
    CONFIG_ERROR,
    MAX_CONTEXT_BYTES,
    MAX_OUTPUT_TOKENS,
    LLMClient,
    LLMConfig,
    LLMError,
)


def make_config(**overrides) -> LLMConfig:
    values = {
        "base_url": "https://llm.test/v1",
        "api_key": "sk-teste",
        "model": "modelo-teste",
    }
    values.update(overrides)
    return LLMConfig(**values)


def test_from_env_reads_all_variables(monkeypatch):
    monkeypatch.setenv("PRIVPATH_LLM_BASE_URL", "https://llm.test/v1")
    monkeypatch.setenv("PRIVPATH_LLM_API_KEY", "sk-ambiente")
    monkeypatch.setenv("PRIVPATH_LLM_MODEL", "modelo-ambiente")

    config = LLMConfig.from_env()

    assert config == LLMConfig(
        base_url="https://llm.test/v1",
        api_key="sk-ambiente",
        model="modelo-ambiente",
    )


def test_from_env_default_base_url(monkeypatch):
    monkeypatch.delenv("PRIVPATH_LLM_BASE_URL", raising=False)
    monkeypatch.setenv("PRIVPATH_LLM_API_KEY", "sk-ambiente")
    monkeypatch.setenv("PRIVPATH_LLM_MODEL", "modelo-ambiente")

    assert LLMConfig.from_env().base_url == "https://api.openai.com/v1"


def test_chat_returns_content_and_sends_openai_payload():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["request"] = request
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "explicação"}}]}
        )

    client = LLMClient(make_config(), transport=httpx.MockTransport(handler))

    assert client.chat("seu papel", "dados do caminho") == "explicação"

    request = captured["request"]
    body = captured["body"]
    assert isinstance(request, httpx.Request)
    assert isinstance(body, dict)
    assert str(request.url) == "https://llm.test/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer sk-teste"
    assert request.headers["Content-Type"] == "application/json"
    assert body["model"] == "modelo-teste"
    assert body["temperature"] == 0
    assert body["max_tokens"] == MAX_OUTPUT_TOKENS
    assert MAX_OUTPUT_TOKENS == 4096
    assert body["messages"] == [
        {"role": "system", "content": "seu papel"},
        {"role": "user", "content": "dados do caminho"},
    ]


def test_http_error_carries_status_and_truncated_body():
    calls = 0
    long_body = "x" * 1000

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500, text=long_body)

    client = LLMClient(
        make_config(),
        transport=httpx.MockTransport(handler),
        _sleep=lambda seconds: None,
    )

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    message = str(info.value)
    assert "500" in message
    assert long_body[:300] in message
    assert long_body[:301] not in message
    # 5xx é transitório: 1 tentativa + 2 retries (detalhes em test_resilience).
    assert calls == 3


def test_malformed_json_raises_llm_error():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, text="isto não é json")
    )
    client = LLMClient(make_config(), transport=transport)

    with pytest.raises(LLMError):
        client.chat("s", "u")


def test_response_without_choices_raises_llm_error():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"id": "sem-escolhas"})
    )
    client = LLMClient(make_config(), transport=transport)

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert "choices" in str(info.value)


def test_missing_api_key_raises_config_error_without_request():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("nenhuma requisição deve sair sem configuração")

    client = LLMClient(make_config(api_key=""), transport=httpx.MockTransport(handler))

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert str(info.value) == CONFIG_ERROR


def test_missing_model_raises_config_error():
    client = LLMClient(
        make_config(model=""),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert str(info.value) == CONFIG_ERROR


def test_timeout_becomes_llm_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("estourou o tempo")

    client = LLMClient(make_config(), transport=httpx.MockTransport(handler))

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert "timeout" in str(info.value).lower()


def test_context_above_utf8_limit_is_rejected_before_transport():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("nenhuma requisição deve sair acima do teto")

    client = LLMClient(make_config(), transport=httpx.MockTransport(handler))
    half = MAX_CONTEXT_BYTES // 2
    system = "s" * half
    user = "u" * (MAX_CONTEXT_BYTES - half + 1)

    with pytest.raises(LLMError) as info:
        client.chat(system, user)

    message = str(info.value)
    assert str(MAX_CONTEXT_BYTES) in message
    assert str(MAX_CONTEXT_BYTES + 1) in message
    assert "nada foi enviado" in message.lower()


def test_context_limit_counts_utf8_bytes_not_characters():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("nenhuma requisição deve sair acima do teto")

    client = LLMClient(make_config(), transport=httpx.MockTransport(handler))
    # Cada "é" ocupa 2 bytes em UTF-8: caracteres <= teto, bytes > teto.
    user = "é" * ((MAX_CONTEXT_BYTES // 2) + 1)

    with pytest.raises(LLMError) as info:
        client.chat("s", user)

    assert "bytes UTF-8" in str(info.value)


def test_context_exactly_at_limit_is_allowed():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "ok"}}]}
        )

    client = LLMClient(make_config(), transport=httpx.MockTransport(handler))
    system = "s"
    user = "u" * (MAX_CONTEXT_BYTES - len(system.encode("utf-8")))

    assert client.chat(system, user) == "ok"
    assert captured["body"]["max_tokens"] == MAX_OUTPUT_TOKENS
