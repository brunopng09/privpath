"""Resiliência do pipeline de IA: retry transitório e degradação honesta.

Cobre os dois lados da mesma regra: 429/5xx são repetidos (com backoff),
enquanto 4xx de autenticação/validação, timeout e falha de rede falham na
primeira tentativa. Quando a API falha depois de configurada, `explain` ainda
mostra o caminho (exit 3) e `remediate` registra a iteração perdida sem
fabricar convergência.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import httpx
import pytest

from privpath.explain import explain_command
from privpath.llm import (
    JITTER_SECONDS,
    LLMClient,
    LLMConfig,
    LLMError,
)
from privpath.remediate import remediate_command

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "fixtures" / "lab"

OK_BODY = {"choices": [{"message": {"content": "explicação"}}]}


def make_config() -> LLMConfig:
    return LLMConfig(
        base_url="https://llm.test/v1",
        api_key="sk-teste",
        model="modelo-teste",
    )


def make_client(handler, sleeps: list[float]) -> LLMClient:
    return LLMClient(
        make_config(),
        transport=httpx.MockTransport(handler),
        _sleep=sleeps.append,
    )


def ok_response() -> httpx.Response:
    return httpx.Response(200, json=OK_BODY)


# --------------------------------------------------------------------------- #
# Retry: quando repetir
# --------------------------------------------------------------------------- #


def test_429_then_200_retries_once_and_succeeds():
    sleeps: list[float] = []
    responses = [httpx.Response(429, text="rate limit"), ok_response()]
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return responses.pop(0)

    client = make_client(handler, sleeps)

    assert client.chat("s", "u") == "explicação"
    assert calls == 2, "429 deve ser tentado novamente uma vez"
    assert len(sleeps) == 1
    assert 1.0 <= sleeps[0] <= 1.0 + JITTER_SECONDS


def test_429_three_times_exhausts_retries_with_clear_error():
    sleeps: list[float] = []
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, text="rate limit persistente")

    client = make_client(handler, sleeps)

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert calls == 3, "1 tentativa + 2 retries"
    assert len(sleeps) == 2
    assert 1.0 <= sleeps[0] <= 1.0 + JITTER_SECONDS
    assert 4.0 <= sleeps[1] <= 4.0 + JITTER_SECONDS
    assert "429" in str(info.value)


def test_500_then_200_succeeds_after_one_retry():
    sleeps: list[float] = []
    responses = [httpx.Response(500, text="servidor instável"), ok_response()]
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return responses.pop(0)

    client = make_client(handler, sleeps)

    assert client.chat("s", "u") == "explicação"
    assert calls == 2
    assert len(sleeps) == 1


def test_retry_after_is_respected_exactly():
    sleeps: list[float] = []
    responses = [
        httpx.Response(429, headers={"Retry-After": "2"}, text="devagar"),
        ok_response(),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return responses.pop(0)

    client = make_client(handler, sleeps)

    assert client.chat("s", "u") == "explicação"
    assert sleeps == [2.0]


def test_unreasonable_retry_after_is_ignored_in_favor_of_backoff():
    sleeps: list[float] = []
    responses = [
        httpx.Response(429, headers={"Retry-After": "120"}, text="devagar demais"),
        ok_response(),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return responses.pop(0)

    client = make_client(handler, sleeps)

    assert client.chat("s", "u") == "explicação"
    assert 1.0 <= sleeps[0] <= 1.0 + JITTER_SECONDS


# --------------------------------------------------------------------------- #
# Retry: quando NÃO repetir
# --------------------------------------------------------------------------- #


def test_401_fails_immediately_without_retry():
    sleeps: list[float] = []
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, text="chave inválida")

    client = make_client(handler, sleeps)

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert calls == 1, "erro de autenticação não deve ser repetido"
    assert sleeps == []
    assert "401" in str(info.value)


def test_transport_error_fails_immediately_without_retry():
    sleeps: list[float] = []
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("conexão recusada", request=request)

    client = make_client(handler, sleeps)

    with pytest.raises(LLMError) as info:
        client.chat("s", "u")

    assert calls == 1, "falha de rede real não deve ser repetida"
    assert sleeps == []
    assert "transporte" in str(info.value)


def test_sleep_never_called_on_happy_path():
    sleeps: list[float] = []
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return ok_response()

    client = make_client(handler, sleeps)

    assert client.chat("s", "u") == "explicação"
    assert calls == 1
    assert sleeps == [], "caminho feliz não pode dormir nem uma vez"


# --------------------------------------------------------------------------- #
# Degradação honesta nos comandos
# --------------------------------------------------------------------------- #


def test_explain_with_api_down_prints_path_and_exits_3(capsys):
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("API fora do ar", request=request)

    client = make_client(handler, sleeps)
    args = argparse.Namespace(
        paths=[str(LAB)],
        subject="sa:ci-runner",
        namespace="backend",
    )

    code = explain_command(args, client=client)

    captured = capsys.readouterr()
    assert code == 3, "API fora depois de configurada não é erro de configuração"
    assert "serviceaccount/ci-runner" in captured.out
    assert "API fora do ar" in captured.err
    assert sleeps == []


def test_remediate_with_api_down_keeps_iteration_failures_and_writes_nothing(
    tmp_path, capsys
):
    sleeps: list[float] = []
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("API fora do ar", request=request)

    client = make_client(handler, sleeps)
    out = tmp_path / "remediated.yaml"
    args = argparse.Namespace(
        paths=[str(LAB)],
        subject="sa:ci-runner",
        namespace="backend",
        max_iterations=2,
        out=str(out),
    )

    code = remediate_command(args, client=client)

    captured = capsys.readouterr()
    assert code == 1, "sem convergência comprovada, exit 1 (nunca 0 fabricado)"
    assert calls == 2, "a falha da iteração 1 não impede a iteração 2"
    assert sleeps == []
    assert "iteração 1 falhou" in captured.out
    assert "iteração 2 falhou" in captured.out
    assert "API fora do ar" in captured.out
    assert "nenhuma proposta YAML utilizável" in captured.out
    assert "não convergiu em 2 iterações" in captured.out
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists(), (
        "sem proposta do LLM não há último estado para gravar"
    )
