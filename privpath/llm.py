"""Cliente mínimo para um LLM compatível com a API OpenAI.

Sem streaming e sem log de credenciais. O cliente faz uma exchange
(`system` + `user`) e devolve o texto da primeira escolha.

Retry existe somente para falhas transitórias do servidor (HTTP 429 e 5xx):
até duas tentativas extras, com backoff exponencial (1s, 4s) e jitter pequeno.
`Retry-After` é respeitado quando presente e razoável (até 30s). Erros de
autenticação/validação (demais 4xx), timeout e falha de transporte não são
repetidos: repetir não os tornaria válidos.

A injeção de `transport` existe para os testes: `httpx.MockTransport` permite
exercitar o cliente inteiro sem rede. `_sleep` é injetável para que o teste do
backoff não espere de verdade.

Limites de contexto/custo: a soma de `system` + `user` é medida em bytes UTF-8
e recusada acima de `MAX_CONTEXT_BYTES` (512 KiB) antes de qualquer transporte;
o payload pede sempre `max_tokens=MAX_OUTPUT_TOKENS` (4096). Não há truncamento
silencioso: acima do teto a chamada falha com `LLMError`.
"""

from __future__ import annotations

import os
import random
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx

DEFAULT_BASE_URL = "https://api.openai.com/v1"
CONFIG_ERROR = "configure PRIVPATH_LLM_API_KEY e PRIVPATH_LLM_MODEL"
REQUEST_TIMEOUT_SECONDS = 120.0
ERROR_BODY_LIMIT = 300

MAX_RETRIES = 2
BACKOFF_SECONDS = (1.0, 4.0)
RETRY_AFTER_LIMIT_SECONDS = 30.0
JITTER_SECONDS = 0.25

# Limites de contexto/custo. O contexto é medido em bytes UTF-8 de system+user;
# acima do teto a chamada é recusada ANTES de qualquer transporte. O teto é
# explícito para que o comando nunca trunque o dump em silêncio. `max_tokens`
# é conservador e explícito no payload: a resposta é um dump YAML, não prosa
# longa, e o custo máximo precisa ser previsível.
MAX_CONTEXT_BYTES = 512 * 1024
MAX_OUTPUT_TOKENS = 4096


class LLMError(RuntimeError):
    """Falha de configuração, transporte ou protocolo ao falar com o LLM."""


class LLMConfigError(LLMError):
    """Configuração ausente: repetir a chamada nunca resolveria."""


@dataclass
class LLMConfig:
    """Configuração do endpoint, lida do ambiente por `from_env`."""

    base_url: str
    api_key: str
    model: str

    @classmethod
    def from_env(cls) -> "LLMConfig":
        base_url = os.environ.get("PRIVPATH_LLM_BASE_URL", "").strip() or DEFAULT_BASE_URL
        return cls(
            base_url=base_url,
            api_key=os.environ.get("PRIVPATH_LLM_API_KEY", "").strip(),
            model=os.environ.get("PRIVPATH_LLM_MODEL", "").strip(),
        )


class LLMClient:
    """Exchange no formato `POST {base_url}/chat/completions`, com retry 429/5xx."""

    def __init__(
        self,
        config: LLMConfig,
        transport: httpx.BaseTransport | None = None,
        *,
        _sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._transport = transport
        self._sleep = _sleep

    def chat(self, system: str, user: str) -> str:
        if not self.config.api_key or not self.config.model:
            raise LLMConfigError(CONFIG_ERROR)

        context_bytes = len(system.encode("utf-8")) + len(user.encode("utf-8"))
        if context_bytes > MAX_CONTEXT_BYTES:
            raise LLMError(
                "contexto do LLM excede o limite de "
                f"{MAX_CONTEXT_BYTES} bytes UTF-8 (system+user={context_bytes}); "
                "reduza o dump/evidências. Nada foi enviado ao transporte."
            )

        url = f"{self.config.base_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "max_tokens": MAX_OUTPUT_TOKENS,
        }
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

        response: httpx.Response | None = None
        for attempt in range(MAX_RETRIES + 1):
            response = self._post(url, headers, payload)
            if (
                not _is_retryable(response.status_code)
                or attempt >= MAX_RETRIES
            ):
                break
            self._sleep(_retry_delay(response, attempt))

        assert response is not None  # o loop roda ao menos uma vez
        if not 200 <= response.status_code < 300:
            snippet = response.text[:ERROR_BODY_LIMIT]
            raise LLMError(f"LLM respondeu HTTP {response.status_code}: {snippet}")

        try:
            data = response.json()
        except ValueError as exc:
            raise LLMError("resposta do LLM não é JSON válido") from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise LLMError("resposta do LLM sem 'choices'")
        try:
            content = choices[0]["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise LLMError("resposta do LLM sem choices[0].message.content") from exc
        if not isinstance(content, str):
            raise LLMError("conteúdo do LLM não é texto")
        return content

    def _post(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, object],
    ) -> httpx.Response:
        """Uma tentativa HTTP. Falha de rede/timeout nunca é repetida."""
        try:
            with httpx.Client(
                transport=self._transport,
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as client:
                return client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise LLMError(f"timeout ao chamar o LLM em {url}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"falha de transporte ao chamar o LLM: {exc}") from exc


def _is_retryable(status_code: int) -> bool:
    """Somente 429 (rate limit) e 5xx (servidor) são transitórios."""
    return status_code == 429 or 500 <= status_code <= 599


def _retry_after_seconds(response: httpx.Response) -> float | None:
    """`Retry-After` em segundos, se presente e dentro do limite aceitável."""
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        seconds = float(raw.strip())
    except (TypeError, ValueError):
        return None
    if not 0.0 <= seconds <= RETRY_AFTER_LIMIT_SECONDS:
        return None
    return seconds


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    """Respeita `Retry-After`; senão usa 1s/4s com jitter pequeno."""
    retry_after = _retry_after_seconds(response)
    if retry_after is not None:
        return retry_after
    base = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
    return base + random.uniform(0.0, JITTER_SECONDS)
