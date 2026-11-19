"""Cliente mínimo para um LLM compatível com a API OpenAI.

Sem retries, sem streaming e sem log de credenciais. O cliente faz uma única
exchange (`system` + `user`) e devolve o texto da primeira escolha.

A injeção de `transport` existe para os testes: `httpx.MockTransport` permite
exercitar o cliente inteiro sem rede.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import httpx

DEFAULT_BASE_URL = "https://api.openai.com/v1"
CONFIG_ERROR = "configure PRIVPATH_LLM_API_KEY e PRIVPATH_LLM_MODEL"
REQUEST_TIMEOUT_SECONDS = 120.0
ERROR_BODY_LIMIT = 300


class LLMError(RuntimeError):
    """Falha de configuração, transporte ou protocolo ao falar com o LLM."""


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
    """Uma exchange por chamada, no formato `POST {base_url}/chat/completions`."""

    def __init__(
        self,
        config: LLMConfig,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport

    def chat(self, system: str, user: str) -> str:
        if not self.config.api_key or not self.config.model:
            raise LLMError(CONFIG_ERROR)

        url = f"{self.config.base_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
        }
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

        try:
            with httpx.Client(
                transport=self._transport,
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as client:
                response = client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise LLMError(f"timeout ao chamar o LLM em {url}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"falha de transporte ao chamar o LLM: {exc}") from exc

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
