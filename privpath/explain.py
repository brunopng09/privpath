"""Explicação de um caminho de escalada por LLM, validada por código.

O LLM não decide nada: ele escreve uma explicação em prosa e o código confere se
cada frase cita um passo existente do caminho no formato ``[passo N]``. Frases
sem âncora (ou com uma âncora fora do intervalo) são explicitamente descartadas
na saída.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass

from .engine import EscalationPath, analyze
from .llm import LLMClient, LLMConfig, LLMConfigError, LLMError
from .model import GROUP, SERVICE_ACCOUNT, USER, Subject
from .parser import load
from .report import format_path

SUBJECT_ALIASES = {
    "user": USER,
    "u": USER,
    "group": GROUP,
    "g": GROUP,
    "sa": SERVICE_ACCOUNT,
    "serviceaccount": SERVICE_ACCOUNT,
    "service-account": SERVICE_ACCOUNT,
}

ANCHOR_RE = re.compile(r"\[passo\s*(\d+)\]", re.IGNORECASE)
BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
SENTENCE_BOUNDARY_RE = re.compile(r"(?<=[.!?])\s+")

DISCARDED_PREFIX = "[SEM ÂNCORA — DESCARTADA]"


class ExplanationUnavailable(LLMError):
    """LLM configurado, mas a chamada falhou: guarda o caminho já encontrado.

    O caminho é determinístico e foi descoberto antes do LLM; uma falha de API
    não deve escondê-lo do usuário. `explain_command` usa ``path`` para imprimir
    o caminho e sair com código 3 (distinto de configuração ausente, código 2).
    """

    def __init__(self, message: str, path: EscalationPath) -> None:
        super().__init__(message)
        self.path = path


@dataclass(frozen=True)
class Sentence:
    """Uma frase da resposta e o resultado da validação das suas âncoras."""

    text: str
    refs: tuple[int, ...]
    valid: bool
    reason: str = ""


@dataclass(frozen=True)
class ExplanationValidation:
    """Todas as frases da resposta, com a métrica de groundedness."""

    sentences: tuple[Sentence, ...]
    step_count: int

    @property
    def valid_sentences(self) -> tuple[Sentence, ...]:
        """Somente as frases que passaram na validação estrutural."""
        return tuple(sentence for sentence in self.sentences if sentence.valid)

    @property
    def total(self) -> int:
        return len(self.sentences)

    @property
    def valid_count(self) -> int:
        return sum(1 for sentence in self.sentences if sentence.valid)

    @property
    def invalid_count(self) -> int:
        return self.total - self.valid_count

    @property
    def groundedness(self) -> float:
        """Fração de frases ancoradas em passos existentes (0.0 se não há frases)."""
        if self.total == 0:
            return 0.0
        return self.valid_count / self.total


def parse_subject(raw: str, namespace: str | None) -> Subject:
    """Aceita "user:alice", "group:devs", "sa:api-sa" e "api-sa" (com -n)."""
    if ":" in raw:
        prefix, _, name = raw.partition(":")
        kind = SUBJECT_ALIASES.get(prefix.lower())
        if kind is None:
            raise ValueError(f"sujeito inválido: {raw!r}. Use user:, group: ou sa:")
    else:
        kind, name = SERVICE_ACCOUNT, raw
    if not name:
        raise ValueError(f"sujeito inválido: {raw!r}")
    if kind == SERVICE_ACCOUNT and not namespace:
        raise ValueError("ServiceAccount exige -n <namespace>")
    return Subject(
        kind=kind,
        name=name,
        namespace=namespace if kind == SERVICE_ACCOUNT else None,
    )


def split_sentences(text: str) -> list[str]:
    """Fatia a resposta em frases: quebras de linha e pontuação final.

    Prefixos de lista (``-``, ``*``, ``1.``) são removidos para não virarem
    frases próprias. Fragmentos sem nenhum caractere alfanumérico são ignorados.
    """
    sentences: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        line = BULLET_PREFIX_RE.sub("", line)
        if not line:
            continue
        for piece in SENTENCE_BOUNDARY_RE.split(line):
            piece = piece.strip()
            if piece and any(char.isalnum() for char in piece):
                sentences.append(piece)
    return sentences


def validate_explanation(text: str, step_count: int) -> ExplanationValidation:
    """Valida cada frase contra os passos existentes (1..step_count).

    Uma frase só é válida se tiver ao menos uma referência ``[passo N]`` e se
    TODAS as referências estiverem no intervalo. Qualquer referência inválida
    invalida a frase inteira.
    """
    sentences: list[Sentence] = []
    for raw in split_sentences(text):
        refs = tuple(int(number) for number in ANCHOR_RE.findall(raw))
        if not refs:
            sentences.append(
                Sentence(raw, (), False, "sem referência [passo N]")
            )
            continue
        out_of_range = [number for number in refs if not 1 <= number <= step_count]
        if out_of_range:
            labels = ", ".join(f"[passo {number}]" for number in out_of_range)
            sentences.append(
                Sentence(raw, refs, False, f"referência fora do intervalo: {labels}")
            )
            continue
        sentences.append(Sentence(raw, refs, True))
    return ExplanationValidation(tuple(sentences), step_count)


def format_validation(validation: ExplanationValidation) -> str:
    """Texto de saída com as frases válidas e as descartadas explicitamente."""
    lines = ["Explicação ancorada por passo:"]
    if not validation.sentences:
        lines.append("  (o LLM não devolveu nenhuma frase)")
    for sentence in validation.sentences:
        if sentence.valid:
            lines.append(f"  [OK] {sentence.text}")
        else:
            lines.append(f"  {DISCARDED_PREFIX} {sentence.text}")
            lines.append(f"       motivo: {sentence.reason}")
    lines.append("")
    lines.append(f"frases      : {validation.total}")
    lines.append(f"válidas     : {validation.valid_count}")
    lines.append(f"groundedness: {validation.groundedness:.3f}")
    return "\n".join(lines)


def build_system_prompt(step_count: int) -> str:
    """Papel do LLM: explicar, em português, ancorando cada frase num passo."""
    return (
        "Você é um analista de RBAC de Kubernetes. Explique para um engenheiro "
        "de plataforma, em português e de forma objetiva, o caminho de escalada "
        "de privilégio fornecido.\n"
        "Regras obrigatórias:\n"
        "- Use APENAS os dados do caminho fornecidos. Não use conhecimento "
        "externo ao contexto e não invente permissões, recursos, nomes ou fatos "
        "além dos listados.\n"
        "- Cada frase deve citar o número do passo que a sustenta, no formato "
        f"[passo N], com N entre 1 e {step_count}.\n"
        "- Se uma conclusão depender de mais de um passo, cite todos os passos "
        "relevantes na mesma frase, por exemplo [passo 1] e [passo 2].\n"
        "- Se um fato não puder ser sustentado por um passo listado, não o "
        "afirme.\n"
        "- Não escreva título, lista, saudação ou conclusão; produza apenas a "
        "explicação em prosa."
    )


def build_user_prompt(path: EscalationPath) -> str:
    """Dados do caminho como fonte única de verdade para o LLM."""
    lines = [
        "DADOS DO CAMINHO (fonte única de verdade):",
        f"Sujeito inicial: {path.start} ({path.start.key})",
        f"Crown jewel: {path.crown.label} ({path.crown.key})",
        f"Detalhe do crown jewel: {path.crown.detail}",
        f"Profundidade: {path.depth} passo(s)",
        "",
        "Passos:",
    ]
    for index, step in enumerate(path.steps, start=1):
        lines.append(f"[passo {index}] primitive: {step.primitive}")
        lines.append(f"  title: {step.title}")
        lines.append(f"  detail: {step.detail}")
        lines.append(f"  evidence: {step.evidence}")
    return "\n".join(lines)


def anchored_sentences(
    validation: ExplanationValidation,
) -> list[tuple[str, list[int]]]:
    """Frases válidas e os passos que cada uma cita (números 1-based)."""
    return [
        (sentence.text, list(sentence.refs))
        for sentence in validation.valid_sentences
    ]


@dataclass(frozen=True)
class ExplanationRun:
    """Resultado do pipeline de explicação, antes de qualquer formatação."""

    subject: Subject
    path: EscalationPath | None
    validation: ExplanationValidation | None = None


def run_explanation(
    args: argparse.Namespace,
    client: LLMClient | None = None,
) -> ExplanationRun:
    """Roda o pipeline do `explain`: carregar, resolver, analisar, explicar, validar.

    Devolve ``path=None`` quando não há caminho de escalada. Erros de uso
    (``ValueError``) e de configuração/transporte do LLM (``LLMError``) sobem
    para o chamador decidir como reportar — é o que permite ao juiz Jev
    reaproveitar exatamente o mesmo pipeline.
    """
    catalog = load(args.paths)
    subject = parse_subject(args.subject, getattr(args, "namespace", None))

    paths = analyze(catalog, subject)
    if not paths:
        return ExplanationRun(subject=subject, path=None)

    path = min(paths, key=lambda candidate: (candidate.depth, candidate.crown.key))

    if client is None:
        client = LLMClient(LLMConfig.from_env())

    try:
        answer = client.chat(
            system=build_system_prompt(path.depth),
            user=build_user_prompt(path),
        )
    except LLMConfigError:
        raise
    except LLMError as exc:
        # O caminho já é conhecido e não depende do LLM: preserva-o para que o
        # comando possa mostrá-lo mesmo quando a API está fora.
        raise ExplanationUnavailable(str(exc), path) from exc
    validation = validate_explanation(answer, path.depth)
    return ExplanationRun(subject=subject, path=path, validation=validation)


def explain_command(
    args: argparse.Namespace,
    client: LLMClient | None = None,
) -> int:
    """Executa `privpath explain`. `client` injetável existe para testes."""
    try:
        run = run_explanation(args, client)
    except ExplanationUnavailable as exc:
        # Degradação honesta: o caminho é do motor e continua válido; a
        # explicação é que não pôde ser produzida. Exit 3 separa "API fora"
        # de "LLM não configurado" (exit 2) e de "nenhum caminho" (exit 0).
        print(format_path(exc.path))
        print()
        print(f"erro: explicação indisponível: {exc}", file=sys.stderr)
        return 3
    except (ValueError, LLMError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    if run.path is None or run.validation is None:
        print(f"nenhum caminho de escalada encontrado para {run.subject}.")
        return 0

    print(format_path(run.path))
    print()
    print(format_validation(run.validation))
    return 0
