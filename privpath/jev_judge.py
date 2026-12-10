"""Juiz semântico Jev: confere se cada frase decorre do passo que ela cita.

O Jev (modelo de decisão da TypeSafe AI) não escreve texto e não decide nada:
ele responde perguntas sim/não com uma probabilidade calibrada. Aqui cada
frase que já passou na validação ESTRUTURAL de ``explain.py`` vira uma
pergunta Noul; o veredito é apenas semântico (a frase decorre do passo citado
ou não). Quem decide o caminho e a remediação continua sendo o motor
determinístico.

Camadas:

1. âncora ``[passo N]`` — validação estrutural, feita por código;
2. ``noul`` — julgamento semântico, feito pelo Jev;
3. motor de análise — decisão de segurança, sempre determinística.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, Sequence

from typesafe_sdk import Noul, NoulCriteria, TypeSafeClient, TypeSafeError

from .explain import (
    ExplanationValidation,
    anchored_sentences,
    format_validation,
    incomplete_notice,
    run_explanation,
    truncation_text,
)
from .llm import CONFIG_ERROR as LLM_CONFIG_ERROR
from .llm import LLMClient, LLMConfig, LLMError
from .primitives import Step
from .report import conditional_reason, format_path

if TYPE_CHECKING:  # pragma: no cover - apenas para anotação
    from httpx2 import BaseTransport

TYPESAFE_API_KEY_ENV = "TYPESAFE_API_KEY"

JEV_CONFIG_ERROR = f"configure {TYPESAFE_API_KEY_ENV} (juiz semântico Jev — recurso opcional)"
LLM_PREREQUISITE_ERROR = (
    f"{LLM_CONFIG_ERROR} (a explicação é pré-requisito do juiz — recurso opcional)"
)

DEFAULT_YES = 0.7
DEFAULT_NO = 0.3

# Uma pergunta por frase. O texto segue a arquitetura fixada para o juiz.
JEV_QUESTION = (
    "A frase é verdadeira de acordo exclusivamente com o passo citado abaixo?"
)
JEV_TRUE = "A afirmação da frase decorre do conteúdo do passo citado"
JEV_FALSE = "A frase afirma algo que não está no passo citado ou o contradiz"
JEV_CONDITIONAL_RULE = (
    "Se o passo citado tem conditional_reason preenchido, o efeito é "
    "condicional: uma frase que o trate como fato garantido, sem a condição, "
    "não é apoiada pelo passo."
)

ACCEPTED = "ACEITA"
REJECTED = "REJEITA"
INCONCLUSIVE = "INCONCLUSIVO"


class JevError(RuntimeError):
    """Falha de protocolo ao falar com o Jev ou ao montar as perguntas."""


class JudgeClient(Protocol):
    """Interface mínima de ``TypeSafeClient`` usada pelo juiz (injetável)."""

    def system_one(  # pragma: no cover - protocolo
        self,
        *,
        state: object,
        questions: dict[str, Noul],
        **kwargs: object,
    ) -> object:
        ...


@dataclass(frozen=True)
class JevConfig:
    """Configuração do juiz: a chave vem de ``TYPESAFE_API_KEY``."""

    api_key: str

    @classmethod
    def from_env(cls) -> "JevConfig":
        return cls(api_key=os.environ.get(TYPESAFE_API_KEY_ENV, "").strip())

    @property
    def configured(self) -> bool:
        return bool(self.api_key)


@dataclass(frozen=True)
class SentenceScore:
    """O ``noul`` bruto de uma frase, antes da interpretação por limiar."""

    text: str
    refs: tuple[int, ...]
    noul: float


@dataclass(frozen=True)
class SentenceJudgment:
    """Uma frase com o ``noul`` e o veredito já interpretado."""

    text: str
    refs: tuple[int, ...]
    noul: float
    verdict: str


@dataclass(frozen=True)
class JudgeMetrics:
    """Contagens do julgamento semântico."""

    total: int
    anchored: int
    accepted: int
    rejected: int
    inconclusive: int

    @property
    def semantic_groundedness(self) -> float:
        """Aceitas / frases com âncora (0.0 se não há frases ancoradas)."""
        if self.anchored == 0:
            return 0.0
        return self.accepted / self.anchored


def build_judge_client(
    config: JevConfig,
    transport: "BaseTransport | None" = None,
) -> TypeSafeClient:
    """Cliente padrão do Jev.

    ``transport`` é injetável para os testes rodarem sem rede (assim como em
    ``privpath.llm.LLMClient``). ``compression=False`` mantém o corpo JSON
    determinístico no fio, independentemente do suporte opcional a zstd.
    """
    return TypeSafeClient(
        api_key=config.api_key,
        transport=transport,
        compression=False,
    )


def build_state(steps: Sequence[Step]) -> dict[str, object]:
    """O estado estruturado compartilhado pela chamada: todos os passos.

    A API recebe UM state por chamada e as perguntas em paralelo; por isso o
    state traz o caminho inteiro, numerado, e cada pergunta declara em
    ``passos_citados`` quais passos ela pode usar como fundamento.
    """
    return {
        "passos": [
            {
                "passo": index,
                "primitive": step.primitive,
                "title": step.title,
                "detail": step.detail,
                "evidence": step.evidence,
                "conditional_reason": conditional_reason(step),
            }
            for index, step in enumerate(steps, start=1)
        ]
    }


def build_questions(
    sentences: Sequence[tuple[str, Sequence[int]]],
    step_count: int,
) -> dict[str, Noul]:
    """Uma pergunta Noul por frase válida, com ids ``q0``, ``q1``, ..."""
    questions: dict[str, Noul] = {}
    for index, (text, refs) in enumerate(sentences):
        cited = [int(ref) for ref in refs]
        if not cited:
            raise JevError(
                "frase sem âncora não deve ser julgada: a validação estrutural "
                "deveria tê-la descartado"
            )
        for ref in cited:
            if not 1 <= ref <= step_count:
                raise JevError(
                    f"frase cita [passo {ref}], mas o caminho tem "
                    f"{step_count} passo(s)"
                )
        instructions = {
            "frase": text,
            "passos_citados": cited,
            "pergunta": JEV_QUESTION,
            "regra_condicional": JEV_CONDITIONAL_RULE,
        }
        questions[f"q{index}"] = Noul(
            instructions=instructions,
            criteria=NoulCriteria(true=JEV_TRUE, false=JEV_FALSE),
        )
    return questions


def judge_phrases(
    sentences: Sequence[tuple[str, Sequence[int]]],
    steps: Sequence[Step],
    client: JudgeClient,
) -> list[SentenceScore]:
    """Julga todas as frases em UMA chamada ``system_one`` (perguntas em paralelo).

    Frases vazias devolvem lista vazia sem tocar no cliente. Qualquer falha de
    protocolo vira ``JevError``; o chamador traduz em exit code.
    """
    if not sentences:
        return []

    questions = build_questions(sentences, len(steps))
    state = build_state(steps)
    try:
        response = client.system_one(state=state, questions=questions)
    except TypeSafeError as exc:
        raise JevError(f"falha ao consultar o Jev: {exc}") from exc

    answers = getattr(response, "answers", None)
    if not isinstance(answers, dict):
        raise JevError("resposta do Jev sem o mapa 'answers'")

    scores: list[SentenceScore] = []
    for index, (text, refs) in enumerate(sentences):
        question_id = f"q{index}"
        if question_id not in answers:
            raise JevError(f"resposta do Jev sem answers[{question_id!r}]")
        answer = answers[question_id]
        noul = getattr(answer, "noul", None)
        if isinstance(noul, bool) or not isinstance(noul, (int, float)):
            raise JevError(
                f"resposta do Jev sem noul numérico para a pergunta {question_id}"
            )
        value = float(noul)
        if not 0.0 <= value <= 1.0:
            raise JevError(
                f"noul fora do intervalo [0, 1] para {question_id}: {value}"
            )
        scores.append(
            SentenceScore(
                text=text,
                refs=tuple(int(ref) for ref in refs),
                noul=value,
            )
        )
    return scores


def classify(noul: float, yes: float = DEFAULT_YES, no: float = DEFAULT_NO) -> str:
    """Interpreta o noul: sim forte, não forte ou zona de revisão humana."""
    if noul >= yes:
        return ACCEPTED
    if noul <= no:
        return REJECTED
    return INCONCLUSIVE


def build_judgments(
    scores: Sequence[SentenceScore],
    yes: float = DEFAULT_YES,
    no: float = DEFAULT_NO,
) -> list[SentenceJudgment]:
    return [
        SentenceJudgment(
            text=score.text,
            refs=score.refs,
            noul=score.noul,
            verdict=classify(score.noul, yes=yes, no=no),
        )
        for score in scores
    ]


def build_metrics(
    validation: ExplanationValidation,
    judgments: Sequence[SentenceJudgment],
) -> JudgeMetrics:
    accepted = sum(1 for item in judgments if item.verdict == ACCEPTED)
    rejected = sum(1 for item in judgments if item.verdict == REJECTED)
    inconclusive = sum(1 for item in judgments if item.verdict == INCONCLUSIVE)
    return JudgeMetrics(
        total=validation.total,
        anchored=validation.valid_count,
        accepted=accepted,
        rejected=rejected,
        inconclusive=inconclusive,
    )


def format_judgments(
    judgments: Sequence[SentenceJudgment],
    metrics: JudgeMetrics,
    yes: float = DEFAULT_YES,
    no: float = DEFAULT_NO,
) -> str:
    """Saída do juiz: veredito por frase + métricas das três camadas."""
    lines = [
        "Juiz semântico (Jev): cada frase válida julgada contra o passo que cita",
        "",
    ]
    if not judgments:
        lines.append("  (nenhuma frase válida para julgar)")
    for index, judgment in enumerate(judgments, start=1):
        anchors = ", ".join(f"[passo {ref}]" for ref in judgment.refs)
        lines.append(f"  frase {index} — âncora {anchors}")
        lines.append(f"    texto   : {judgment.text}")
        lines.append(f"    noul    : {judgment.noul:.3f}")
        lines.append(f"    veredito: {judgment.verdict}")
    lines.extend(
        [
            "",
            f"frases totais        : {metrics.total}",
            f"com âncora (válidas) : {metrics.anchored}",
            f"aceitas              : {metrics.accepted}",
            f"rejeitadas           : {metrics.rejected}",
            f"inconclusivas        : {metrics.inconclusive}",
            f"semantic_groundedness: {metrics.semantic_groundedness:.3f}",
            (
                f"limiares             : aceita >= {yes:.3f} | "
                f"rejeita <= {no:.3f} | entre = inconclusivo"
            ),
            "",
            "âncora [passo N] = validação ESTRUTURAL (código); "
            "noul = julgamento SEMÂNTICO (Jev).",
            "O Jev nunca decide caminho nem remediação: a decisão de segurança "
            "é do motor determinístico.",
        ]
    )
    return "\n".join(lines)


def judge_command(
    args: argparse.Namespace,
    judge_client: JudgeClient | None = None,
    llm_client: LLMClient | None = None,
) -> int:
    """Executa `privpath judge`: explica, valida âncoras e julga com o Jev.

    ``judge_client`` e ``llm_client`` são injetáveis em teste. Devolve 2 para
    falta de configuração/erro de uso ou de transporte; 0 quando o julgamento
    foi produzido (vereditos são dados, não decidem o exit code).
    """
    yes = float(getattr(args, "yes", DEFAULT_YES))
    no = float(getattr(args, "no", DEFAULT_NO))
    if not 0.0 <= no < yes <= 1.0:
        print("erro: exige 0 <= --no < --yes <= 1", file=sys.stderr)
        return 2

    missing: list[str] = []
    if llm_client is None:
        llm_config = LLMConfig.from_env()
        if not llm_config.api_key or not llm_config.model:
            missing.append(LLM_PREREQUISITE_ERROR)

    jev_config: JevConfig | None = None
    if judge_client is None:
        jev_config = JevConfig.from_env()
        if not jev_config.configured:
            missing.append(JEV_CONFIG_ERROR)

    if missing:
        for message in missing:
            print(f"erro: {message}", file=sys.stderr)
        return 2

    if judge_client is None:
        assert jev_config is not None
        try:
            judge_client = build_judge_client(jev_config)
        except TypeSafeError as exc:
            print(f"erro: falha ao configurar o cliente Jev: {exc}", file=sys.stderr)
            return 2

    try:
        run = run_explanation(args, llm_client)
    except (ValueError, LLMError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    if run.path is None or run.validation is None:
        if run.inconclusive:
            print(
                f"julgamento inconclusivo para {run.subject}: a busca, dentro "
                "dos limites, não encontrou um resultado conclusivo, mas foi "
                f"truncada ({truncation_text(run.truncation_reasons)}). A "
                "ausência de caminhos não está provada; nada foi enviado ao "
                "Jev."
            )
            return 1
        print(f"nenhum caminho de escalada encontrado para {run.subject}.")
        return 0

    sentences = anchored_sentences(run.validation)
    try:
        scores = judge_phrases(sentences, run.path.steps, judge_client)
    except JevError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    judgments = build_judgments(scores, yes=yes, no=no)
    metrics = build_metrics(run.validation, judgments)

    print(format_path(run.path))
    print()
    print(format_validation(run.validation))
    print()
    print(format_judgments(judgments, metrics, yes=yes, no=no))
    if not run.complete:
        print()
        print(incomplete_notice(run.truncation_reasons))
    return 0
