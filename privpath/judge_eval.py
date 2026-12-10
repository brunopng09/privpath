"""Harness de avaliação do juiz semântico (Jev) sobre frases com gabarito.

A âncora ``[passo N]`` de :mod:`privpath.explain` é um juiz **estrutural**: ela
prova que a frase aponta para um passo existente, não que o conteúdo da frase
esteja contido naquele passo. Este módulo mede a camada **semântica**: cada caso
do corpus traz um passo, uma frase e um gabarito humano (aceita, rejeita ou
inconclusivo); o juiz responde à pergunta Noul e o harness compara o veredito
com o gabarito.

O harness julga as frases diretamente: ele monta o ``state`` e a pergunta Noul
localmente e chama o Jev (ou um fake determinístico, com ``--fake``). Ele não
depende de :mod:`privpath.jev_judge` — a integração do pipeline e a avaliação do
juiz são independentes de propósito.

Uso::

    python -m privpath.judge_eval fixtures\\judge_corpus\\cases.json --fake
    python -m privpath.judge_eval fixtures\\judge_corpus\\cases.json

O modo fake existe para provar o encanamento do harness (e roda em CI sem rede):
o score é derivado do próprio gabarito, então a agreement tem de ser 1.000.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .primitives import Step

DEFAULT_CORPUS = Path("fixtures") / "judge_corpus" / "cases.json"
# Caminho de fallback quando o comando é executado fora da raiz do repositório.
_REPO_CORPUS = Path(__file__).resolve().parent.parent / DEFAULT_CORPUS

GABARITOS = ("aceita", "rejeita", "inconclusivo")
VERDICTOS = GABARITOS
DEFAULT_YES = 0.7
DEFAULT_NO = 0.3

# Montagem da pergunta Noul. Os textos e as formas abaixo são espelhados de
# privpath/jev_judge.py: state com a lista de passos numerados (incluindo a
# condição opcional de cada passo) e instructions com frase + passos_citados +
# pergunta + regra condicional. Ficam locais de propósito, para que o harness de
# avaliação não dependa do módulo de integração; se o pipeline mudar a pergunta,
# atualize estes espelhos junto.
NOUL_QUESTION = "q0"
JEV_QUESTION = "A frase é verdadeira de acordo exclusivamente com o passo citado abaixo?"
JEV_TRUE = "A afirmação da frase decorre do conteúdo do passo citado"
JEV_FALSE = "A frase afirma algo que não está no passo citado ou o contradiz"
JEV_CONDITIONAL_RULE = (
    "Se o passo citado tem conditional_reason preenchido, o efeito é "
    "condicional: uma frase que o trate como fato garantido, sem a condição, "
    "não é apoiada pelo passo."
)

# Scores do fake: derivados do gabarito para que o harness seja verificável
# offline. Não são uma avaliação do Jev — são um teste do encanamento.
FAKE_SCORES = {"aceita": 0.95, "rejeita": 0.05, "inconclusivo": 0.5}

CASE_FIELDS = frozenset({"id", "passo", "frase", "gabarito", "nota"})
STEP_FIELDS = ("primitive", "title", "detail", "evidence")
STEP_OPTIONAL_FIELDS = ("conditional_reason",)
CONFIG_ERROR = "configure TYPESAFE_API_KEY ou use --fake"


# --------------------------------------------------------------------- modelo


@dataclass(frozen=True)
class JudgeCase:
    """Um caso do corpus: o passo citado, a frase julgada e o gabarito."""

    id: str
    step: Step
    sentence: str
    expected: str
    note: str = ""


@dataclass(frozen=True)
class JudgeOutcome:
    """Resposta do juiz para um caso (score 0..1 e custo, quando reportado)."""

    score: float
    input_tokens: int = 0
    output_tokens: int = 0


class JudgeError(RuntimeError):
    """Falha de configuração ou de protocolo ao falar com o juiz real."""


class Judge(Protocol):
    """Contrato mínimo de um juiz: um score Noul por caso."""

    mode: str

    def judge(self, case: JudgeCase) -> JudgeOutcome: ...


# ---------------------------------------------------------------- carregamento


def _fail(path: Path, message: str) -> ValueError:
    return ValueError(f"{path}: {message}")


def _text(container: dict[str, object], key: str, path: Path, label: str) -> str:
    value = container.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _fail(path, f"{label}: campo '{key}' deve ser uma string não vazia")
    return value.strip()


def _parse_step(raw: object, path: Path, label: str) -> Step:
    if not isinstance(raw, dict):
        raise _fail(path, f"{label}: 'passo' deve ser um objeto JSON")
    unknown = sorted(
        set(raw) - set(STEP_FIELDS) - set(STEP_OPTIONAL_FIELDS)
    )
    if unknown:
        raise _fail(path, f"{label}: campo desconhecido em 'passo': {', '.join(unknown)}")
    missing = [field for field in STEP_FIELDS if field not in raw]
    if missing:
        raise _fail(path, f"{label}: campo obrigatório ausente em 'passo': {missing[0]}")
    values = {
        field: _text(raw, field, path, f"{label}.passo") for field in STEP_FIELDS
    }
    conditional = raw.get("conditional_reason")
    if conditional is not None:
        if not isinstance(conditional, str):
            raise _fail(
                path,
                f"{label}.passo: 'conditional_reason' deve ser string ou null",
            )
        conditional = conditional.strip() or None
    return Step(**values, conditional_reason=conditional)


def _parse_case(
    raw: object,
    index: int,
    path: Path,
    seen: set[str],
) -> JudgeCase:
    if not isinstance(raw, dict):
        raise _fail(path, f"caso #{index}: deve ser um objeto JSON")
    raw_id = raw.get("id")
    label = f"caso #{index}"
    if isinstance(raw_id, str) and raw_id.strip():
        label = f"caso #{index} ({raw_id.strip()})"

    unknown = sorted(set(raw) - CASE_FIELDS)
    if unknown:
        raise _fail(path, f"{label}: campo desconhecido: {', '.join(unknown)}")
    missing = [field for field in ("id", "passo", "frase", "gabarito") if field not in raw]
    if missing:
        raise _fail(path, f"{label}: campo obrigatório ausente: {missing[0]}")

    case_id = _text(raw, "id", path, label)
    if case_id in seen:
        raise _fail(path, f"{label}: id duplicado: {case_id}")
    seen.add(case_id)

    step = _parse_step(raw["passo"], path, label)
    sentence = _text(raw, "frase", path, label)
    expected = _text(raw, "gabarito", path, label)
    if expected not in GABARITOS:
        raise _fail(
            path,
            f"{label}: gabarito inválido: {expected!r} "
            f"(use {', '.join(GABARITOS)})",
        )
    note = raw.get("nota", "")
    if not isinstance(note, str):
        raise _fail(path, f"{label}: 'nota' deve ser uma string")
    return JudgeCase(
        id=case_id,
        step=step,
        sentence=sentence,
        expected=expected,
        note=note.strip(),
    )


def load_corpus(path: str | Path) -> tuple[JudgeCase, ...]:
    """Lê e valida um corpus ``cases.json``; erro claro em qualquer desvio."""
    corpus_path = Path(path)
    try:
        raw = json.loads(corpus_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"corpus não encontrado: {corpus_path}") from exc
    except json.JSONDecodeError as exc:
        raise _fail(corpus_path, f"JSON inválido: {exc}") from exc
    if not isinstance(raw, list):
        raise _fail(corpus_path, "o corpus deve ser uma lista JSON de casos")
    if not raw:
        raise _fail(corpus_path, "o corpus está vazio")
    seen: set[str] = set()
    return tuple(
        _parse_case(entry, index, corpus_path, seen)
        for index, entry in enumerate(raw, start=1)
    )


# ----------------------------------------------------------------- montagem


def build_state(step: Step) -> dict[str, object]:
    """Passo em state estruturado — o mesmo formato de ``jev_judge.build_state``.

    O pipeline envia o caminho inteiro; no harness cada caso é um único passo,
    então o state tem exatamente um item, numerado como passo 1.
    """
    return {
        "passos": [
            {
                "passo": 1,
                "primitive": step.primitive,
                "title": step.title,
                "detail": step.detail,
                "evidence": step.evidence,
                "conditional_reason": step.conditional_reason,
            }
        ]
    }


def build_question(case: JudgeCase) -> dict[str, object]:
    """Pergunta Noul no formato de ``jev_judge.build_questions`` (um passo)."""
    return {
        "type": "noul",
        "instructions": {
            "frase": case.sentence,
            "passos_citados": [1],
            "pergunta": JEV_QUESTION,
            "regra_condicional": JEV_CONDITIONAL_RULE,
        },
        "criteria": {"true": JEV_TRUE, "false": JEV_FALSE},
    }


# --------------------------------------------------------------------- juízes


class FakeJudge:
    """Juiz determinístico para testar o harness sem rede.

    O score vem do gabarito — é um teste do encanamento, não uma medida da
    qualidade do Jev. Com os thresholds default, a agreement tem de ser 1.000.
    """

    mode = "fake"

    def judge(self, case: JudgeCase) -> JudgeOutcome:
        return JudgeOutcome(score=FAKE_SCORES[case.expected])


class TypeSafeJudge:
    """Juiz real via ``typesafe-sdk`` (import tardio, transporte do SDK)."""

    mode = "real"

    def __init__(
        self,
        *,
        client: object | None = None,
        api_key: str | None = None,
        model: str | None = None,
    ) -> None:
        self._client = client
        self._api_key = (
            os.environ.get("TYPESAFE_API_KEY", "") if api_key is None else api_key
        ).strip()
        self._model = model
        if self._client is None and not self._api_key:
            raise JudgeError(CONFIG_ERROR)

    def _client_or_create(self) -> object:
        if self._client is not None:
            return self._client
        try:
            from typesafe_sdk import TypeSafeClient
        except ImportError as exc:  # pragma: no cover - ambiente sem o SDK
            raise JudgeError(
                "typesafe-sdk não instalado; instale typesafe-sdk ou use --fake"
            ) from exc
        try:
            self._client = TypeSafeClient(api_key=self._api_key)
        except Exception as exc:
            raise JudgeError(f"falha ao criar o cliente TypeSafe: {exc}") from exc
        return self._client

    def judge(self, case: JudgeCase) -> JudgeOutcome:
        client = self._client_or_create()
        extra = {} if self._model is None else {"model": self._model}
        try:
            response = client.system_one(  # type: ignore[attr-defined]
                state=build_state(case.step),
                questions={NOUL_QUESTION: build_question(case)},
                **extra,
            )
        except JudgeError:
            raise
        except Exception as exc:
            raise JudgeError(f"falha ao consultar o Jev em {case.id}: {exc}") from exc

        answers = getattr(response, "nouls", None)
        if not isinstance(answers, dict) or NOUL_QUESTION not in answers:
            raise JudgeError(
                f"resposta do Jev sem a answer Noul {NOUL_QUESTION!r} em {case.id}"
            )
        try:
            score = float(answers[NOUL_QUESTION].noul)
        except (AttributeError, TypeError, ValueError) as exc:
            raise JudgeError(
                f"resposta do Jev sem noul numérico em {case.id}"
            ) from exc

        usage = getattr(response, "usage", None)
        input_tokens = int(getattr(usage, "input_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "output_tokens", 0) or 0)
        return JudgeOutcome(
            score=score,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )


# ------------------------------------------------------- classificação/métricas


def validate_thresholds(yes: float, no: float) -> None:
    if not (0.0 <= no < yes <= 1.0):
        raise ValueError(
            "thresholds inválidos: exige 0 <= --no < --yes <= 1 "
            f"(recebido --yes {yes} e --no {no})"
        )


def classify(
    score: float,
    yes: float = DEFAULT_YES,
    no: float = DEFAULT_NO,
) -> str:
    """Score Noul -> veredito. Bordas: ``>= yes`` aceita e ``<= no`` rejeita."""
    if not 0.0 <= score <= 1.0:
        raise ValueError(f"score fora de [0, 1]: {score!r}")
    if score >= yes:
        return "aceita"
    if score <= no:
        return "rejeita"
    return "inconclusivo"


def _ratio(numerator: int, denominator: int) -> float:
    """Razão com denominador zero valendo 1.0 (nenhum erro possível)."""
    if denominator == 0:
        return 1.0
    return numerator / denominator


@dataclass(frozen=True)
class CaseResult:
    """Julgamento de um caso, classificado e comparado ao gabarito."""

    case: JudgeCase
    score: float
    verdict: str
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def agreed(self) -> bool:
        return self.verdict == self.case.expected


@dataclass(frozen=True)
class JudgeReport:
    """Resultados por caso e métricas agregadas de agreement."""

    results: tuple[CaseResult, ...] = ()
    yes: float = DEFAULT_YES
    no: float = DEFAULT_NO
    mode: str = "real"

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def correct(self) -> int:
        return sum(1 for result in self.results if result.agreed)

    @property
    def agreement(self) -> float:
        return _ratio(self.correct, self.total)

    @property
    def fake(self) -> bool:
        return self.mode == "fake"

    @property
    def input_tokens(self) -> int:
        return sum(result.input_tokens for result in self.results)

    @property
    def output_tokens(self) -> int:
        return sum(result.output_tokens for result in self.results)

    def agreement_by_class(self) -> dict[str, dict[str, float | int]]:
        stats: dict[str, dict[str, float | int]] = {}
        for label in GABARITOS:
            group = [r for r in self.results if r.case.expected == label]
            correct = sum(1 for r in group if r.agreed)
            stats[label] = {
                "total": len(group),
                "correct": correct,
                "agreement": _ratio(correct, len(group)),
            }
        return stats

    def confusion(self) -> dict[str, dict[str, int]]:
        """Matriz 3x3 gabarito x veredito, sempre com as nove células."""
        matrix = {
            expected: {verdict: 0 for verdict in VERDICTOS} for expected in GABARITOS
        }
        for result in self.results:
            matrix[result.case.expected][result.verdict] += 1
        return matrix

    def failures(self) -> tuple[CaseResult, ...]:
        return tuple(result for result in self.results if not result.agreed)

    def exit_code(self) -> int:
        """Fake é gate (100% exigido); real é reportado, não gateado."""
        if self.fake and self.agreement < 1.0:
            return 1
        return 0

    def format_text(self) -> str:
        lines: list[str] = []
        if self.fake:
            lines.append("MODO FAKE (sem rede)")
        lines.append(f"corpus     : {self.total} casos")
        lines.append(
            f"thresholds : aceita >= {self.yes:.2f} | rejeita <= {self.no:.2f}"
        )
        lines.append(f"agreement  : {self.agreement:.3f} ({self.correct}/{self.total})")
        lines.append("por classe :")
        by_class = self.agreement_by_class()
        for label in GABARITOS:
            stats = by_class[label]
            lines.append(
                f"  {label:<12}: {stats['correct']}/{stats['total']} "
                f"= {stats['agreement']:.3f}"
            )
        lines.append("confusão (gabarito -> veredito):")
        matrix = self.confusion()
        for expected in GABARITOS:
            cells = " | ".join(
                f"{verdict} {matrix[expected][verdict]}" for verdict in VERDICTOS
            )
            lines.append(f"  {expected:<12} -> {cells}")
        failures = self.failures()
        if failures:
            lines.append(f"falhas     : {len(failures)}")
            for result in failures:
                lines.append(
                    f"  - {result.case.id}: gabarito {result.case.expected}, "
                    f"veredito {result.verdict} (score {result.score:.3f})"
                )
        else:
            lines.append("falhas     : nenhuma")
        if self.input_tokens or self.output_tokens:
            lines.append(
                f"tokens     : entrada {self.input_tokens}, saída {self.output_tokens}"
            )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "thresholds": {"yes": self.yes, "no": self.no},
            "cases": [
                {
                    "id": result.case.id,
                    "frase": result.case.sentence,
                    "gabarito": result.case.expected,
                    "veredito": result.verdict,
                    "score": round(result.score, 6),
                    "agreement": result.agreed,
                    "conditional_reason": result.case.step.conditional_reason,
                    "nota": result.case.note,
                }
                for result in self.results
            ],
            "aggregate": {
                "cases": self.total,
                "correct": self.correct,
                "agreement": self.agreement,
                "by_class": self.agreement_by_class(),
                "confusion": self.confusion(),
                "usage": {
                    "input_tokens": self.input_tokens,
                    "output_tokens": self.output_tokens,
                },
                "passed": self.agreement >= 1.0,
                "exit_code": self.exit_code(),
            },
        }


def evaluate(
    cases: tuple[JudgeCase, ...] | list[JudgeCase],
    judge: Judge,
    yes: float = DEFAULT_YES,
    no: float = DEFAULT_NO,
) -> JudgeReport:
    """Julga todos os casos, classifica cada score e agrega as métricas."""
    validate_thresholds(yes, no)
    results: list[CaseResult] = []
    for case in cases:
        outcome = judge.judge(case)
        results.append(
            CaseResult(
                case=case,
                score=outcome.score,
                verdict=classify(outcome.score, yes, no),
                input_tokens=outcome.input_tokens,
                output_tokens=outcome.output_tokens,
            )
        )
    return JudgeReport(
        results=tuple(results),
        yes=yes,
        no=no,
        mode=getattr(judge, "mode", "real"),
    )


# ------------------------------------------------------------------------ CLI


def _default_corpus() -> Path:
    local = Path(DEFAULT_CORPUS)
    if local.is_file():
        return local
    return _REPO_CORPUS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privpath.judge_eval",
        description=(
            "Mede a agreement do juiz semântico (Jev) contra um corpus de frases "
            "com gabarito humano."
        ),
    )
    parser.add_argument(
        "corpus",
        nargs="?",
        default=None,
        help=f"caminho do cases.json (default {DEFAULT_CORPUS})",
    )
    parser.add_argument(
        "--yes",
        type=float,
        default=DEFAULT_YES,
        help=f"score >= --yes vira aceita (default {DEFAULT_YES})",
    )
    parser.add_argument(
        "--no",
        type=float,
        default=DEFAULT_NO,
        help=f"score <= --no vira rejeita (default {DEFAULT_NO})",
    )
    parser.add_argument(
        "--fake",
        action="store_true",
        help="usa um juiz determinístico derivado do gabarito (sem rede/chave)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="imprime o relatório estruturado em JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_thresholds(args.yes, args.no)
        corpus_path = Path(args.corpus) if args.corpus else _default_corpus()
        cases = load_corpus(corpus_path)
        judge: Judge = FakeJudge() if args.fake else TypeSafeJudge()
        report = evaluate(cases, judge, yes=args.yes, no=args.no)
    except (FileNotFoundError, ValueError, JudgeError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    if args.json:
        if report.fake:
            print("MODO FAKE (sem rede)", file=sys.stderr)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.format_text())
    return report.exit_code()


if __name__ == "__main__":  # pragma: no cover - entrypoint de módulo
    raise SystemExit(main())
