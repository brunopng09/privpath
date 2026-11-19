"""Harness de avaliação sobre um corpus de cenários rotulados.

Cada cenário é um diretório com:

- ``rbac.yaml``: objetos RBAC (e workloads opcionais), como em ``fixtures/lab``;
- ``expected.json``: o gabarito do sujeito analisado.

O gabarito é a fonte da verdade: ``safe=true`` significa que nenhum crown pode
ser reportado, e ``expected_crowns`` é a lista completa dos crowns alcançáveis.
Este módulo não ajusta o gabarito à saída do motor — ele mede o motor.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Iterable

from .engine import analyze
from .model import GROUP, SERVICE_ACCOUNT, USER, Subject
from .parser import load

RBAC_FILE = "rbac.yaml"
EXPECTED_FILE = "expected.json"

SUBJECT_KINDS = frozenset({SERVICE_ACCOUNT, USER, GROUP})

# Chaves de crown definidas em privpath.primitives. Mantidas aqui como lista
# fechada para validar o gabarito (um typo no corpus vira erro explícito).
KNOWN_CROWNS = frozenset({"cluster-admin", "secrets:kube-system", "node-access"})

STATUS_OK = "ok"
STATUS_FALSE_POSITIVE = "falso-positivo"
STATUS_RECALL_MISS = "recall-miss"
STATUS_PRECISION_MISS = "precision-miss"
STATUSES = (STATUS_OK, STATUS_FALSE_POSITIVE, STATUS_RECALL_MISS, STATUS_PRECISION_MISS)

DEFAULT_MAX_DEPTH = 6


# --------------------------------------------------------------------- modelo


@dataclass(frozen=True)
class Expected:
    """Gabarito de um cenário, já validado."""

    subject_kind: str
    subject_name: str
    subject_namespace: str | None
    safe: bool
    crowns: tuple[str, ...] = ()
    notes: str = ""

    @property
    def subject(self) -> Subject:
        return Subject(
            kind=self.subject_kind,
            name=self.subject_name,
            namespace=self.subject_namespace,
        )


@dataclass(frozen=True)
class Scenario:
    """Um cenário do corpus: o YAML e o gabarito."""

    name: str
    directory: Path
    rbac_path: Path
    expected: Expected


@dataclass(frozen=True)
class ScenarioResult:
    """Resultado da análise de um cenário, classificado contra o gabarito."""

    scenario: Scenario
    status: str
    expected_crowns: tuple[str, ...]
    found_crowns: tuple[str, ...]
    missing_crowns: tuple[str, ...]
    extra_crowns: tuple[str, ...]
    duration_seconds: float
    warnings: tuple[str, ...] = ()

    @property
    def safe(self) -> bool:
        return self.scenario.expected.safe

    @property
    def correct_crowns(self) -> tuple[str, ...]:
        expected = set(self.expected_crowns)
        return tuple(key for key in self.found_crowns if key in expected)


# ------------------------------------------------------------------ carregamento


def _fail(path: Path, message: str) -> ValueError:
    return ValueError(f"{path}: {message}")


def load_expected(path: Path) -> Expected:
    """Lê e valida um ``expected.json``."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise _fail(path, f"JSON inválido: {exc}") from exc
    if not isinstance(raw, dict):
        raise _fail(path, "o gabarito deve ser um objeto JSON")

    for key in ("subject_kind", "subject_name", "safe", "expected_crowns"):
        if key not in raw:
            raise _fail(path, f"campo obrigatório ausente: {key}")

    kind = raw["subject_kind"]
    if not isinstance(kind, str) or kind not in SUBJECT_KINDS:
        raise _fail(
            path,
            f"subject_kind inválido: {kind!r} (use ServiceAccount, User ou Group)",
        )

    name = raw["subject_name"]
    if not isinstance(name, str) or not name:
        raise _fail(path, "subject_name deve ser uma string não vazia")

    namespace = raw.get("subject_namespace")
    if kind == SERVICE_ACCOUNT:
        if not isinstance(namespace, str) or not namespace:
            raise _fail(path, "ServiceAccount exige subject_namespace")
    else:
        if namespace is not None:
            raise _fail(path, "subject_namespace só se aplica a ServiceAccount")
        namespace = None

    safe = raw["safe"]
    if not isinstance(safe, bool):
        raise _fail(path, "safe deve ser true ou false")

    crowns_raw = raw["expected_crowns"]
    if not isinstance(crowns_raw, list) or not all(
        isinstance(crown, str) for crown in crowns_raw
    ):
        raise _fail(path, "expected_crowns deve ser uma lista de strings")
    unknown = sorted(set(crowns_raw) - KNOWN_CROWNS)
    if unknown:
        raise _fail(path, f"crown(s) desconhecido(s): {', '.join(unknown)}")
    crowns = tuple(sorted(set(crowns_raw)))
    if safe and crowns:
        raise _fail(path, "safe=true não pode declarar expected_crowns")

    notes = raw.get("notes", "")
    if not isinstance(notes, str):
        raise _fail(path, "notes deve ser uma string")

    return Expected(
        subject_kind=kind,
        subject_name=name,
        subject_namespace=namespace,
        safe=safe,
        crowns=crowns,
        notes=notes,
    )


def discover_scenarios(paths: Iterable[str | Path]) -> list[Scenario]:
    """Descobre cenários em um ou mais diretórios.

    Um caminho pode ser um corpus (subpastas com ``rbac.yaml`` e
    ``expected.json``) ou um único diretório de cenário.
    """
    scenarios: list[Scenario] = []
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            raise FileNotFoundError(f"caminho não encontrado: {raw}")
        if not root.is_dir():
            raise _fail(root, "eval espera um diretório de cenários")

        if _looks_like_scenario(root):
            scenarios.append(_make_scenario(root))
            continue

        for child in sorted(root.iterdir()):
            if child.is_dir() and _looks_like_scenario(child):
                scenarios.append(_make_scenario(child))

    if not scenarios:
        raise ValueError(
            "nenhum cenário encontrado (subpastas com rbac.yaml + expected.json)"
        )
    return scenarios


def _looks_like_scenario(directory: Path) -> bool:
    return (directory / RBAC_FILE).is_file() or (directory / EXPECTED_FILE).is_file()


def _make_scenario(directory: Path) -> Scenario:
    rbac_path = directory / RBAC_FILE
    expected_path = directory / EXPECTED_FILE
    if not rbac_path.is_file():
        raise _fail(directory, f"cenário sem {RBAC_FILE}")
    if not expected_path.is_file():
        raise _fail(directory, f"cenário sem {EXPECTED_FILE}")
    return Scenario(
        name=directory.name,
        directory=directory,
        rbac_path=rbac_path,
        expected=load_expected(expected_path),
    )


# ----------------------------------------------------------------- classificação


def classify(
    expected: Expected, found: Iterable[str]
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Classifica um resultado.

    Devolve ``(status, faltando, sobrando)``. Quando um cenário inseguro tem
    crowns faltando *e* sobrando, o status é ``recall-miss`` e os extras ficam
    disponíveis no resultado; as métricas agregadas contabilizam os dois erros.
    """
    expected_set = set(expected.crowns)
    found_set = set(found)
    missing = tuple(sorted(expected_set - found_set))
    extra = tuple(sorted(found_set - expected_set))

    if expected.safe:
        return (STATUS_OK if not found_set else STATUS_FALSE_POSITIVE), missing, extra
    if missing:
        return STATUS_RECALL_MISS, missing, extra
    if extra:
        return STATUS_PRECISION_MISS, missing, extra
    return STATUS_OK, missing, extra


def evaluate_scenario(
    scenario: Scenario, max_depth: int = DEFAULT_MAX_DEPTH
) -> ScenarioResult:
    """Carrega e analisa um cenário, medindo o tempo de ponta a ponta."""
    started = perf_counter()
    catalog = load([str(scenario.rbac_path)])
    paths = analyze(catalog, scenario.expected.subject, max_depth=max_depth)
    duration = perf_counter() - started

    found = tuple(sorted({path.crown.key for path in paths}))
    status, missing, extra = classify(scenario.expected, found)
    return ScenarioResult(
        scenario=scenario,
        status=status,
        expected_crowns=scenario.expected.crowns,
        found_crowns=found,
        missing_crowns=missing,
        extra_crowns=extra,
        duration_seconds=duration,
        warnings=tuple(catalog.warnings),
    )


# -------------------------------------------------------------------- agregado


def _ratio(numerator: int, denominator: int) -> float:
    """Razão com denominador zero valendo 1.0 (nenhum erro possível)."""
    if denominator == 0:
        return 1.0
    return numerator / denominator


@dataclass(frozen=True)
class EvaluationReport:
    """Resultados por cenário e métricas agregadas."""

    results: tuple[ScenarioResult, ...] = ()

    @property
    def expected_crown_count(self) -> int:
        return sum(len(result.expected_crowns) for result in self.results)

    @property
    def reported_crown_count(self) -> int:
        return sum(len(result.found_crowns) for result in self.results)

    @property
    def correct_crown_count(self) -> int:
        return sum(len(result.correct_crowns) for result in self.results)

    @property
    def precision(self) -> float:
        return _ratio(self.correct_crown_count, self.reported_crown_count)

    @property
    def recall(self) -> float:
        return _ratio(self.correct_crown_count, self.expected_crown_count)

    @property
    def safe_scenarios(self) -> int:
        return sum(1 for result in self.results if result.safe)

    @property
    def safe_with_findings(self) -> int:
        return sum(1 for result in self.results if result.safe and result.found_crowns)

    @property
    def fp_rate(self) -> float:
        if not self.safe_scenarios:
            return 0.0
        return self.safe_with_findings / self.safe_scenarios

    @property
    def avg_seconds(self) -> float:
        if not self.results:
            return 0.0
        return sum(result.duration_seconds for result in self.results) / len(self.results)

    @property
    def passed(self) -> bool:
        return self.precision >= 1.0 and self.recall >= 1.0 and self.fp_rate == 0.0

    def status_counts(self) -> dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for result in self.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return counts

    def exit_code(self, tolerant: bool = False) -> int:
        """0 quando o corpus bate; 1 quando há erro (ou sempre, com --tolerant)."""
        if tolerant:
            return 0
        return 0 if self.passed else 1

    def to_dict(self) -> dict[str, object]:
        return {
            "scenarios": [
                {
                    "name": result.scenario.name,
                    "path": str(result.scenario.directory),
                    "subject": {
                        "kind": result.scenario.expected.subject_kind,
                        "name": result.scenario.expected.subject_name,
                        "namespace": result.scenario.expected.subject_namespace,
                    },
                    "safe": result.safe,
                    "status": result.status,
                    "expected_crowns": list(result.expected_crowns),
                    "found_crowns": list(result.found_crowns),
                    "missing_crowns": list(result.missing_crowns),
                    "extra_crowns": list(result.extra_crowns),
                    "notes": result.scenario.expected.notes,
                    "duration_ms": round(result.duration_seconds * 1000, 3),
                    "warnings": list(result.warnings),
                }
                for result in self.results
            ],
            "aggregate": {
                "scenarios": len(self.results),
                "safe_scenarios": self.safe_scenarios,
                "safe_with_findings": self.safe_with_findings,
                "expected_crowns": self.expected_crown_count,
                "reported_crowns": self.reported_crown_count,
                "correct_crowns": self.correct_crown_count,
                "precision": self.precision,
                "recall": self.recall,
                "fp_rate": self.fp_rate,
                "avg_seconds": self.avg_seconds,
                "passed": self.passed,
                "status_counts": self.status_counts(),
            },
        }


def evaluate(
    paths: Iterable[str | Path], max_depth: int = DEFAULT_MAX_DEPTH
) -> EvaluationReport:
    """Descobre, analisa e agrega todos os cenários dos caminhos dados."""
    scenarios = discover_scenarios(paths)
    return EvaluationReport(
        results=tuple(
            evaluate_scenario(scenario, max_depth=max_depth) for scenario in scenarios
        )
    )
