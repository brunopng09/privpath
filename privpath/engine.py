"""Busca de caminhos de escalada.

Duas visões da mesma busca:

* ``analyze`` (compatível) devolve uma lista de ``EscalationPath``.
* ``analyze_result`` devolve um ``AnalysisResult`` com os caminhos **e** os
  metadados de completude da busca (se algum limite impediu explorar o grafo).

Semântica dos limites:

* ``max_depth`` — número máximo de saltos num caminho. Sujeitos que chegariam
  ao limite são descartados; se a expansão deles ainda poderia produzir uma
  crown ou uma identidade não explorada, a busca é marcada como incompleta.
* ``max_paths`` — número máximo de caminhos devolvidos. Ao encontrar mais
  resultados do que cabem, a busca para e é marcada como incompleta.
* ``max_expansions`` — número máximo de expansões efetivamente executadas.
  Sondagens de profundidade também contam: se não houver orçamento para
  decidir se o sujeito no limite tinha expansão potencial, a busca é marcada
  como incompleta por ``max_expansions``.

Em modo normal (``all_paths=False``) mantém-se o comportamento histórico de um
caminho por crown e uma expansão por identidade (o primeiro caminho BFS). Em
``all_paths=True`` a mesma crown e a mesma identidade podem ser alcançadas por
rotas distintas; ciclos são evitados por rota (nunca se repete uma identidade
dentro do mesmo caminho).

Os motivos de truncamento são códigos estáveis (ver ``TRUNCATION_*``) e não
prosa: a CLI/consumidores traduzem para a mensagem que fizer sentido.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .catalog import Catalog
from .model import Subject
from .primitives import Crown, Step, expand

TRUNCATION_MAX_DEPTH = "max_depth"
TRUNCATION_MAX_PATHS = "max_paths"
TRUNCATION_MAX_EXPANSIONS = "max_expansions"

# Ordem determinística dos motivos em ``truncation_reasons``.
TRUNCATION_REASON_ORDER = (
    TRUNCATION_MAX_DEPTH,
    TRUNCATION_MAX_PATHS,
    TRUNCATION_MAX_EXPANSIONS,
)


@dataclass(frozen=True)
class EscalationPath:
    start: Subject
    steps: tuple[Step, ...]
    crown: Crown

    @property
    def depth(self) -> int:
        return len(self.steps)


@dataclass(frozen=True)
class AnalysisResult:
    """Resultado da análise, inclusive quando a busca não foi exaustiva.

    ``complete=True`` significa que a fila de busca esvaziou e nenhum limite
    descartou exploração pendente. ``truncation_reasons`` usa os códigos
    ``TRUNCATION_*`` na ordem de ``TRUNCATION_REASON_ORDER``.
    """

    paths: list[EscalationPath]
    complete: bool = True
    truncation_reasons: tuple[str, ...] = ()

    @property
    def truncated(self) -> bool:
        return not self.complete


@dataclass(frozen=True)
class _Node:
    """Um nó da fila: sujeito, caminho até ele e identidades da rota."""

    subject: Subject
    steps: tuple[Step, ...]
    route: frozenset[str]


def _validate_limits(max_depth: int, max_paths: int, max_expansions: int) -> None:
    if max_depth < 0:
        raise ValueError("max_depth deve ser >= 0")
    if max_paths < 0:
        raise ValueError("max_paths deve ser >= 0")
    if max_expansions < 0:
        raise ValueError("max_expansions deve ser >= 0")


def _ordered_reasons(reasons: set[str]) -> tuple[str, ...]:
    known = tuple(reason for reason in TRUNCATION_REASON_ORDER if reason in reasons)
    # Preserva motivos futuros/desconhecidos de forma determinística, ao final.
    return known + tuple(sorted(reasons - set(TRUNCATION_REASON_ORDER)))


def _result(paths: list[EscalationPath], reasons: set[str]) -> AnalysisResult:
    ordered = _ordered_reasons(reasons)
    return AnalysisResult(
        paths=paths,
        complete=not ordered,
        truncation_reasons=ordered,
    )


def _depth_limit_has_potential(
    catalog: Catalog,
    subject: Subject,
    *,
    all_paths: bool,
    found_crowns: set[str],
    visited: set[str],
    route: frozenset[str],
) -> bool:
    """Há algo ainda não explorado além do limite de profundidade?

    A expansão no limite não entra nos resultados, mas revela se o sujeito
    ainda poderia produzir uma crown ou uma identidade nova. Isso evita
    declarar a busca completa quando o limite de profundidade descartou
    exploração real, e evita falso truncamento quando o sujeito é um beco sem
    saída.
    """
    expansion = expand(catalog, subject)
    if all_paths:
        if expansion.crown_candidates():
            return True
        return any(
            key not in route for key, _, _ in expansion.identity_candidates()
        )
    if any(key not in found_crowns for key in expansion.crowns):
        return True
    return any(key not in visited for key in expansion.identities)


def analyze_result(
    catalog: Catalog,
    start: Subject,
    max_depth: int = 6,
    max_paths: int = 5,
    max_expansions: int = 500,
    all_paths: bool = False,
) -> AnalysisResult:
    """BFS com metadados de completude.

    Em ``all_paths=False``: menor caminho primeiro, um caminho por crown e uma
    expansão por identidade (compatível com o comportamento histórico).

    Em ``all_paths=True``: enumera rotas simples alternativas até a mesma crown
    ou identidade. Cada rota carrega seu próprio conjunto de identidades para
    impedir ciclos; ``max_depth``/``max_paths``/``max_expansions`` continuam
    valendo e truncamentos são reportados em ``truncation_reasons``.
    """
    _validate_limits(max_depth, max_paths, max_expansions)

    paths: list[EscalationPath] = []
    reasons: set[str] = set()
    found_crowns: set[str] = set()
    visited: set[str] = {start.key}
    queue: deque[_Node] = deque([_Node(start, (), frozenset({start.key}))])
    expansions = 0

    while queue:
        node = queue.popleft()

        if len(node.steps) >= max_depth:
            # O sujeito está no limite: ele não pode mais ser expandido. A
            # sondagem para saber se há potencial também consome orçamento;
            # sem orçamento, não é possível decidir e o resultado é incompleto.
            if not reasons:
                if expansions >= max_expansions:
                    reasons.add(TRUNCATION_MAX_EXPANSIONS)
                else:
                    expansions += 1
                    if _depth_limit_has_potential(
                        catalog,
                        node.subject,
                        all_paths=all_paths,
                        found_crowns=found_crowns,
                        visited=visited,
                        route=node.route,
                    ):
                        reasons.add(TRUNCATION_MAX_DEPTH)
            continue

        if len(paths) >= max_paths:
            reasons.add(TRUNCATION_MAX_PATHS)
            break
        if expansions >= max_expansions:
            reasons.add(TRUNCATION_MAX_EXPANSIONS)
            break

        expansions += 1
        expansion = expand(catalog, node.subject)

        if all_paths:
            crown_candidates = expansion.crown_candidates()
            identity_candidates = expansion.identity_candidates()
        else:
            crown_candidates = [
                (key, crown, step)
                for key, (crown, step) in expansion.crowns.items()
            ]
            identity_candidates = [
                (key, target, step)
                for key, (target, step) in expansion.identities.items()
            ]

        for key, crown, step in crown_candidates:
            if not all_paths and key in found_crowns:
                continue
            if len(paths) >= max_paths:
                reasons.add(TRUNCATION_MAX_PATHS)
                break
            if not all_paths:
                found_crowns.add(key)
            paths.append(
                EscalationPath(
                    start=start,
                    steps=node.steps + (step,),
                    crown=crown,
                )
            )

        for key, target, step in identity_candidates:
            if all_paths:
                if key in node.route:
                    continue
                next_route = node.route | {key}
            else:
                if key in visited:
                    continue
                visited.add(key)
                next_route = node.route
            queue.append(_Node(target, node.steps + (step,), next_route))

    return _result(paths, reasons)


def analyze(
    catalog: Catalog,
    start: Subject,
    max_depth: int = 6,
    max_paths: int = 5,
    max_expansions: int = 500,
    all_paths: bool = False,
) -> list[EscalationPath]:
    """Wrapper compatível: devolve apenas os caminhos de ``analyze_result``."""
    return analyze_result(
        catalog,
        start,
        max_depth=max_depth,
        max_paths=max_paths,
        max_expansions=max_expansions,
        all_paths=all_paths,
    ).paths


def analyze_all_result(
    catalog: Catalog,
    max_depth: int = 6,
    max_paths: int = 5,
    max_expansions: int = 500,
    all_paths: bool = False,
) -> dict[Subject, AnalysisResult]:
    """Analisa todos os sujeitos do catálogo, preservando metadados.

    Diferentemente de ``analyze_all``, inclui sujeitos sem caminho: um sujeito
    sem resultado ainda pode ter ``complete=False`` (busca truncada), e esse
    metadado é necessário para não concluir "nenhum caminho" cedo demais.
    """
    results: dict[Subject, AnalysisResult] = {}
    for subject in catalog.subjects():
        results[subject] = analyze_result(
            catalog,
            subject,
            max_depth=max_depth,
            max_paths=max_paths,
            max_expansions=max_expansions,
            all_paths=all_paths,
        )
    return results


def analyze_all(
    catalog: Catalog,
    max_depth: int = 6,
    max_paths: int = 5,
    max_expansions: int = 500,
    all_paths: bool = False,
) -> dict[Subject, list[EscalationPath]]:
    """Compatível: só sujeitos com caminho, como antes."""
    results: dict[Subject, list[EscalationPath]] = {}
    for subject, result in analyze_all_result(
        catalog,
        max_depth=max_depth,
        max_paths=max_paths,
        max_expansions=max_expansions,
        all_paths=all_paths,
    ).items():
        if result.paths:
            results[subject] = result.paths
    return results
