"""Interface web mínima do PrivPath (Fase 3).

O dump é carregado e analisado uma única vez na criação da aplicação
(snapshot estático). Não há upload, watch nem banco de dados: a página é um
retrato do que foi passado em ``paths``.

Contrato público:

    create_app(paths: list[str]) -> FastAPI
    run(paths: list[str], host: str, port: int) -> None
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader

from .catalog import Catalog
from .engine import (
    TRUNCATION_MAX_DEPTH,
    TRUNCATION_MAX_EXPANSIONS,
    TRUNCATION_MAX_PATHS,
    TRUNCATION_REASON_ORDER,
    AnalysisResult,
    EscalationPath,
    analyze_result,
)
from .model import Subject
from .parser import load
from .primitives import Crown, Expansion, Step, expand
from .report import conditional_reason

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
CYTOSCAPE_FILE = STATIC_DIR / "cytoscape.min.js"

# Nível visual do crown, usado para as cores do badge/grafo.
CROWN_LEVELS = {
    "cluster-admin": "critical",
    "secrets:kube-system": "high",
    "node-access": "medium",
}
DEFAULT_CROWN_LEVEL = "low"

NODE_TYPE_RANK = {"start": 0, "identity": 1, "crown": 2}

_TRUNCATION_LABELS = {
    TRUNCATION_MAX_DEPTH: (
        "limite de profundidade (max_depth): sujeitos no limite ainda tinham "
        "expansão possível"
    ),
    TRUNCATION_MAX_PATHS: (
        "limite de caminhos (max_paths): há resultados além do limite"
    ),
    TRUNCATION_MAX_EXPANSIONS: (
        "limite de expansões (max_expansions): a fila de busca ainda tinha "
        "sujeitos pendentes"
    ),
}


def crown_level(key: str) -> str:
    """Classe CSS do crown. Crowns desconhecidos caem no nível neutro."""
    return CROWN_LEVELS.get(key, DEFAULT_CROWN_LEVEL)


def _ordered_reasons(reasons: Iterable[str]) -> list[str]:
    unique = set(reasons)
    known = [reason for reason in TRUNCATION_REASON_ORDER if reason in unique]
    return known + sorted(unique - set(TRUNCATION_REASON_ORDER))


def _reason_label(reason: str) -> str:
    return _TRUNCATION_LABELS.get(reason, reason)


@dataclass(frozen=True)
class WalkStep:
    """Um passo já posicionado no grafo (origem -> destino)."""

    index: int
    step: Step
    source: str
    target: str
    target_subject: Subject | None


@dataclass
class Snapshot:
    """Resultado da análise, compartilhado por todas as requisições."""

    catalog: Catalog
    results: list[tuple[Subject, list[EscalationPath]]]
    page: dict[str, Any] = field(default_factory=dict)
    graph: dict[str, Any] = field(default_factory=dict)
    graph_json: str = ""
    complete: bool = True
    truncation_reasons: tuple[str, ...] = ()
    incomplete_subjects: int = 0


def _crown_payload(crown: Crown) -> dict[str, Any]:
    return {
        "key": crown.key,
        "label": crown.label,
        "detail": crown.detail,
        "level": crown_level(crown.key),
    }


def _resolve_identity(
    catalog: Catalog,
    subject: Subject,
    step: Step,
    cache: dict[str, Expansion],
) -> Subject | None:
    """Descobre a identidade que *este* passo alcançou.

    ``EscalationPath`` guarda apenas os passos; o alvo intermediário é
    reconstruído reexpandindo o sujeito atual (``expand`` é determinístico).
    Passos alternativos para a mesma identidade (P1/P2/P3/P4/P5/P9) também são
    consultados. Em caso de empate, a menor ``Subject.key`` vence, mantendo o
    JSON estável.
    """
    expansion = cache.get(subject.key)
    if expansion is None:
        expansion = expand(catalog, subject)
        cache[subject.key] = expansion
    matches = [
        target
        for _, target, candidate in expansion.identity_candidates()
        if candidate == step
    ]
    if not matches:
        return None
    return min(matches, key=lambda target: target.key)


def _walk_path(
    catalog: Catalog,
    path: EscalationPath,
    cache: dict[str, Expansion],
) -> list[WalkStep]:
    """Percorre um caminho, atribuindo ids de origem/destino a cada passo."""
    current = path.start
    current_id = path.start.key
    walked: list[WalkStep] = []
    for index, step in enumerate(path.steps, start=1):
        is_last = index == len(path.steps)
        if is_last:
            target_subject = None
            target_id = path.crown.key
        else:
            target_subject = _resolve_identity(catalog, current, step, cache)
            if target_subject is not None:
                target_id = target_subject.key
            else:  # defensivo: não deveria acontecer com o motor atual
                target_id = f"step:{current_id}:{index}"
        walked.append(
            WalkStep(
                index=index,
                step=step,
                source=current_id,
                target=target_id,
                target_subject=target_subject,
            )
        )
        current_id = target_id
        if target_subject is not None:
            current = target_subject
    return walked


def _add_subject_node(
    nodes: dict[str, dict[str, Any]],
    subject: Subject,
    starts: set[str],
) -> None:
    """Adiciona o nó do sujeito. Um sujeito que inicia algum caminho é ``start``
    mesmo que também apareça como identidade intermediária em outro caminho
    (o grafo é a união dos caminhos, e o papel de entrada tem precedência)."""
    node = nodes.get(subject.key)
    if node is None:
        nodes[subject.key] = {
            "id": subject.key,
            "label": str(subject),
            "type": "start" if subject.key in starts else "identity",
            "kind": subject.kind,
            "name": subject.name,
            "namespace": subject.namespace,
        }
    elif subject.key in starts:
        node["type"] = "start"


def _add_crown_node(nodes: dict[str, dict[str, Any]], crown: Crown) -> None:
    nodes.setdefault(
        crown.key,
        {
            "id": crown.key,
            "label": crown.label,
            "type": "crown",
            "crown": crown.key,
            "detail": crown.detail,
        },
    )


def _graph_and_page(
    catalog: Catalog,
    results: list[tuple[Subject, list[EscalationPath]]],
    *,
    complete: bool = True,
    truncation_reasons: tuple[str, ...] = (),
    incomplete_subjects: int = 0,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Monta o payload da página, o grafo e o JSON canônico."""
    expand_cache: dict[str, Expansion] = {}
    nodes: dict[str, dict[str, Any]] = {}
    edge_map: dict[
        tuple[str, str, str, str, str, str, str | None], dict[str, Any]
    ] = {}
    starts = {subject.key for subject, _ in results}
    subjects_payload: list[dict[str, Any]] = []
    crown_counts: dict[str, int] = {}
    crown_objects: dict[str, Crown] = {}
    conditional_paths = 0

    for subject, subject_paths in results:
        _add_subject_node(nodes, subject, starts)
        paths_payload: list[dict[str, Any]] = []
        for path in subject_paths:
            crown_counts[path.crown.key] = crown_counts.get(path.crown.key, 0) + 1
            crown_objects.setdefault(path.crown.key, path.crown)
            walked = _walk_path(catalog, path, expand_cache)
            conditional_reasons: list[str] = []
            for step in path.steps:
                reason = conditional_reason(step)
                if reason and reason not in conditional_reasons:
                    conditional_reasons.append(reason)
            conditional = bool(conditional_reasons)
            if conditional:
                conditional_paths += 1

            _add_subject_node(nodes, subject, starts)
            for walk in walked:
                if walk.target_subject is not None:
                    _add_subject_node(nodes, walk.target_subject, starts)
                elif walk.index == len(path.steps):
                    _add_crown_node(nodes, path.crown)
                else:  # nó sintético defensivo
                    nodes.setdefault(
                        walk.target,
                        {
                            "id": walk.target,
                            "label": walk.step.title,
                            "type": "identity",
                        },
                    )
                step_condition = conditional_reason(walk.step)
                edge_key = (
                    walk.source,
                    walk.target,
                    walk.step.primitive,
                    walk.step.title,
                    walk.step.detail,
                    walk.step.evidence,
                    step_condition,
                )
                edge_map.setdefault(
                    edge_key,
                    {
                        "source": walk.source,
                        "target": walk.target,
                        "primitive": walk.step.primitive,
                        "title": walk.step.title,
                        "detail": walk.step.detail,
                        "evidence": walk.step.evidence,
                        "conditional_reason": step_condition,
                    },
                )

            paths_payload.append(
                {
                    "crown": _crown_payload(path.crown),
                    "depth": path.depth,
                    "conditional": conditional,
                    "conditional_reasons": conditional_reasons,
                    "steps": [
                        {
                            "index": walk.index,
                            "primitive": walk.step.primitive,
                            "title": walk.step.title,
                            "detail": walk.step.detail,
                            "evidence": walk.step.evidence,
                            "conditional_reason": conditional_reason(
                                walk.step
                            ),
                            "source": walk.source,
                            "target": walk.target,
                        }
                        for walk in walked
                    ],
                }
            )
        subjects_payload.append(
            {
                "key": subject.key,
                "kind": subject.kind,
                "name": subject.name,
                "namespace": subject.namespace,
                "label": str(subject),
                "path_count": len(subject_paths),
                "paths": paths_payload,
            }
        )

    sorted_nodes = sorted(
        nodes.values(),
        key=lambda node: (NODE_TYPE_RANK.get(str(node["type"]), 99), str(node["id"])),
    )
    sorted_edges = sorted(
        edge_map.values(),
        key=lambda edge: (
            str(edge["source"]),
            str(edge["target"]),
            str(edge["primitive"]),
            str(edge["title"]),
            str(edge["detail"]),
            str(edge["evidence"]),
            str(edge["conditional_reason"] or ""),
        ),
    )
    for index, edge in enumerate(sorted_edges):
        edge["id"] = f"e{index}"

    total_paths = sum(len(paths) for _, paths in results)
    crown_breakdown = [
        {
            "key": key,
            "label": crown_objects[key].label,
            "detail": crown_objects[key].detail,
            "count": crown_counts[key],
            "level": crown_level(key),
        }
        for key in sorted(crown_counts, key=lambda k: (-crown_counts[k], k))
    ]
    catalog_summary = catalog.summary()

    ordered_reasons = _ordered_reasons(truncation_reasons)
    summary = {
        "subjects_with_paths": len(results),
        "paths": total_paths,
        "crowns": {key: crown_counts[key] for key in sorted(crown_counts)},
        "crown_labels": {
            key: crown_objects[key].label for key in sorted(crown_counts)
        },
        "warnings": list(catalog.warnings),
        "complete": complete,
        "truncation_reasons": ordered_reasons,
        "incomplete_subjects": incomplete_subjects,
        "conditional_paths": conditional_paths,
    }

    page = {
        "summary": {
            "subjects_with_paths": len(results),
            "paths": total_paths,
            "crowns": crown_breakdown,
            "files": catalog_summary["files"],
            "objects": sum(catalog_summary["objects"].values()),
            "workloads": catalog_summary["workloads"],
            "conditional_paths": conditional_paths,
        },
        "search": {
            "complete": complete,
            "incomplete_subjects": incomplete_subjects,
            "reasons": [
                {"code": reason, "label": _reason_label(reason)}
                for reason in ordered_reasons
            ],
        },
        "subjects": subjects_payload,
        "warnings": list(catalog.warnings),
        "has_cytoscape": CYTOSCAPE_FILE.is_file(),
    }

    graph = {
        "subjects": subjects_payload,
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        "summary": summary,
    }
    graph_json = json.dumps(
        graph,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return page, graph, graph_json


def _build_snapshot(paths: Iterable[str]) -> Snapshot:
    catalog = load(paths)
    results: list[tuple[Subject, list[EscalationPath]]] = []
    reasons: set[str] = set()
    incomplete_subjects = 0
    for subject in catalog.subjects():
        analysis: AnalysisResult = analyze_result(catalog, subject)
        if analysis.paths:
            results.append((subject, analysis.paths))
        if not analysis.complete:
            incomplete_subjects += 1
            reasons.update(analysis.truncation_reasons)
    results.sort(key=lambda item: item[0].key)
    ordered = tuple(_ordered_reasons(reasons))
    page, graph, graph_json = _graph_and_page(
        catalog,
        results,
        complete=not ordered,
        truncation_reasons=ordered,
        incomplete_subjects=incomplete_subjects,
    )
    return Snapshot(
        catalog=catalog,
        results=results,
        page=page,
        graph=graph,
        graph_json=graph_json,
        complete=not ordered,
        truncation_reasons=ordered,
        incomplete_subjects=incomplete_subjects,
    )


def _templates() -> Jinja2Templates:
    """Jinja2 com autoescape ligado para todo template, sem exceções."""
    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return Jinja2Templates(env=environment)


def create_app(paths: list[str]) -> FastAPI:
    """Cria a aplicação já com o snapshot da análise (feito uma única vez)."""
    snapshot = _build_snapshot([str(path) for path in paths])
    templates = _templates()

    app = FastAPI(
        title="PrivPath",
        description="Caminhos de escalada de privilégio em Kubernetes RBAC.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.mount(
        "/static",
        StaticFiles(directory=str(STATIC_DIR)),
        name="static",
    )

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        context = {"request": request, **snapshot.page}
        return templates.TemplateResponse(request, "index.html", context)

    @app.get("/graph.json", response_class=Response)
    def graph_json() -> Response:
        return Response(
            content=snapshot.graph_json,
            media_type="application/json",
        )

    return app


def run(paths: list[str], host: str = "127.0.0.1", port: int = 8000) -> None:
    """Sobe a UI com uvicorn programático (sem ``--reload``)."""
    import uvicorn

    uvicorn.run(create_app(list(paths)), host=host, port=port)
