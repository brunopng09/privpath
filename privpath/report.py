"""Formatação de resultados em texto."""

from __future__ import annotations

from typing import Any

from .engine import EscalationPath
from .model import Subject


def conditional_reason(step: Any) -> str | None:
    """Motivo condicional do passo, se o primitivo o expuser.

    O campo ``Step.conditional_reason`` é opcional (pode ser adicionado por
    outros módulos); a ausência dele não quebra a formatação. Aceitamos alguns
    nomes equivalentes para não acoplar o relatório a uma grafia só.
    """
    for attribute in ("conditional_reason", "condition_reason", "condition"):
        value = getattr(step, attribute, None)
        if value:
            return str(value)
    return None


def format_path(path: EscalationPath) -> str:
    lines: list[str] = [
        f"{path.start}  ->  {path.crown.label}  ({path.crown.key}, {path.depth} salto(s))"
    ]
    for index, step in enumerate(path.steps, start=1):
        lines.append(f"  {index}. [{step.primitive}] {step.title}")
        lines.append(f"     ganho : {step.detail}")
        lines.append(f"     evid. : {step.evidence}")
        reason = conditional_reason(step)
        if reason:
            lines.append(f"     cond. : {reason}")
    lines.append(f"     crown : {path.crown.detail}")
    return "\n".join(lines)


def format_summary(results: dict[Subject, list[EscalationPath]]) -> str:
    subjects = len(results)
    total = sum(len(paths) for paths in results.values())
    crowns: dict[str, int] = {}
    for paths in results.values():
        for path in paths:
            crowns[path.crown.key] = crowns.get(path.crown.key, 0) + 1
    lines = [f"{subjects} sujeito(s) com caminho de escalada, {total} caminho(s)."]
    for key, count in sorted(crowns.items()):
        lines.append(f"  {key}: {count}")
    return "\n".join(lines)
