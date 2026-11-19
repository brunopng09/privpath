"""Formatação de resultados em texto."""

from __future__ import annotations

from .engine import EscalationPath
from .model import Subject


def format_path(path: EscalationPath) -> str:
    lines: list[str] = [
        f"{path.start}  ->  {path.crown.label}  ({path.crown.key}, {path.depth} salto(s))"
    ]
    for index, step in enumerate(path.steps, start=1):
        lines.append(f"  {index}. [{step.primitive}] {step.title}")
        lines.append(f"     ganho : {step.detail}")
        lines.append(f"     evid. : {step.evidence}")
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
