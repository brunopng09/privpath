"""Busca de caminhos de escalada."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .catalog import Catalog
from .model import Subject
from .primitives import Crown, Step, expand


@dataclass(frozen=True)
class EscalationPath:
    start: Subject
    steps: tuple[Step, ...]
    crown: Crown

    @property
    def depth(self) -> int:
        return len(self.steps)


def analyze(
    catalog: Catalog,
    start: Subject,
    max_depth: int = 6,
    max_paths: int = 5,
    max_expansions: int = 500,
) -> list[EscalationPath]:
    """BFS: menor caminho primeiro, um caminho por crown jewel."""
    paths: list[EscalationPath] = []
    found: set[str] = set()
    queue: deque[tuple[Subject, tuple[Step, ...]]] = deque([(start, ())])
    visited: set[str] = {start.key}
    expansions = 0

    while queue and len(paths) < max_paths and expansions < max_expansions:
        subject, steps = queue.popleft()
        if len(steps) >= max_depth:
            continue
        expansions += 1
        expansion = expand(catalog, subject)

        for key, (crown, step) in expansion.crowns.items():
            if key in found:
                continue
            found.add(key)
            paths.append(EscalationPath(start=start, steps=steps + (step,), crown=crown))

        for key, (target, step) in expansion.identities.items():
            if key in visited:
                continue
            visited.add(key)
            queue.append((target, steps + (step,)))

    return paths


def analyze_all(
    catalog: Catalog,
    max_depth: int = 6,
    max_paths: int = 5,
) -> dict[Subject, list[EscalationPath]]:
    results: dict[Subject, list[EscalationPath]] = {}
    for subject in catalog.subjects():
        paths = analyze(catalog, subject, max_depth=max_depth, max_paths=max_paths)
        if paths:
            results[subject] = paths
    return results
