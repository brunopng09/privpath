"""Leitura de dumps de RBAC (kubectl -o yaml) para o Catalog."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Iterator

import yaml

from .catalog import Catalog
from .model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    ROLE,
    ROLE_BINDING,
    Binding,
    Role,
    Rule,
    Subject,
    Workload,
)

RBAC_KINDS = {ROLE, CLUSTER_ROLE, ROLE_BINDING, CLUSTER_ROLE_BINDING}
WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}
YAML_SUFFIXES = {".yaml", ".yml"}


def _iter_documents(path: Path) -> Iterator[dict]:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = path.read_text(encoding="utf-8-sig")
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:  # pragma: no cover - erro de operador
        raise ValueError(f"YAML inválido em {path}: {exc}") from exc
    for document in documents:
        if not isinstance(document, dict):
            continue
        if document.get("kind") == "List":
            for item in document.get("items") or []:
                if isinstance(item, dict):
                    yield item
            continue
        yield document


def _iter_files(paths: Iterable[str]) -> Iterator[Path]:
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if candidate.suffix.lower() in YAML_SUFFIXES and candidate.is_file():
                    yield candidate
        elif path.is_file():
            yield path
        else:
            raise FileNotFoundError(f"caminho não encontrado: {raw}")


def _parse_rule(raw: dict) -> Rule:
    return Rule(
        verbs=frozenset(str(v) for v in raw.get("verbs") or ()),
        api_groups=frozenset(str(g) for g in raw.get("apiGroups") or ()),
        resources=frozenset(str(r) for r in raw.get("resources") or ()),
        resource_names=frozenset(str(n) for n in raw.get("resourceNames") or ()),
        non_resource_urls=frozenset(str(u) for u in raw.get("nonResourceURLs") or ()),
    )


def _parse_role(document: dict, source: str) -> Role:
    metadata = document.get("metadata") or {}
    aggregation = document.get("aggregationRule") or {}
    selectors = tuple(
        dict(selector.get("matchLabels") or {})
        for selector in aggregation.get("clusterRoleSelectors") or []
        if isinstance(selector, dict)
    )
    return Role(
        name=str(metadata.get("name") or "<sem-nome>"),
        kind=str(document.get("kind")),
        namespace=metadata.get("namespace"),
        rules=tuple(_parse_rule(rule) for rule in document.get("rules") or []),
        labels=dict(metadata.get("labels") or {}),
        aggregation_selectors=selectors,
        source=source,
    )


def _parse_binding(document: dict, source: str) -> Binding:
    metadata = document.get("metadata") or {}
    role_ref = document.get("roleRef") or {}
    subjects = tuple(
        Subject(
            kind=str(subject.get("kind")),
            name=str(subject.get("name")),
            namespace=subject.get("namespace"),
        )
        for subject in document.get("subjects") or []
        if isinstance(subject, dict)
    )
    return Binding(
        name=str(metadata.get("name") or "<sem-nome>"),
        kind=str(document.get("kind")),
        namespace=metadata.get("namespace"),
        role_ref_kind=str(role_ref.get("kind") or ""),
        role_ref_name=str(role_ref.get("name") or ""),
        subjects=subjects,
        source=source,
    )


def _pod_spec(document: dict) -> dict:
    kind = document.get("kind")
    if kind == "Pod":
        return document.get("spec") or {}
    if kind == "CronJob":
        job_spec = ((document.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}
        return ((job_spec.get("template") or {}).get("spec")) or {}
    return (((document.get("spec") or {}).get("template") or {}).get("spec")) or {}


def _is_privileged(pod_spec: dict) -> bool:
    """Heurística: pod capaz de escapar para o nó."""
    if pod_spec.get("hostNetwork") or pod_spec.get("hostPID") or pod_spec.get("hostIPC"):
        return True
    for volume in pod_spec.get("volumes") or []:
        if isinstance(volume, dict) and "hostPath" in volume:
            return True
    containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
    for container in containers:
        if not isinstance(container, dict):
            continue
        if (container.get("securityContext") or {}).get("privileged"):
            return True
    return False


def _parse_workload(document: dict, source: str) -> Workload:
    metadata = document.get("metadata") or {}
    pod_spec = _pod_spec(document)
    service_account = (
        pod_spec.get("serviceAccountName")
        or pod_spec.get("serviceAccount")
        or "default"
    )
    return Workload(
        kind=str(document.get("kind")),
        name=str(metadata.get("name") or "<sem-nome>"),
        namespace=str(metadata.get("namespace") or "default"),
        service_account=str(service_account),
        privileged=_is_privileged(pod_spec),
        source=source,
    )


def load(paths: Iterable[str]) -> Catalog:
    """Carrega um ou mais arquivos/diretórios de YAML e devolve o Catalog."""
    roles: list[Role] = []
    bindings: list[Binding] = []
    workloads: list[Workload] = []
    files: list[str] = []
    ignored = 0

    for path in _iter_files(paths):
        files.append(str(path))
        for document in _iter_documents(path):
            kind = document.get("kind")
            if kind in (ROLE, CLUSTER_ROLE):
                roles.append(_parse_role(document, str(path)))
            elif kind in (ROLE_BINDING, CLUSTER_ROLE_BINDING):
                bindings.append(_parse_binding(document, str(path)))
            elif kind in WORKLOAD_KINDS:
                workloads.append(_parse_workload(document, str(path)))
            else:
                ignored += 1

    catalog = Catalog(roles, bindings, files, workloads)
    if ignored:
        catalog.warnings.append(f"{ignored} objeto(s) ignorado(s): não são de RBAC nem workloads.")
    return catalog
