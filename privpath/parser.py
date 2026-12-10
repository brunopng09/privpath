"""Leitura de dumps de RBAC (kubectl -o yaml) para o Catalog.

Documentos dos tipos que o PrivPath interpreta são validados estruturalmente:
um YAML malformado vira ``ValueError`` com o caminho do arquivo e o objeto,
nunca ``AttributeError``. Documentos de tipos desconhecidos continuam sendo
ignorados quando são mapeamentos válidos e fora do escopo.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Iterator

import yaml

from .catalog import Catalog
from .model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    LABEL_SELECTOR_OPERATORS,
    ROLE,
    ROLE_BINDING,
    Binding,
    LabelSelector,
    LabelSelectorRequirement,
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

_SELECTOR_FIELDS = frozenset({"matchLabels", "matchExpressions"})
_EXPRESSION_FIELDS = frozenset({"key", "operator", "values"})


def _type_name(value: object) -> str:
    if value is None:
        return "null"
    return type(value).__name__


def _where(source: str, document: dict, pointer: str = "") -> str:
    """Contexto legível para erro: arquivo, kind/nome e campo."""
    kind = document.get("kind")
    kind_text = kind if isinstance(kind, str) and kind else "<sem-kind>"
    metadata = document.get("metadata")
    name = metadata.get("name") if isinstance(metadata, dict) else None
    name_text = name if isinstance(name, str) and name else "<sem-nome>"
    text = f"{source}: {kind_text}/{name_text}"
    if pointer:
        text += f": {pointer}"
    return text


def _mapping(value: object, location: str) -> dict:
    """Valida um mapeamento; ausência (None) vira ``{}``."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(
            f"{location}: deve ser um mapeamento; recebido {_type_name(value)}"
        )
    return value


def _sequence(value: object, location: str) -> list:
    """Valida uma lista; ausência (None) vira ``[]``."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{location}: deve ser uma lista; recebido {_type_name(value)}")
    return value


def _string_set(value: object, location: str) -> frozenset[str]:
    """Lista opcional de strings (verbs, resources, apiGroups, ...)."""
    items = _sequence(value, location)
    parsed: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, str):
            raise ValueError(
                f"{location}[{index}]: deve ser uma string; recebido {_type_name(item)}"
            )
        parsed.add(item)
    return frozenset(parsed)


def _scalar_text(value: object, location: str) -> str:
    """Normaliza valores escalares de labels/seletores para string."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise ValueError(
        f"{location}: deve ser um valor escalar de label; recebido {_type_name(value)}"
    )


def _optional_string(value: object, location: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{location}: deve ser uma string; recebido {_type_name(value)}")
    return value


def _parse_labels(raw: object, location: str) -> dict[str, str]:
    labels = _mapping(raw, location)
    parsed: dict[str, str] = {}
    for key, value in labels.items():
        if not isinstance(key, str):
            raise ValueError(f"{location}: chave de label deve ser string; recebido {_type_name(key)}")
        parsed[key] = _scalar_text(value, f"{location}[{key!r}]")
    return parsed


def _parse_selector(raw: object, location: str) -> LabelSelector:
    if not isinstance(raw, dict):
        raise ValueError(
            f"{location}: cada clusterRoleSelector deve ser um mapeamento; "
            f"recebido {_type_name(raw)}"
        )
    unknown = sorted(str(key) for key in set(raw) - _SELECTOR_FIELDS)
    if unknown:
        raise ValueError(
            f"{location}: campo(s) de seletor não suportado(s): {', '.join(unknown)}"
        )

    raw_labels = _mapping(raw.get("matchLabels"), f"{location}.matchLabels")
    match_labels: list[tuple[str, str]] = []
    for key, value in raw_labels.items():
        if not isinstance(key, str):
            raise ValueError(
                f"{location}.matchLabels: chave deve ser string; recebido {_type_name(key)}"
            )
        match_labels.append(
            (key, _scalar_text(value, f"{location}.matchLabels[{key!r}]"))
        )

    raw_expressions = _sequence(
        raw.get("matchExpressions"), f"{location}.matchExpressions"
    )
    expressions: list[LabelSelectorRequirement] = []
    for index, raw_expression in enumerate(raw_expressions):
        expression_location = f"{location}.matchExpressions[{index}]"
        if not isinstance(raw_expression, dict):
            raise ValueError(
                f"{expression_location}: deve ser um mapeamento; "
                f"recebido {_type_name(raw_expression)}"
            )
        unknown_expression = sorted(
            str(key) for key in set(raw_expression) - _EXPRESSION_FIELDS
        )
        if unknown_expression:
            raise ValueError(
                f"{expression_location}: campo(s) não suportado(s): "
                f"{', '.join(unknown_expression)}"
            )
        key = raw_expression.get("key")
        if not isinstance(key, str) or not key:
            raise ValueError(
                f"{expression_location}.key: deve ser uma string não vazia; "
                f"recebido {_type_name(key)}"
            )
        operator = raw_expression.get("operator")
        if operator not in LABEL_SELECTOR_OPERATORS:
            raise ValueError(
                f"{expression_location}.operator: operador não suportado "
                f"{operator!r}; use {', '.join(LABEL_SELECTOR_OPERATORS)}"
            )
        raw_values = _sequence(raw_expression.get("values"), f"{expression_location}.values")
        values = tuple(
            _scalar_text(value, f"{expression_location}.values[{index}]")
            for index, value in enumerate(raw_values)
        )
        if operator in ("In", "NotIn") and not values:
            raise ValueError(
                f"{expression_location}.values: operador {operator} exige ao menos um valor"
            )
        if operator in ("Exists", "DoesNotExist") and values:
            raise ValueError(
                f"{expression_location}.values: operador {operator} não aceita valores"
            )
        expressions.append(
            LabelSelectorRequirement(key=key, operator=operator, values=values)
        )

    return LabelSelector(
        match_labels=tuple(match_labels),
        match_expressions=tuple(expressions),
    )


def _metadata(document: dict, location: str) -> dict:
    return _mapping(document.get("metadata"), f"{location}: metadata")


def _object_name(metadata: dict, location: str) -> str:
    name = metadata.get("name")
    if name is None:
        return "<sem-nome>"
    if not isinstance(name, str):
        raise ValueError(
            f"{location}.name: deve ser uma string; recebido {_type_name(name)}"
        )
    return name


def _object_namespace(metadata: dict, location: str) -> str | None:
    return _optional_string(metadata.get("namespace"), f"{location}.namespace")


def _iter_documents(path: Path) -> Iterator[dict]:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = path.read_text(encoding="utf-8-sig")
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:  # pragma: no cover - erro de operador
        raise ValueError(f"YAML inválido em {path}: {exc}") from exc
    for position, document in enumerate(documents, start=1):
        if document is None:
            # Documento vazio (`---` sem conteúdo) é válido em YAML.
            continue
        if not isinstance(document, dict):
            raise ValueError(
                f"{path}: documento YAML #{position} deve ser um mapeamento "
                f"de objeto Kubernetes; recebido {_type_name(document)}"
            )
        if document.get("kind") == "List":
            items = _sequence(
                document.get("items"), f"{path}: List (documento #{position}): items"
            )
            for index, item in enumerate(items):
                if not isinstance(item, dict):
                    raise ValueError(
                        f"{path}: List (documento #{position}): items[{index}] "
                        f"deve ser um mapeamento; recebido {_type_name(item)}"
                    )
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


def _parse_rule(raw: object, location: str) -> Rule:
    if not isinstance(raw, dict):
        raise ValueError(
            f"{location}: cada item de 'rules' deve ser um mapeamento; "
            f"recebido {_type_name(raw)}"
        )
    return Rule(
        verbs=_string_set(raw.get("verbs"), f"{location}.verbs"),
        api_groups=_string_set(raw.get("apiGroups"), f"{location}.apiGroups"),
        resources=_string_set(raw.get("resources"), f"{location}.resources"),
        resource_names=_string_set(
            raw.get("resourceNames"), f"{location}.resourceNames"
        ),
        non_resource_urls=_string_set(
            raw.get("nonResourceURLs"), f"{location}.nonResourceURLs"
        ),
    )


def _parse_role(document: dict, source: str) -> Role:
    location = _where(source, document)
    metadata = _metadata(document, f"{location}: metadata")
    name = _object_name(metadata, f"{location}: metadata")
    namespace = _object_namespace(metadata, f"{location}: metadata")
    labels = _parse_labels(metadata.get("labels"), f"{location}: metadata.labels")

    selectors: tuple[LabelSelector, ...] = ()
    aggregation_raw = document.get("aggregationRule")
    if aggregation_raw is not None:
        aggregation = _mapping(aggregation_raw, f"{location}: aggregationRule")
        unknown = sorted(
            str(key) for key in set(aggregation) - {"clusterRoleSelectors"}
        )
        if unknown:
            raise ValueError(
                f"{location}: aggregationRule: campo(s) não suportado(s): "
                f"{', '.join(unknown)}"
            )
        raw_selectors = _sequence(
            aggregation.get("clusterRoleSelectors"),
            f"{location}: aggregationRule.clusterRoleSelectors",
        )
        selectors = tuple(
            _parse_selector(
                raw_selector,
                f"{location}: aggregationRule.clusterRoleSelectors[{index}]",
            )
            for index, raw_selector in enumerate(raw_selectors)
        )

    raw_rules = _sequence(document.get("rules"), f"{location}: rules")
    rules = tuple(
        _parse_rule(raw_rule, f"{location}: rules[{index}]")
        for index, raw_rule in enumerate(raw_rules)
    )
    return Role(
        name=name,
        kind=str(document.get("kind")),
        namespace=namespace,
        rules=rules,
        labels=labels,
        aggregation_selectors=selectors,
        source=source,
    )


def _parse_binding(document: dict, source: str) -> Binding:
    location = _where(source, document)
    metadata = _metadata(document, f"{location}: metadata")
    name = _object_name(metadata, f"{location}: metadata")
    namespace = _object_namespace(metadata, f"{location}: metadata")
    role_ref = _mapping(document.get("roleRef"), f"{location}: roleRef")
    role_ref_kind = _optional_string(
        role_ref.get("kind"), f"{location}: roleRef.kind"
    )
    role_ref_name = _optional_string(
        role_ref.get("name"), f"{location}: roleRef.name"
    )

    raw_subjects = _sequence(document.get("subjects"), f"{location}: subjects")
    subjects: list[Subject] = []
    for index, raw_subject in enumerate(raw_subjects):
        subject_location = f"{location}: subjects[{index}]"
        if not isinstance(raw_subject, dict):
            raise ValueError(
                f"{subject_location}: cada subject deve ser um mapeamento; "
                f"recebido {_type_name(raw_subject)}"
            )
        kind = raw_subject.get("kind")
        if not isinstance(kind, str) or not kind:
            raise ValueError(
                f"{subject_location}.kind: deve ser uma string não vazia; "
                f"recebido {_type_name(kind)}"
            )
        subject_name = raw_subject.get("name")
        if not isinstance(subject_name, str) or not subject_name:
            raise ValueError(
                f"{subject_location}.name: deve ser uma string não vazia; "
                f"recebido {_type_name(subject_name)}"
            )
        subject_namespace = _optional_string(
            raw_subject.get("namespace"), f"{subject_location}.namespace"
        )
        subjects.append(
            Subject(kind=kind, name=subject_name, namespace=subject_namespace)
        )

    return Binding(
        name=name,
        kind=str(document.get("kind")),
        namespace=namespace,
        role_ref_kind=role_ref_kind or "",
        role_ref_name=role_ref_name or "",
        subjects=tuple(subjects),
        source=source,
    )


def _pod_spec(document: dict, location: str) -> dict:
    kind = document.get("kind")
    spec = _mapping(document.get("spec"), f"{location}: spec")
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_template = _mapping(
            spec.get("jobTemplate"), f"{location}: spec.jobTemplate"
        )
        job_spec = _mapping(
            job_template.get("spec"), f"{location}: spec.jobTemplate.spec"
        )
        template = _mapping(
            job_spec.get("template"), f"{location}: spec.jobTemplate.spec.template"
        )
        return _mapping(
            template.get("spec"),
            f"{location}: spec.jobTemplate.spec.template.spec",
        )
    template = _mapping(spec.get("template"), f"{location}: spec.template")
    return _mapping(template.get("spec"), f"{location}: spec.template.spec")


def _validate_pod_spec(pod_spec: dict, location: str) -> None:
    # Strings YAML como "false" são truthy em Python; exigir bool evita que um
    # hostNetwork/privileged inválido vire falso positivo de acesso ao nó.
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if field in pod_spec and not isinstance(pod_spec[field], bool):
            raise ValueError(
                f"{location}: {field} deve ser booleano; "
                f"recebido {_type_name(pod_spec[field])}"
            )

    for field in ("containers", "initContainers", "volumes"):
        entries = _sequence(pod_spec.get(field), f"{location}: {field}")
        for index, entry in enumerate(entries):
            entry_location = f"{location}: {field}[{index}]"
            if not isinstance(entry, dict):
                raise ValueError(
                    f"{entry_location}: deve ser um mapeamento; "
                    f"recebido {_type_name(entry)}"
                )
            if field == "volumes":
                if "hostPath" in entry:
                    host_path = entry["hostPath"]
                    if not isinstance(host_path, dict):
                        raise ValueError(
                            f"{entry_location}.hostPath: deve ser um mapeamento; "
                            f"recebido {_type_name(host_path)}"
                        )
                    path = host_path.get("path")
                    if not isinstance(path, str) or not path.strip():
                        raise ValueError(
                            f"{entry_location}.hostPath.path: deve ser uma string "
                            f"não vazia; recebido {_type_name(path)}"
                        )
                    if "type" in host_path and not isinstance(host_path["type"], str):
                        raise ValueError(
                            f"{entry_location}.hostPath.type: deve ser uma string; "
                            f"recebido {_type_name(host_path['type'])}"
                        )
                continue
            security_context = entry.get("securityContext")
            if security_context is None:
                continue
            if not isinstance(security_context, dict):
                raise ValueError(
                    f"{entry_location}.securityContext: deve ser um mapeamento; "
                    f"recebido {_type_name(security_context)}"
                )
            if (
                "privileged" in security_context
                and not isinstance(security_context["privileged"], bool)
            ):
                raise ValueError(
                    f"{entry_location}.securityContext.privileged: deve ser "
                    f"booleano; recebido {_type_name(security_context['privileged'])}"
                )

    for field in ("serviceAccountName", "serviceAccount"):
        _optional_string(pod_spec.get(field), f"{location}: {field}")


def _is_privileged(pod_spec: dict) -> bool:
    """Heurística: configuração que *pode* dar acesso ao nó (não prova escape)."""
    if (
        pod_spec.get("hostNetwork") is True
        or pod_spec.get("hostPID") is True
        or pod_spec.get("hostIPC") is True
    ):
        return True
    volumes = pod_spec.get("volumes") or []
    if isinstance(volumes, list):
        for volume in volumes:
            if not isinstance(volume, dict):
                continue
            host_path = volume.get("hostPath")
            if (
                isinstance(host_path, dict)
                and isinstance(host_path.get("path"), str)
                and host_path["path"].strip()
            ):
                return True
    containers = list(pod_spec.get("containers") or []) + list(
        pod_spec.get("initContainers") or []
    )
    for container in containers:
        if not isinstance(container, dict):
            continue
        security_context = container.get("securityContext")
        if isinstance(security_context, dict) and security_context.get("privileged") is True:
            return True
    return False


def _parse_workload(document: dict, source: str) -> Workload:
    location = _where(source, document)
    metadata = _metadata(document, f"{location}: metadata")
    name = _object_name(metadata, f"{location}: metadata")
    namespace = _object_namespace(metadata, f"{location}: metadata")
    pod_spec = _pod_spec(document, location)
    _validate_pod_spec(pod_spec, f"{location}: podSpec")
    service_account = (
        pod_spec.get("serviceAccountName")
        or pod_spec.get("serviceAccount")
        or "default"
    )
    return Workload(
        kind=str(document.get("kind")),
        name=name,
        namespace=namespace or "default",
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
            if not isinstance(kind, str):
                ignored += 1
                continue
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
