"""Validação estrutural do parser e seletores de agregação.

YAML sintaticamente válido mas estruturalmente incompatível com os tipos que
o PrivPath interpreta deve virar ``ValueError`` com contexto (arquivo e
objeto), nunca ``AttributeError``. Documentos de tipos fora do escopo seguem
ignorados quando são mapeamentos válidos.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from privpath.model import SERVICE_ACCOUNT, Subject
from privpath.parser import _is_privileged, load


def write_dump(tmp_path: Path, text: str, name: str = "dump.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------------- inválidos


@pytest.mark.parametrize(
    ("label", "text", "message"),
    [
        (
            "metadata escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: nao-e-mapping
rules: []
""",
            "metadata",
        ),
        (
            "rules escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
rules: nao-e-lista
""",
            "rules",
        ),
        (
            "rule escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
rules:
  - nao-e-mapping
""",
            "rules",
        ),
        (
            "rules como mapeamento",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
rules: {isto: "nao e uma lista de regras"}
""",
            "rules",
        ),
        (
            "verbs escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: ns}
rules:
  - verbs: get
    resources: [pods]
    apiGroups: [""]
""",
            "verbs",
        ),
        (
            "subject escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rb, namespace: ns}
roleRef: {kind: Role, name: r}
subjects:
  - nao-e-mapping
""",
            "subjects",
        ),
        (
            "roleRef escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rb, namespace: ns}
roleRef: nao-e-mapping
subjects: []
""",
            "roleRef",
        ),
        (
            "labels escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cr
  labels: nao-e-mapping
rules: []
""",
            "labels",
        ),
        (
            "aggregationRule escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule: nao-e-mapping
rules: []
""",
            "aggregationRule",
        ),
        (
            "clusterRoleSelector escalar",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule:
  clusterRoleSelectors:
    - nao-e-mapping
rules: []
""",
            "clusterRoleSelector",
        ),
        (
            "operador desconhecido",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule:
  clusterRoleSelectors:
    - matchExpressions:
        - key: env
          operator: Equals
          values: [prod]
rules: []
""",
            "operator",
        ),
        (
            "In sem values",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule:
  clusterRoleSelectors:
    - matchExpressions:
        - key: env
          operator: In
rules: []
""",
            "values",
        ),
        (
            "Exists com values",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule:
  clusterRoleSelectors:
    - matchExpressions:
        - key: env
          operator: Exists
          values: [prod]
rules: []
""",
            "values",
        ),
        (
            "campo de seletor desconhecido",
            """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cr}
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: {team: audit}
      matchNothing: true
rules: []
""",
            "não suportado",
        ),
        (
            "spec de workload escalar",
            """
apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: ns}
spec: nao-e-mapping
""",
            "spec",
        ),
        (
            "securityContext escalar",
            """
apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: ns}
spec:
  template:
    spec:
      containers:
        - name: c
          image: example/app
          securityContext: nao-e-mapping
""",
            "securityContext",
        ),
    ],
)
def test_structurally_invalid_yaml_raises_value_error(
    tmp_path: Path, label: str, text: str, message: str
) -> None:
    path = write_dump(tmp_path, text)

    with pytest.raises(ValueError) as info:
        load([str(path)])

    error = str(info.value)
    assert message in error, f"{label}: mensagem deveria citar {message!r}: {error}"
    assert str(path) in error, f"{label}: mensagem deveria citar o arquivo: {error}"


def test_structural_error_identifies_kind_and_file(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: nao-e-mapping
rules: []
""",
    )

    with pytest.raises(ValueError) as info:
        load([str(path)])

    error = str(info.value)
    assert "ClusterRole" in error
    assert str(path) in error


def test_list_items_must_be_mappings(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: List
items:
  - nao-e-mapping
""",
    )

    with pytest.raises(ValueError, match="items"):
        load([str(path)])


def test_list_items_must_be_a_list(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: List
items: nao-e-lista
""",
    )

    with pytest.raises(ValueError, match="items"):
        load([str(path)])


def test_root_scalar_document_is_rejected(tmp_path: Path) -> None:
    path = write_dump(tmp_path, "isto nao e um objeto Kubernetes\n")

    with pytest.raises(ValueError) as info:
        load([str(path)])

    error = str(info.value)
    assert str(path) in error
    assert "#1" in error, "a mensagem deve indicar a posição do documento"
    assert "mapeamento" in error


def test_root_list_document_is_rejected(tmp_path: Path) -> None:
    path = write_dump(tmp_path, "- isto\n- nao e um objeto\n")

    with pytest.raises(ValueError) as info:
        load([str(path)])

    error = str(info.value)
    assert str(path) in error
    assert "#1" in error
    assert "list" in error


def test_empty_documents_are_still_ignored(tmp_path: Path) -> None:
    path = write_dump(tmp_path, "---\n---\n# apenas comentário\n")

    catalog = load([str(path)])

    assert catalog.roles == []
    assert catalog.bindings == []
    assert catalog.workloads == []


# ------------------------------------------------ flags booleanas de pod


@pytest.mark.parametrize("field", ["hostNetwork", "hostPID", "hostIPC"])
def test_host_flags_must_be_boolean(tmp_path: Path, field: str) -> None:
    path = write_dump(
        tmp_path,
        f"""
apiVersion: v1
kind: Pod
metadata: {{name: p, namespace: ns}}
spec:
  {field}: "false"
  containers:
    - name: c
      image: example/app
""",
    )

    with pytest.raises(ValueError, match=field):
        load([str(path)])


@pytest.mark.parametrize("field", ["containers", "initContainers"])
def test_container_privileged_must_be_boolean(tmp_path: Path, field: str) -> None:
    path = write_dump(
        tmp_path,
        f"""
apiVersion: v1
kind: Pod
metadata: {{name: p, namespace: ns}}
spec:
  {field}:
    - name: c
      image: example/app
      securityContext:
        privileged: "false"
""",
    )

    with pytest.raises(ValueError, match="privileged"):
        load([str(path)])


def test_volume_host_path_must_be_mapping(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: example/app
  volumes:
    - name: v
      hostPath: "false"
""",
    )

    with pytest.raises(ValueError, match="hostPath"):
        load([str(path)])


def test_false_flags_are_boolean_and_do_not_mark_workload_privileged(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  hostNetwork: false
  hostPID: false
  hostIPC: false
  containers:
    - name: c
      image: example/app
      securityContext:
        privileged: false
""",
    )

    catalog = load([str(path)])

    assert len(catalog.workloads) == 1
    assert catalog.workloads[0].privileged is False


@pytest.mark.parametrize(
    "host_path_line",
    [
        "hostPath: {}",
        "hostPath: {path: null}",
        'hostPath: {path: ""}',
        'hostPath: {path: "   "}',
        "hostPath: {path: 42}",
    ],
)
def test_volume_host_path_requires_non_empty_path(
    tmp_path: Path, host_path_line: str
) -> None:
    path = write_dump(
        tmp_path,
        f"""
apiVersion: v1
kind: Pod
metadata: {{name: p, namespace: ns}}
spec:
  containers:
    - name: c
      image: example/app
  volumes:
    - name: v
      {host_path_line}
""",
    )

    with pytest.raises(ValueError, match="hostPath.path"):
        load([str(path)])


def test_volume_host_path_type_must_be_string(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: example/app
  volumes:
    - name: v
      hostPath:
        path: /var/lib
        type:
          - DirectoryOrCreate
""",
    )

    with pytest.raises(ValueError, match="hostPath.type"):
        load([str(path)])


def test_is_privileged_ignores_empty_host_path() -> None:
    assert _is_privileged({"volumes": [{"hostPath": {}}]}) is False
    assert _is_privileged({"volumes": [{"hostPath": {"path": None}}]}) is False
    assert _is_privileged({"volumes": [{"hostPath": {"path": ""}}]}) is False
    assert _is_privileged({"volumes": [{"hostPath": {"path": "/var/lib"}}]}) is True


def test_valid_host_path_mapping_marks_workload_privileged(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: example/app
  volumes:
    - name: host
      hostPath:
        path: /var/lib
        type: DirectoryOrCreate
""",
    )

    catalog = load([str(path)])

    assert catalog.workloads[0].privileged is True


# ---------------------------------------------------------------- positivos


def test_unknown_kind_valid_document_is_ignored(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: ns}
data:
  chave: valor
""",
    )

    catalog = load([str(path)])

    assert catalog.roles == []
    assert catalog.bindings == []
    assert catalog.warnings, "o objeto fora do escopo deve ser contabilizado como ignorado"


def test_parser_accepts_all_match_expression_operators(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: aggregate}
aggregationRule:
  clusterRoleSelectors:
    - matchExpressions:
        - {key: env, operator: In, values: [prod, staging]}
        - {key: tier, operator: NotIn, values: [dev]}
        - {key: owner, operator: Exists}
        - {key: legacy, operator: DoesNotExist}
rules: []
""",
    )

    catalog = load([str(path)])

    aggregate = catalog.roles[0]
    requirement_pairs = [
        (requirement.operator, requirement.values)
        for selector in aggregate.aggregation_selectors
        for requirement in selector.match_expressions
    ]
    assert requirement_pairs == [
        ("In", ("prod", "staging")),
        ("NotIn", ("dev",)),
        ("Exists", ()),
        ("DoesNotExist", ()),
    ]


def test_aggregation_match_expressions_are_applied(tmp_path: Path) -> None:
    path = write_dump(
        tmp_path,
        """
apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata: {name: aggregate}
    aggregationRule:
      clusterRoleSelectors:
        - matchExpressions:
            - {key: env, operator: In, values: [prod]}
    rules: []
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: contributor
      labels: {env: prod}
    rules:
      - apiGroups: [""]
        resources: ["secrets"]
        verbs: ["get"]
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: non-contributor
      labels: {env: dev}
    rules:
      - apiGroups: [""]
        resources: ["events"]
        verbs: ["get"]
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata: {name: audit-binding}
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: ClusterRole
      name: aggregate
    subjects:
      - {kind: ServiceAccount, name: auditor, namespace: audit}
""",
    )

    catalog = load([str(path)])
    auditor = Subject(kind=SERVICE_ACCOUNT, name="auditor", namespace="audit")

    assert catalog.can(auditor, "get", "secrets")
    assert catalog.can(auditor, "get", "events") == []
