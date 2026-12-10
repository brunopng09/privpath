"""Testes da remediação verificada: loop propõe -> valida -> reexecuta -> prova."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from privpath.engine import EscalationPath, analyze, analyze_result
from privpath.model import Subject
from privpath.parser import load
from privpath.primitives import Crown, Step
from privpath.remediate import (
    MAX_DUMP_BYTES,
    _route_counters,
    _route_signature,
    extract_yaml,
    remediate_command,
)

ROOT = Path(__file__).resolve().parents[1]

ORIGINAL = """apiVersion: rbac.authorization.k8s.io/v1
kind: ServiceAccount
metadata:
  name: runner
  namespace: x
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: x
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: runner-pods
  namespace: x
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-creator
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""

FIXED = ORIGINAL.replace('verbs: ["create"]', 'verbs: ["get"]')
NO_ROLE = ORIGINAL.split("---")[0] + "---" + ORIGINAL.split("---")[2]
NO_SUBJECT = FIXED.replace(
    "subjects:\n  - kind: ServiceAccount\n    name: runner\n    namespace: x",
    "subjects: []",
)
BROKEN_RULES = ORIGINAL.replace(
    'rules:\n  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["create"]',
    'rules: {isto: "nao e uma lista de regras"}',
)
# Proposta válida, mas que NÃO remove o caminho: só acrescenta um recurso
# inofensivo à regra perigosa. Serve para testar o conteúdo de -last.
KEEP_PATH = ORIGINAL.replace(
    'resources: ["pods"]',
    'resources: ["pods", "configmaps"]',
)

WORKLOAD = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: x
spec:
  replicas: 1
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      serviceAccountName: runner
      containers:
        - name: web
          image: example/web:1.0
"""

DUMP_WITH_WORKLOAD = ORIGINAL + "---\n" + WORKLOAD
CHANGED_SERVICE_ACCOUNT = DUMP_WITH_WORKLOAD.replace(
    "serviceAccountName: runner",
    "serviceAccountName: default",
)

# Duas crowns preexistentes: node-access (Role) e secrets:kube-system
# (ClusterRoleBinding). A remediação do alvo node-access não pode esconder a
# outra crown do relatório.
SECRETS_GRANT = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secrets-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: runner-secrets
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: secrets-reader
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""
TWO_CROWNS = ORIGINAL + "---\n" + SECRETS_GRANT
TWO_CROWNS_FIXED = TWO_CROWNS.replace('verbs: ["create"]', 'verbs: ["get"]')

# Baseline tem só node-access; a proposta remove o verbo perigoso mas troca a
# regra do ClusterRole preexistente por wildcard, introduzindo crown nova.
BASELINE_CLUSTER_ROLE = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: baseline-reader
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: runner-baseline-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: baseline-reader
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""
DUMP_WITH_CLUSTER_ROLE = ORIGINAL + "---\n" + BASELINE_CLUSTER_ROLE
INTRODUCES_NEW_CROWN = DUMP_WITH_CLUSTER_ROLE.replace(
    'verbs: ["create"]', 'verbs: ["get"]'
).replace(
    '  - apiGroups: [""]\n    resources: ["configmaps"]\n    verbs: ["get"]',
    '  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]',
)
# Proposta completa e válida que NÃO remove o alvo: pode ser o último estado
# validado, mas não converge.
CLUSTER_ROLE_KEEP_PATH = DUMP_WITH_CLUSTER_ROLE.replace(
    'resources: ["pods"]',
    'resources: ["pods", "configmaps"]',
)

# Duas rotas distintas para a MESMA crown node-access: criar pods e criar
# deployments. Remover só uma rota não basta para convergir.
SECOND_NODE_ROUTE = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: deploy-creator
  namespace: x
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: runner-deployments
  namespace: x
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: deploy-creator
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""
DUMP_WITH_TWO_NODE_ROUTES = ORIGINAL + "---\n" + SECOND_NODE_ROUTE
REMOVES_ONLY_ONE_NODE_ROUTE = DUMP_WITH_TWO_NODE_ROUTES.replace(
    'verbs: ["create"]', 'verbs: ["get"]', 1
)

# Baseline: node-access (alvo) + secrets:kube-system por UMA rota direta.
# A identidade "helper" em y já é alcançável (o grant direto de secrets
# permite ler o token dela), mas o ClusterRole dela só dá events.
DIRECT_SECRETS_GRANT = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: direct-secrets
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: runner-direct-secrets
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: direct-secrets
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""
HELPER_GRANT = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: placeholder
  namespace: y
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: helper-identity
  namespace: y
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: placeholder
subjects:
  - kind: ServiceAccount
    name: helper
    namespace: y
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: helper-secrets
rules:
  - apiGroups: [""]
    resources: ["events"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: helper-secrets-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: helper-secrets
subjects:
  - kind: ServiceAccount
    name: helper
    namespace: y
"""
ROUTE_GROWTH_BASELINE = (
    ORIGINAL + "---\n" + DIRECT_SECRETS_GRANT + "---\n" + HELPER_GRANT
)
# Remove node-access e mantém secrets:kube-system, mas dá secrets ao helper:
# a crown já existia e continua existindo; a ROTA para ela é nova.
ROUTE_GROWTH_PROPOSAL = ROUTE_GROWTH_BASELINE.replace(
    'verbs: ["create"]', 'verbs: ["get"]'
).replace(
    '  - apiGroups: [""]\n    resources: ["events"]\n    verbs: ["get"]',
    '  - apiGroups: [""]\n    resources: ["secrets"]\n    verbs: ["get"]',
)
# Proposta válida não convergente da mesma baseline, para testar overwrite.
ROUTE_GROWTH_KEEP_PATH = ROUTE_GROWTH_BASELINE.replace(
    'resources: ["pods"]',
    'resources: ["pods", "configmaps"]',
)


class FakeClient:
    """Transporte falso: devolve respostas pré-programadas e registra chamadas."""

    def __init__(self, responses, fenced: bool = True) -> None:
        if isinstance(responses, str):
            responses = [responses]
        self.responses = list(responses)
        self.fenced = fenced
        self.calls: list[tuple[str, str]] = []

    def chat(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        response = self.responses[min(len(self.calls) - 1, len(self.responses) - 1)]
        if self.fenced:
            return f"```yaml\n{response}\n```"
        return response


def write_dump(path: Path, text: str = ORIGINAL) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def make_args(source: Path, out: Path, iterations: int = 3) -> argparse.Namespace:
    return argparse.Namespace(
        paths=[str(source)],
        subject="sa:runner",
        namespace="x",
        max_iterations=iterations,
        out=str(out),
    )


def document_keys(text: str):
    """Multiset de (kind, namespace, name), achatando kind: List como o parser."""
    documents = list(yaml.safe_load_all(text))
    keys: Counter = Counter()
    for document in documents:
        if document is None:
            continue
        if document.get("kind") == "List":
            for item in document.get("items") or []:
                metadata = item.get("metadata") or {}
                keys[(item.get("kind"), metadata.get("namespace"), metadata.get("name"))] += 1
        else:
            metadata = document.get("metadata") or {}
            keys[(document.get("kind"), metadata.get("namespace"), metadata.get("name"))] += 1
    return keys


def documents_without_rules(text: str) -> list[str]:
    """Documentos canônicos com `rules` removido de Role/ClusterRole."""
    documents = list(yaml.safe_load_all(text))
    flattened = []
    for document in documents:
        if document is None:
            continue
        if document.get("kind") == "List":
            flattened.extend(document.get("items") or [])
        else:
            flattened.append(document)
    result = []
    for document in flattened:
        if document.get("kind") in ("Role", "ClusterRole"):
            document = {
                key: value for key, value in document.items() if key != "rules"
            }
        result.append(yaml.safe_dump(document, sort_keys=True, allow_unicode=True))
    return sorted(result)


def assert_only_rules_changed(before: str, after: str) -> None:
    assert documents_without_rules(before) == documents_without_rules(after)


# --------------------------------------------------------------------------- #
# Convergência
# --------------------------------------------------------------------------- #


def test_converges_in_one_iteration_and_proves_by_reexecution(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 1
    assert out.exists()
    # Nunca toca no arquivo original.
    assert source.read_text(encoding="utf-8") == ORIGINAL
    # O YAML final parseia e preserva o multiset de objetos.
    final_text = out.read_text(encoding="utf-8")
    assert document_keys(final_text) == document_keys(ORIGINAL)
    # E a prova é a análise reexecutada no arquivo gravado.
    catalog = load([str(out)])
    assert analyze(catalog, Subject(kind="ServiceAccount", name="runner", namespace="x")) == []
    assert "análise reexecutada: 0 caminhos para node-access" in captured.out
    assert "remediação verificada em 1 iteração" in captured.out
    assert "Role/pod-creator" in captured.out


def test_no_path_exits_0_without_needing_llm_config(tmp_path, capsys, monkeypatch):
    for name in ("PRIVPATH_LLM_API_KEY", "PRIVPATH_LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.subject = "user:alice"

    code = remediate_command(args, client=None)

    captured = capsys.readouterr()
    assert code == 0
    assert "nenhum caminho para remediar" in captured.out
    assert not out.exists()


def test_kind_list_dump_is_flattened_for_validation(tmp_path, capsys):
    source = tmp_path / "rbac.yaml"
    source.write_text(
        yaml.safe_dump(
            {"apiVersion": "v1", "kind": "List", "items": list(yaml.safe_load_all(ORIGINAL))},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    fixed_docs = list(yaml.safe_load_all(ORIGINAL))
    fixed_docs[1]["rules"][0]["verbs"] = ["get"]
    fixed = yaml.safe_dump(
        {"apiVersion": "v1", "kind": "List", "items": fixed_docs},
        sort_keys=False,
    )
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(fixed)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert "análise reexecutada: 0 caminhos para node-access" in captured.out
    written = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert written["kind"] == "List"
    assert len(written["items"]) == 3


def test_list_wrapper_envelope_cannot_change(tmp_path, capsys):
    import copy

    original_list = {
        "apiVersion": "v1",
        "kind": "List",
        "metadata": {"name": "dump", "labels": {"env": "prod"}},
        "items": list(yaml.safe_load_all(ORIGINAL)),
    }
    candidate_list = copy.deepcopy(original_list)
    candidate_list["metadata"]["labels"]["env"] = "dev"
    candidate_list["items"][1]["rules"][0]["verbs"] = ["get"]

    source = tmp_path / "rbac.yaml"
    source.write_text(
        yaml.safe_dump(original_list, sort_keys=False), encoding="utf-8"
    )
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(yaml.safe_dump(candidate_list, sort_keys=False))

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert "kind=List" in captured.out
    assert "metadata.labels.env" in captured.out


def test_removing_a_document_without_kind_is_rejected(tmp_path, capsys):
    source = write_dump(
        tmp_path / "rbac.yaml",
        ORIGINAL + "---\napiVersion: v1\nmetadata:\n  name: orfao\n",
    )
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert "sem kind/metadata" in captured.out or "sem kind" in captured.out


def test_converges_on_second_iteration_using_corrected_yaml_as_new_base(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([ORIGINAL, FIXED])

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 2
    assert "remediação verificada em 2 iteração" in captured.out
    # A segunda chamada recebe o estado corrigido (ainda inseguro) + o motivo.
    second_prompt = fake.calls[1][1]
    assert "ainda há 1 caminho(s) para node-access" in second_prompt
    assert out.read_text(encoding="utf-8").strip() == FIXED.strip()


def test_recovers_after_a_rejected_proposal(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([NO_ROLE, FIXED])

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 2
    assert "objetos do dump não preservados" in captured.out
    assert "remediação verificada em 2 iteração" in captured.out
    assert out.exists()


def test_prompt_carries_full_dump_path_evidence_and_crown(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    assert remediate_command(make_args(source, out), client=fake) == 0

    system, user = fake.calls[0]
    assert "APENAS" in system and "```yaml" in system
    assert "Mantenha" in system
    assert "node-access" in user
    assert "RoleBinding/runner-pods" in user
    assert "Role/pod-creator" in user
    assert 'verbs: ["create"]' in user  # dump completo, não um fragmento
    assert "ServiceAccount" in user and "metadata:" in user
    capsys.readouterr()


def test_deterministic_iteration_path(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out_a = tmp_path / "a.yaml"
    out_b = tmp_path / "b.yaml"
    fake_a = FakeClient(FIXED)
    fake_b = FakeClient(FIXED)

    code_a = remediate_command(make_args(source, out_a), client=fake_a)
    first = capsys.readouterr().out
    code_b = remediate_command(make_args(source, out_b), client=fake_b)
    second = capsys.readouterr().out

    assert (code_a, code_b) == (0, 0)
    assert fake_a.calls == fake_b.calls
    assert out_a.read_text(encoding="utf-8") == out_b.read_text(encoding="utf-8")
    # Mesmas iterações: a única diferença esperada é o caminho do arquivo.
    assert first.replace(str(out_a), "<out>") == second.replace(str(out_b), "<out>")


def test_reports_other_preexisting_crowns_and_never_hides_them(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", TWO_CROWNS)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(TWO_CROWNS_FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert out.exists()
    assert "crown validada: node-access" in captured.out
    assert (
        "outras crowns preexistentes que permanecem: secrets:kube-system"
        in captured.out
    )
    assert "crowns novas: nenhuma" in captured.out
    # A afirmação do relatório é verificável no arquivo gravado.
    result = analyze_result(
        load([str(out)]),
        Subject(kind="ServiceAccount", name="runner", namespace="x"),
        max_depth=6,
        max_paths=100,
        max_expansions=10000,
        all_paths=True,
    )
    assert result.complete
    assert {path.crown.key for path in result.paths} == {"secrets:kube-system"}


def test_remediation_uses_analyze_result_with_complete_search_limits(
    tmp_path, capsys, monkeypatch
):
    import privpath.remediate as remediate

    real = remediate.engine.analyze_result
    calls: list[dict] = []

    def spy(catalog, subject, **kwargs):
        calls.append(kwargs)
        return real(catalog, subject, **kwargs)

    monkeypatch.setattr(remediate, "analyze_result", spy)
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"

    assert remediate_command(make_args(source, out), client=FakeClient(FIXED)) == 0

    assert len(calls) == 2  # baseline + proposta
    assert all(call["all_paths"] is True for call in calls)
    assert all(call["max_paths"] >= 1000 for call in calls)
    assert all(call["max_expansions"] >= 100000 for call in calls)
    capsys.readouterr()


# --------------------------------------------------------------------------- #
# Falhas de validação
# --------------------------------------------------------------------------- #


def test_candidate_changing_workload_service_account_is_rejected(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_WORKLOAD)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(CHANGED_SERVICE_ACCOUNT)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert "spec.template.spec.serviceAccountName" in captured.out
    assert "fora de rules" in captured.out
    assert "somente a lista rules" in captured.out.lower()


@pytest.mark.parametrize(
    "candidate, field",
    [
        (
            FIXED.replace(
                "  name: pod-creator\n  namespace: x",
                "  name: pod-creator\n  namespace: x\n  labels:\n    team: outro",
            ),
            "metadata.labels",
        ),
        (
            FIXED.replace(
                "subjects:\n  - kind: ServiceAccount\n    name: runner\n    namespace: x",
                "subjects:\n  - kind: ServiceAccount\n    name: runner\n"
                "    namespace: x\n    apiGroup: rbac.authorization.k8s.io",
            ),
            "subjects[0].apiGroup",
        ),
        (
            FIXED.replace(
                "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
                "  name: pod-creator",
                "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
                "  name: outro-role",
            ),
            "roleRef.name",
        ),
    ],
)
def test_changes_outside_rules_are_rejected(tmp_path, capsys, candidate, field):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(candidate)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert field in captured.out
    assert "fora de rules" in captured.out


def test_candidate_introducing_another_crown_does_not_converge(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_CLUSTER_ROLE)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(INTRODUCES_NEW_CROWN)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "introduziu crown" in captured.out
    assert "cluster-admin" in captured.out
    assert "remediação verificada" not in captured.out
    # Proposta reprovada semanticamente (crown nova) NÃO é último estado
    # validado, mesmo sendo um YAML válido e só com rules alteradas.
    assert not (tmp_path / "remediated-last.yaml").exists()


def test_new_route_to_preexisting_crown_does_not_converge(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", ROUTE_GROWTH_BASELINE)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(ROUTE_GROWTH_PROPOSAL)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    # secrets:kube-system já existia; a proposta cria uma segunda rota para
    # ela. Crown antiga não pode ser ampliada.
    assert "rota(s) nova(s)" in captured.out
    assert "secrets:kube-system" in captured.out
    assert "não podem ser ampliadas" in captured.out
    assert "remediação verificada" not in captured.out
    assert not (tmp_path / "remediated-last.yaml").exists()


def test_new_route_to_preexisting_crown_does_not_overwrite_valid_last(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml", ROUTE_GROWTH_BASELINE)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([ROUTE_GROWTH_KEEP_PATH, ROUTE_GROWTH_PROPOSAL])

    code = remediate_command(make_args(source, out, iterations=2), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "rota(s) nova(s)" in captured.out
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    # A proposta-alvo não convergente da iteração 1 é válida; a rota nova da
    # iteração 2 é rejeitada e não pode substituir o último estado validado.
    assert last.read_text(encoding="utf-8").strip() == ROUTE_GROWTH_KEEP_PATH.strip()


def test_removing_only_one_of_two_paths_to_the_same_crown_does_not_converge(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_TWO_NODE_ROUTES)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(REMOVES_ONLY_ONE_NODE_ROUTE)

    code = remediate_command(make_args(source, out, iterations=2), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    # A busca é completa para o sujeito: a segunda rota para node-access
    # continua visível e impede a convergência.
    assert "ainda 1 caminho(s) para node-access" in captured.out
    assert "remediação verificada" not in captured.out
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    assert_only_rules_changed(
        DUMP_WITH_TWO_NODE_ROUTES, last.read_text(encoding="utf-8")
    )


def test_truncated_reexecution_never_claims_success(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_CLUSTER_ROLE)
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.max_paths = 1
    fake = FakeClient(INTRODUCES_NEW_CROWN)

    code = remediate_command(args, client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "análise reexecutada truncada/incompleta" in captured.out
    assert "max_paths" in captured.out
    assert "análise reexecutada: 0 caminhos" not in captured.out
    assert "remediação verificada" not in captured.out
    assert not (tmp_path / "remediated-last.yaml").exists()


def test_incomplete_reexecution_does_not_overwrite_previous_valid_last(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_CLUSTER_ROLE)
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out, iterations=2)
    args.max_paths = 1
    fake = FakeClient([CLUSTER_ROLE_KEEP_PATH, INTRODUCES_NEW_CROWN])

    code = remediate_command(args, client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "análise reexecutada truncada/incompleta" in captured.out
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    # A iteração 1 era completa e só não removeu o alvo: é estado válido.
    # A iteração 2 truncou e não pode sobrescrevê-lo.
    assert last.read_text(encoding="utf-8").strip() == CLUSTER_ROLE_KEEP_PATH.strip()


def test_new_crown_does_not_overwrite_previous_valid_last(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", DUMP_WITH_CLUSTER_ROLE)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([CLUSTER_ROLE_KEEP_PATH, INTRODUCES_NEW_CROWN])

    code = remediate_command(make_args(source, out, iterations=2), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "introduziu crown" in captured.out
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    assert last.read_text(encoding="utf-8").strip() == CLUSTER_ROLE_KEEP_PATH.strip()


def test_truncated_baseline_fails_before_calling_the_llm(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml", TWO_CROWNS)
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.max_paths = 1
    fake = FakeClient(FIXED)

    code = remediate_command(args, client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert fake.calls == []
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert "análise inicial truncada/incompleta" in captured.out
    assert "não convergiu" in captured.out


def test_last_contains_only_a_valid_rules_only_proposal(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([NO_ROLE, KEEP_PATH])

    code = remediate_command(make_args(source, out, iterations=2), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "objetos do dump não preservados" in captured.out
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    last_text = last.read_text(encoding="utf-8")
    assert last_text.strip() == KEEP_PATH.strip()
    assert last_text.strip() != ORIGINAL.strip()
    assert_only_rules_changed(ORIGINAL, last_text)
    # O conteúdo é YAML válido e carregável pelo motor.
    assert load([str(last)]).roles


def test_preexisting_last_file_keeps_bytes_and_is_never_overwritten(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    last = tmp_path / "remediated-last.yaml"
    last.write_bytes(b"sentinel-last\n")
    fake = FakeClient(FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 2
    assert fake.calls == []
    assert not out.exists()
    assert last.read_bytes() == b"sentinel-last\n"
    assert "último estado já existe" in captured.err
    assert "mantido intacto" in captured.err


def test_oversized_dump_fails_preflight_without_calling_client(
    tmp_path, capsys
):
    oversized = ORIGINAL + "\n# " + ("x" * MAX_DUMP_BYTES) + "\n"
    source = write_dump(tmp_path / "rbac.yaml", oversized)
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 2
    assert fake.calls == []
    assert not out.exists()
    assert not (tmp_path / "remediated-last.yaml").exists()
    assert "excede o limite" in captured.err
    assert "256 KiB" in captured.err
    assert "não foi chamado" in captured.err


def test_success_output_is_created_exclusively_even_if_it_appears_mid_run(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"

    class RacingClient(FakeClient):
        def chat(self, system: str, user: str) -> str:
            # Simula outro processo criando a saída depois do pre-check.
            self.out.write_text("sentinel-out\n", encoding="utf-8")
            return super().chat(system, user)

    fake = RacingClient(FIXED)
    fake.out = out  # type: ignore[attr-defined]

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 2
    assert out.read_text(encoding="utf-8") == "sentinel-out\n"
    assert "já existe" in captured.err
    assert "arquivo gravado" not in captured.out


def test_last_output_is_created_exclusively_even_if_it_appears_mid_run(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    last = tmp_path / "remediated-last.yaml"

    class RacingLastClient(FakeClient):
        def chat(self, system: str, user: str) -> str:
            self.last.write_text("sentinel-last\n", encoding="utf-8")
            return super().chat(system, user)

    fake = RacingLastClient(KEEP_PATH)
    fake.last = last  # type: ignore[attr-defined]

    code = remediate_command(make_args(source, out, iterations=1), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert last.read_text(encoding="utf-8") == "sentinel-last\n"
    assert "último estado já existe" in captured.err
    assert "não convergiu em 1 iterações" in captured.out


def test_removing_an_object_fails_and_never_writes_invalid_last_state(
    tmp_path, capsys
):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(NO_ROLE)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert len(fake.calls) == 3
    assert not out.exists()
    last = tmp_path / "remediated-last.yaml"
    # Objeto removido é proposta inválida: não pode virar último estado.
    assert not last.exists()
    assert "Role/pod-creator" in captured.out
    assert "objetos do dump não preservados" in captured.out
    assert "nenhuma proposta YAML utilizável" in captured.out
    assert "não convergiu em 3 iterações" in captured.out
    # O original permanece intacto mesmo no caminho de falha.
    assert source.read_text(encoding="utf-8") == ORIGINAL


def test_removing_the_subject_from_binding_fails_validation(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(NO_SUBJECT)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "sujeito-alvo" in captured.out
    assert "nenhum binding" in captured.out


@pytest.mark.parametrize(
    "payload",
    [
        "```yaml\napiVersion: [\n```",  # YAML sintaticamente inválido
        "```yaml\nisto nao e yaml de verdade\n```",  # escalar, não objeto
        "desculpe, nao consigo responder",  # sem bloco nem apiVersion
    ],
)
def test_invalid_yaml_fails_with_reason(tmp_path, capsys, payload):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(payload, fenced=False)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "yaml inválido" in captured.out
    assert "não convergiu em 3 iterações" in captured.out
    # Resposta que não parseia não é "último estado" de nada.
    assert not (tmp_path / "remediated-last.yaml").exists()


def test_structurally_invalid_rbac_is_rejected_without_crashing(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(BROKEN_RULES)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "estrutura de rules inválida" in captured.out
    assert "não convergiu em 3 iterações" in captured.out
    # Ainda que as chaves dos objetos sejam preservadas, rules quebrada não
    # pode ser gravada como último estado.
    assert not (tmp_path / "remediated-last.yaml").exists()


def test_identical_yaml_runs_all_iterations_and_never_claims_success(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(ORIGINAL)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert len(fake.calls) == 3
    assert not out.exists()
    assert captured.out.count("iteração ") == 3
    assert "ainda 1 caminho(s) para node-access" in captured.out
    assert "não convergiu em 3 iterações" in captured.out
    # Devolver o dump original não é uma tentativa válida de correção.
    assert not (tmp_path / "remediated-last.yaml").exists()


# --------------------------------------------------------------------------- #
# Configuração, proteção de arquivos e extração
# --------------------------------------------------------------------------- #


def test_service_account_without_namespace_exits_2(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.namespace = None

    code = remediate_command(args, client=FakeClient(FIXED))

    captured = capsys.readouterr()
    assert code == 2
    assert "ServiceAccount exige -n" in captured.err
    assert not out.exists()


def test_missing_llm_config_exits_2_without_calling_anything(tmp_path, capsys, monkeypatch):
    for name in (
        "PRIVPATH_LLM_BASE_URL",
        "PRIVPATH_LLM_API_KEY",
        "PRIVPATH_LLM_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"

    code = remediate_command(make_args(source, out), client=None)

    captured = capsys.readouterr()
    assert code == 2
    assert "PRIVPATH_LLM_API_KEY" in captured.err
    assert "PRIVPATH_LLM_MODEL" in captured.err
    assert not out.exists()


def test_default_client_is_built_from_llm_config(tmp_path, capsys, monkeypatch):
    import privpath.llm as llm

    config = llm.LLMConfig(base_url="http://unused.local/v1", api_key="k", model="m")
    built: dict = {}

    class FakeLLMClient:
        def __init__(self, received_config) -> None:
            built["config"] = received_config

        def chat(self, system, user):
            return f"```yaml\n{FIXED}\n```"

    monkeypatch.setattr(llm.LLMConfig, "from_env", classmethod(lambda cls: config))
    monkeypatch.setattr(llm, "LLMClient", FakeLLMClient)

    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    code = remediate_command(make_args(source, out), client=None)

    assert code == 0
    assert built["config"] is config
    assert out.exists()
    capsys.readouterr()


def test_never_overwrites_original_or_existing_output(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    fake = FakeClient(FIXED)

    # 1) saída apontando para o próprio dump de entrada: recusa.
    code = remediate_command(make_args(source, source), client=fake)
    assert code == 2
    assert source.read_text(encoding="utf-8") == ORIGINAL
    assert fake.calls == []

    # 2) saída já existente: recusa sem sobrescrever.
    out = tmp_path / "remediated.yaml"
    out.write_text("sentinel\n", encoding="utf-8")
    code = remediate_command(make_args(source, out), client=fake)
    assert code == 2
    assert out.read_text(encoding="utf-8") == "sentinel\n"
    assert fake.calls == []
    assert "já existe" in capsys.readouterr().err


def test_extract_yaml_variants():
    assert extract_yaml("```yaml\napiVersion: v1\nkind: List\n```") == (
        "apiVersion: v1\nkind: List"
    )
    assert extract_yaml("prosa antes\napiVersion: v1\nkind: List\nprosa depois") == (
        "apiVersion: v1\nkind: List\nprosa depois"
    )
    assert extract_yaml("```\napiVersion: v1\nkind: List\n```") == (
        "apiVersion: v1\nkind: List"
    )
    assert extract_yaml("sem nada relevante") is None


def test_route_signature_distinguishes_conditional_reason_and_counts_multiplicity():
    subject = Subject(kind="ServiceAccount", name="runner", namespace="x")
    crown = Crown(
        key="node-access",
        label="acesso ao nó",
        detail="leitura do filesystem do nó",
    )
    proved = Step(
        primitive="P4",
        title="cria pod privilegiado",
        detail="roda com serviceaccount/runner",
        evidence="RoleBinding/runner-pods -> Role/pod-creator",
    )
    conditional = Step(
        primitive="P4",
        title="cria pod privilegiado",
        detail="roda com serviceaccount/runner",
        evidence="RoleBinding/runner-pods -> Role/pod-creator",
        conditional_reason="PodSecurity Admission pode bloquear",
    )
    proved_path = EscalationPath(start=subject, steps=(proved,), crown=crown)
    conditional_path = EscalationPath(
        start=subject, steps=(conditional,), crown=crown
    )

    proved_signature = _route_signature(proved_path)
    conditional_signature = _route_signature(conditional_path)
    assert proved_signature != conditional_signature

    counters = _route_counters(
        [proved_path, conditional_path, proved_path]
    )
    assert len(counters["node-access"]) == 2
    assert counters["node-access"][proved_signature] == 2
    assert counters["node-access"][conditional_signature] == 1

    # Steps antigos, sem o campo, continuam funcionando e contam como rota
    # provada (None), não como hipótese.
    legacy = SimpleNamespace(
        primitive=proved.primitive,
        title=proved.title,
        detail=proved.detail,
        evidence=proved.evidence,
    )
    legacy_path = EscalationPath(start=subject, steps=(legacy,), crown=crown)
    assert _route_signature(legacy_path) == proved_signature


def test_cli_remediate_without_env_exits_2(tmp_path, capsys, monkeypatch):
    """Smoke do comando real: sem configuração, mensagem + exit 2."""
    for name in (
        "PRIVPATH_LLM_BASE_URL",
        "PRIVPATH_LLM_API_KEY",
        "PRIVPATH_LLM_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    from privpath.cli import main

    out = tmp_path / "remediated.yaml"
    code = main(
        [
            "remediate",
            str(ROOT / "fixtures" / "lab"),
            "-s",
            "sa:ci-runner",
            "-n",
            "backend",
            "-o",
            str(out),
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "configuração de LLM ausente" in captured.err
    assert not out.exists()
