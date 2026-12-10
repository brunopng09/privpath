"""Primitivos de escalada e busca de caminho."""

from pathlib import Path

from privpath.catalog import Catalog
from privpath.engine import analyze
from privpath.model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    Binding,
    Role,
    Rule,
    Subject,
)
from privpath.parser import load
from privpath.primitives import allowed, expand

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def sa(name: str, namespace: str) -> Subject:
    return Subject(kind=SERVICE_ACCOUNT, name=name, namespace=namespace)


def test_payment_admin_reads_secrets_cluster_wide():
    catalog = load([str(FIXTURES / "lab")])
    expansion = expand(catalog, sa("payments-admin", "backend"))
    assert "secrets:kube-system" in expansion.crowns


def test_exec_into_pod_yields_workload_service_account():
    catalog = load([str(FIXTURES / "lab")])
    expansion = expand(catalog, sa("api-sa", "backend"))
    target = sa("payments-admin", "backend")
    assert target.key in expansion.identities
    _, step = expansion.identities[target.key]
    assert step.primitive == "P2"
    assert "payments-api" in step.detail


def test_read_only_subject_has_no_crown():
    catalog = load([str(FIXTURES / "safe")])
    expansion = expand(catalog, sa("app-sa", "app"))
    assert expansion.crowns == {}


def test_p1_token_identity_is_conditional_on_legacy_secret():
    """Ler Secrets não prova que exista um Secret de token da SA alvo."""
    catalog = load([str(FIXTURES / "lab")])
    expansion = expand(catalog, sa("payments-admin", "backend"))

    crown, crown_step = expansion.crowns["secrets:kube-system"]
    assert "leitura" in crown.detail
    assert "conteúdo não é carregado" in crown.detail, (
        "o crown não deve inferir credenciais a partir do nome do namespace"
    )
    assert "token de ServiceAccount" not in crown_step.detail
    assert crown_step.primitive == "P1"

    target = sa("payments-admin", "backend")
    _, identity_step = expansion.identities[target.key]
    assert identity_step.primitive == "P1"
    assert identity_step.is_conditional
    assert "se houver" in identity_step.detail
    assert "não prova" in identity_step.conditional_reason


def test_p2_exec_into_non_privileged_workload_does_not_claim_node_access():
    catalog = load([str(FIXTURES / "lab")])
    expansion = expand(catalog, sa("api-sa", "backend"))
    assert sa("payments-admin", "backend").key in expansion.identities
    assert "node-access" not in expansion.crowns, (
        "o Deployment payments-api não é privilegiado; exec nele não deriva nó"
    )


def test_rolebinding_to_clusterrole_does_not_grant_cluster_scope():
    role = Role(
        name="secret-reader",
        kind=CLUSTER_ROLE,
        rules=(Rule(verbs=frozenset({"get"}), resources=frozenset({"secrets"}), api_groups=frozenset({""})),),
    )
    binding = Binding(
        name="ns-scoped",
        kind=ROLE_BINDING,
        namespace="dev",
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="secret-reader",
        subjects=(sa("dev-sa", "dev"),),
    )
    catalog = Catalog([role], [binding], [])
    expansion = expand(catalog, sa("dev-sa", "dev"))

    assert allowed(expansion.grants, "get", "secrets", "dev") is not None
    assert allowed(expansion.grants, "get", "secrets", "kube-system") is None
    assert expansion.crowns == {}


def test_create_rolebindings_escalates_via_cluster_admin():
    catalog = load([str(FIXTURES / "lab")])
    expansion = expand(catalog, sa("ci-runner", "backend"))
    assert "node-access" in expansion.crowns
    assert allowed(expansion.grants, "get", "secrets", "backend") is not None


def test_impersonate_grants_identity():
    role = Role(
        name="impersonator",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"impersonate"}),
                resources=frozenset({"serviceaccounts"}),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="impersonator-binding",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="impersonator",
        subjects=(sa("attacker", "lab"),),
    )
    victim = sa("cluster-admin-sa", "kube-system")
    existing_binding = Binding(
        name="victim-binding",
        kind=ROLE_BINDING,
        namespace="kube-system",
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="impersonator",
        subjects=(victim,),
    )
    catalog = Catalog([role], [binding, existing_binding], [])
    expansion = expand(catalog, sa("attacker", "lab"))
    assert victim.key in expansion.identities
    _, step = expansion.identities[victim.key]
    assert step.primitive == "P9"


def test_shortest_path_is_two_hops():
    catalog = load([str(FIXTURES / "lab")])
    paths = analyze(catalog, sa("api-sa", "backend"))
    assert paths
    shortest = min(paths, key=lambda p: p.depth)
    assert shortest.depth == 2
    assert shortest.steps[0].primitive == "P2"
    assert shortest.crown.key == "secrets:kube-system"


def test_safe_fixture_has_no_escalation():
    catalog = load([str(FIXTURES / "safe")])
    assert analyze(catalog, sa("app-sa", "app")) == []
    assert analyze(catalog, sa("ops-reader", "ops")) == []
