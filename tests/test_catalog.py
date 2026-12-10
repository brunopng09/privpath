"""Parsing de dump e permissões efetivas (bindings, escopo, agregação)."""

from pathlib import Path

import pytest

from privpath.catalog import Catalog
from privpath.model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    CLUSTER_SCOPE,
    GROUP,
    ROLE,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    Binding,
    LabelSelector,
    LabelSelectorRequirement,
    Role,
    Rule,
    Subject,
)
from privpath.parser import load

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def service_account(name: str, namespace: str) -> Subject:
    return Subject(kind=SERVICE_ACCOUNT, name=name, namespace=namespace)


def test_parses_kubectl_list_wrapper():
    catalog = load([str(FIXTURES / "lab")])
    summary = catalog.summary()
    assert summary["objects"] == {
        "ClusterRole": 2,
        "ClusterRoleBinding": 2,
        "Role": 3,
        "RoleBinding": 3,
    }
    assert summary["namespaces"] == ["backend", "monitoring"]
    assert len(catalog.subjects()) == 6


def test_role_binding_scopes_to_its_namespace():
    catalog = load([str(FIXTURES / "lab")])
    api_sa = service_account("api-sa", "backend")

    allowed = catalog.can(api_sa, "create", "pods/exec", namespace="backend")
    assert allowed, "api-sa deveria poder dar exec em backend"
    assert allowed[0].scope == "backend"

    assert catalog.can(api_sa, "create", "pods/exec", namespace="monitoring") == []
    assert catalog.can(api_sa, "create", "pods") == []


def test_cluster_role_binding_grants_cluster_wide():
    catalog = load([str(FIXTURES / "lab")])
    payments = service_account("payments-admin", "backend")

    for namespace in ("backend", "kube-system", "monitoring"):
        assert catalog.can(payments, "get", "secrets", namespace=namespace)

    grant = catalog.grants_for(payments)[0]
    assert grant.scope == CLUSTER_SCOPE


def test_group_subject_is_queryable():
    catalog = load([str(FIXTURES / "lab")])
    devs = Subject(kind=GROUP, name="devs")
    assert catalog.can(devs, "create", "pods/exec", namespace="backend")


def test_wildcard_cluster_admin_reaches_nodes():
    catalog = load([str(FIXTURES / "lab")])
    platform = service_account("platform-admin", "kube-system")
    assert catalog.can(platform, "delete", "nodes")
    assert catalog.can(platform, "get", "/healthz")


def test_aggregation_rule_pulls_rules_from_labeled_roles():
    catalog = load([str(FIXTURES / "aggregation")])
    auditor = service_account("auditor", "audit")

    assert catalog.can(auditor, "list", "secrets")
    assert catalog.can(auditor, "get", "events")
    assert not catalog.can(auditor, "delete", "secrets")


def test_binding_to_missing_role_warns():
    binding = Binding(
        name="ghost",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind="ClusterRole",
        role_ref_name="nao-existe",
        subjects=(service_account("x", "y"),),
    )
    catalog = Catalog([], [binding], [])
    assert catalog.warnings
    assert "nao-existe" in catalog.warnings[0]


# --------------------------------------------------- escopo cluster-scoped


def test_can_rejects_cluster_scoped_resources_from_namespaced_role():
    """Role/RoleBinding em namespace não autoriza nodes, nodes/proxy, namespaces."""
    subject = service_account("dev-sa", "dev")
    role = Role(
        name="sneaky",
        kind=ROLE,
        namespace="dev",
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                resources=frozenset(
                    {"pods", "nodes", "nodes/proxy", "namespaces", "clusterroles"}
                ),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="sneaky-binding",
        kind=ROLE_BINDING,
        namespace="dev",
        role_ref_kind=ROLE,
        role_ref_name="sneaky",
        subjects=(subject,),
    )
    catalog = Catalog([role], [binding], [])

    assert catalog.can(subject, "get", "pods", namespace="dev")
    for resource in ("nodes", "nodes/proxy", "namespaces", "clusterroles"):
        assert catalog.can(subject, "get", resource, namespace="dev") == [], (
            f"{resource}: RoleBinding namespaced não pode autorizar recurso cluster-scoped"
        )
        assert catalog.can(subject, "get", resource) == []


def test_can_rejects_cluster_scoped_resources_from_rolebinding_to_clusterrole():
    """RoleBinding em ns apontando para ClusterRole não alcança nodes."""
    subject = service_account("dev-sa", "dev")
    role = Role(
        name="mixed",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                resources=frozenset({"pods", "nodes", "nodes/proxy"}),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="mixed-binding",
        kind=ROLE_BINDING,
        namespace="dev",
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="mixed",
        subjects=(subject,),
    )
    catalog = Catalog([role], [binding], [])

    assert catalog.can(subject, "get", "pods", namespace="dev")
    for resource in ("nodes", "nodes/proxy"):
        assert catalog.can(subject, "get", resource, namespace="dev") == []


def test_can_rejects_cluster_scoped_resources_from_namespaced_wildcard():
    """Mesmo resources: ["*"] numa Role não alcança nodes no Catalog.can."""
    subject = service_account("dev-sa", "dev")
    role = Role(
        name="wildcard-ns",
        kind=ROLE,
        namespace="dev",
        rules=(
            Rule(
                verbs=frozenset({"*"}),
                resources=frozenset({"*"}),
                api_groups=frozenset({"*"}),
            ),
        ),
    )
    binding = Binding(
        name="wildcard-ns-binding",
        kind=ROLE_BINDING,
        namespace="dev",
        role_ref_kind=ROLE,
        role_ref_name="wildcard-ns",
        subjects=(subject,),
    )
    catalog = Catalog([role], [binding], [])

    assert catalog.can(subject, "create", "pods", namespace="dev")
    assert catalog.can(subject, "get", "nodes", namespace="dev") == []
    assert catalog.can(subject, "get", "nodes/proxy", namespace="dev") == []


def test_can_allows_cluster_scoped_resources_from_cluster_binding():
    """ClusterRoleBinding continua autorizando recursos cluster-scoped."""
    subject = service_account("ops-sa", "ops")
    role = Role(
        name="node-admin",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                resources=frozenset({"nodes", "nodes/proxy", "namespaces"}),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="node-admin-binding",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="node-admin",
        subjects=(subject,),
    )
    catalog = Catalog([role], [binding], [])

    for resource in ("nodes", "nodes/proxy", "namespaces"):
        grants = catalog.can(subject, "get", resource)
        assert grants, f"{resource}: ClusterRoleBinding deve continuar valendo"
        assert grants[0].scope == CLUSTER_SCOPE


# ------------------------------------------------------- agregação de roles


def _aggregate(name: str, *selectors: LabelSelector) -> Role:
    return Role(
        name=name,
        kind=CLUSTER_ROLE,
        aggregation_selectors=tuple(selectors),
    )


def _contributor(name: str, labels: dict[str, str], resource: str) -> Role:
    return Role(
        name=name,
        kind=CLUSTER_ROLE,
        labels=labels,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                resources=frozenset({resource}),
                api_groups=frozenset({""}),
            ),
        ),
    )


def _binding_to(name: str, subject: Subject) -> Binding:
    return Binding(
        name=f"{name}-binding",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name=name,
        subjects=(subject,),
    )


def test_aggregation_selectors_are_or():
    """clusterRoleSelectors são alternativas: casar qualquer um agrega."""
    auditor = service_account("auditor", "audit")
    aggregate = _aggregate(
        "audit",
        LabelSelector(match_labels=(("team", "audit"),)),
        LabelSelector(match_labels=(("scope", "global"),)),
    )
    by_team = _contributor("by-team", {"team": "audit"}, "secrets")
    by_scope = _contributor("by-scope", {"scope": "global"}, "events")
    unrelated = _contributor("unrelated", {"team": "dev"}, "configmaps")
    catalog = Catalog(
        [aggregate, by_team, by_scope, unrelated],
        [_binding_to("audit", auditor)],
        [],
    )

    assert catalog.can(auditor, "get", "secrets"), "primeiro seletor deve agregar"
    assert catalog.can(auditor, "get", "events"), "segundo seletor deve agregar"
    assert catalog.can(auditor, "get", "configmaps") == [], (
        "role sem label correspondente não pode ser agregada"
    )


def test_aggregation_match_labels_are_and():
    """Dentro de um seletor, todas as matchLabels precisam casar."""
    auditor = service_account("auditor", "audit")
    aggregate = _aggregate(
        "audit",
        LabelSelector(match_labels=(("team", "audit"), ("env", "prod"))),
    )
    only_team = _contributor("only-team", {"team": "audit"}, "secrets")
    full_match = _contributor("full", {"team": "audit", "env": "prod"}, "events")
    catalog = Catalog(
        [aggregate, only_team, full_match],
        [_binding_to("audit", auditor)],
        [],
    )

    assert catalog.can(auditor, "get", "secrets") == [], (
        "casar só uma das matchLabels não pode agregar"
    )
    assert catalog.can(auditor, "get", "events"), "matchLabels completas devem agregar"


@pytest.mark.parametrize(
    ("requirement", "matching_labels", "nonmatching_labels"),
    [
        (
            LabelSelectorRequirement("env", "In", ("prod", "staging")),
            {"env": "prod"},
            {"env": "dev"},
        ),
        (
            LabelSelectorRequirement("env", "NotIn", ("dev",)),
            {"env": "prod"},
            {"env": "dev"},
        ),
        (
            LabelSelectorRequirement("tier", "Exists"),
            {"tier": "backend"},
            {},
        ),
        (
            LabelSelectorRequirement("legacy", "DoesNotExist"),
            {},
            {"legacy": "true"},
        ),
    ],
)
def test_aggregation_match_expressions_operators(
    requirement: LabelSelectorRequirement,
    matching_labels: dict[str, str],
    nonmatching_labels: dict[str, str],
) -> None:
    """Os quatro operadores de matchExpressions são aplicados na agregação."""
    auditor = service_account("auditor", "audit")
    aggregate = _aggregate(
        "audit",
        LabelSelector(match_expressions=(requirement,)),
    )
    matching = _contributor("matching", matching_labels, "secrets")
    nonmatching = _contributor("nonmatching", nonmatching_labels, "events")
    catalog = Catalog(
        [aggregate, matching, nonmatching],
        [_binding_to("audit", auditor)],
        [],
    )

    assert catalog.can(auditor, "get", "secrets"), (
        f"{requirement.operator}: labels {matching_labels} deveriam casar"
    )
    assert catalog.can(auditor, "get", "events") == [], (
        f"{requirement.operator}: labels {nonmatching_labels} não deveriam casar"
    )
