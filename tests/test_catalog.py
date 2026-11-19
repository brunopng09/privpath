"""Parsing de dump e permissões efetivas (bindings, escopo, agregação)."""

from pathlib import Path

from privpath.catalog import Catalog
from privpath.model import (
    CLUSTER_ROLE_BINDING,
    CLUSTER_SCOPE,
    GROUP,
    SERVICE_ACCOUNT,
    Binding,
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
