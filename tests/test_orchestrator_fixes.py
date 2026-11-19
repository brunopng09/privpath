"""Regressões dos defeitos encontrados na revisão da Fase 2.

Cada teste corresponde a um problema confirmado por probe independente:
1. RoleBinding direto para ClusterRole não concede recursos cluster-scoped.
2. Regra mista rebobinada para namespace não vaza a parte cluster-scoped.
3. Grant curinga namespaced não autoriza recurso cluster-scoped.
4. P10 também dispara via subrecurso nodes/proxy (e só cluster-wide).
5. P7: escalate em roles namespaced eleva a permissão no namespace.
"""

from privpath.catalog import Catalog
from privpath.engine import analyze
from privpath.model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    ROLE,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    Binding,
    Role,
    Rule,
    Subject,
)
from privpath.primitives import allowed, expand


def sa(name: str, namespace: str) -> Subject:
    return Subject(kind=SERVICE_ACCOUNT, name=name, namespace=namespace)


MIXED_RULE = Rule(
    verbs=frozenset({"get"}),
    resources=frozenset({"nodes", "configmaps"}),
    api_groups=frozenset({""}),
)

mixed_role = Role(name="mixed", kind=CLUSTER_ROLE, rules=(MIXED_RULE,))


def test_bug2_rolebinding_direct_to_clusterrole_no_cluster_scoped():
    binding = Binding(
        name="direct",
        kind=ROLE_BINDING,
        namespace="team-a",
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="mixed",
        subjects=(sa("victim", "team-a"),),
    )
    catalog = Catalog([mixed_role], [binding], [])
    grants = catalog.grants_for(sa("victim", "team-a"))

    assert allowed(grants, "get", "configmaps", "team-a") is not None
    assert allowed(grants, "get", "nodes", "team-a") is None
    assert allowed(grants, "get", "nodes") is None


def test_bug1_mixed_rule_rewound_to_namespace_does_not_leak_nodes():
    trigger = Role(
        name="binder",
        kind=ROLE,
        namespace="team-a",
        rules=(
            Rule(
                verbs=frozenset({"create"}),
                resources=frozenset({"rolebindings"}),
                api_groups=frozenset({"rbac.authorization.k8s.io"}),
            ),
        ),
    )
    binding = Binding(
        name="binder-binding",
        kind=ROLE_BINDING,
        namespace="team-a",
        role_ref_kind=ROLE,
        role_ref_name="binder",
        subjects=(sa("attacker", "team-a"),),
    )
    catalog = Catalog([mixed_role, trigger], [binding], [])
    expansion = expand(catalog, sa("attacker", "team-a"))

    assert allowed(expansion.grants, "get", "configmaps", "team-a") is not None
    assert allowed(expansion.grants, "get", "nodes", "team-a") is None


def test_wildcard_namespaced_grant_never_authorizes_nodes():
    admin_role = Role(
        name="cluster-admin",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"*"}),
                resources=frozenset({"*"}),
                api_groups=frozenset({"*"}),
            ),
        ),
    )
    trigger = Role(
        name="binder",
        kind=ROLE,
        namespace="prod",
        rules=(
            Rule(
                verbs=frozenset({"create"}),
                resources=frozenset({"rolebindings"}),
                api_groups=frozenset({"rbac.authorization.k8s.io"}),
            ),
        ),
    )
    binding = Binding(
        name="binder-binding",
        kind=ROLE_BINDING,
        namespace="prod",
        role_ref_kind=ROLE,
        role_ref_name="binder",
        subjects=(sa("attacker", "prod"),),
    )
    catalog = Catalog([admin_role, trigger], [binding], [])
    expansion = expand(catalog, sa("attacker", "prod"))

    assert allowed(expansion.grants, "create", "pods", "prod") is not None
    assert allowed(expansion.grants, "get", "nodes", "prod") is None
    # crown cluster-admin NÃO pode aparecer via RoleBinding namespaced
    assert "cluster-admin" not in expansion.crowns


def test_p10_nodes_proxy_subresource_cluster_wide():
    proxy_role = Role(
        name="node-proxy",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get", "create", "update"}),
                resources=frozenset({"nodes/proxy"}),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="proxy-binding",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="node-proxy",
        subjects=(sa("proxy-sa", "ops"),),
    )
    catalog = Catalog([proxy_role], [binding], [])
    expansion = expand(catalog, sa("proxy-sa", "ops"))

    assert "node-access" in expansion.crowns
    _, step = expansion.crowns["node-access"]
    assert step.primitive == "P10"
    assert "nodes/proxy" in step.title


def test_p10_nodes_proxy_subresource_namespaced_is_not_enough():
    proxy_role = Role(
        name="node-proxy",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                resources=frozenset({"nodes/proxy"}),
                api_groups=frozenset({""}),
            ),
        ),
    )
    binding = Binding(
        name="proxy-binding",
        kind=ROLE_BINDING,
        namespace="ops",
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="node-proxy",
        subjects=(sa("proxy-sa", "ops"),),
    )
    catalog = Catalog([proxy_role], [binding], [])
    expansion = expand(catalog, sa("proxy-sa", "ops"))

    assert "node-access" not in expansion.crowns


def test_p7_escalate_roles_elevates_namespaced_permissions():
    target = Role(
        name="powerful",
        kind=ROLE,
        namespace="team-a",
        rules=(Rule(verbs=frozenset({"get"}), resources=frozenset({"secrets"}), api_groups=frozenset({""})),),
    )
    escalator = Role(
        name="escalator",
        kind=ROLE,
        namespace="team-a",
        rules=(
            Rule(
                verbs=frozenset({"escalate"}),
                resources=frozenset({"roles"}),
                api_groups=frozenset({"rbac.authorization.k8s.io"}),
            ),
        ),
    )
    binding = Binding(
        name="escalator-binding",
        kind=ROLE_BINDING,
        namespace="team-a",
        role_ref_kind=ROLE,
        role_ref_name="escalator",
        subjects=(sa("b-sa", "team-a"),),
    )
    catalog = Catalog([target, escalator], [binding], [])
    expansion = expand(catalog, sa("b-sa", "team-a"))

    assert allowed(expansion.grants, "get", "secrets", "team-a") is not None
    assert allowed(expansion.grants, "get", "secrets", "team-b") is None
