"""Testes unitários de cada primitivo, com cenários montados em código.

Cada teste nomeia o primitivo (P2..P10) no docstring e nas mensagens de
assert, para que uma falha aponte para a regra do motor que quebrou. Nada aqui
carrega YAML: Role/Binding/Workload/Catalog são construídos diretamente.
"""

from __future__ import annotations

import pytest

from privpath.catalog import Catalog
from privpath.model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    CLUSTER_SCOPE,
    ROLE,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    WILDCARD,
    Binding,
    Role,
    Rule,
    Subject,
    Workload,
)
from privpath.primitives import allowed, expand

RBAC = "rbac.authorization.k8s.io"


# --------------------------------------------------------------------- helpers


def sa(name: str, namespace: str) -> Subject:
    return Subject(kind=SERVICE_ACCOUNT, name=name, namespace=namespace)


def rule(
    verbs: tuple[str, ...] | set[str] = (),
    resources: tuple[str, ...] | set[str] = (),
    *,
    api_groups: tuple[str, ...] | set[str] = ("",),
    resource_names: tuple[str, ...] | set[str] = (),
    non_resource_urls: tuple[str, ...] | set[str] = (),
) -> Rule:
    return Rule(
        verbs=frozenset(verbs),
        resources=frozenset(resources),
        api_groups=frozenset(api_groups),
        resource_names=frozenset(resource_names),
        non_resource_urls=frozenset(non_resource_urls),
    )


def namespaced_role(name: str, namespace: str, *rules: Rule) -> Role:
    return Role(name=name, kind=ROLE, namespace=namespace, rules=tuple(rules))


def cluster_role(name: str, *rules: Rule) -> Role:
    return Role(name=name, kind=CLUSTER_ROLE, rules=tuple(rules))


def role_binding(name: str, namespace: str, role: Role, *subjects: Subject) -> Binding:
    return Binding(
        name=name,
        kind=ROLE_BINDING,
        namespace=namespace,
        role_ref_kind=ROLE,
        role_ref_name=role.name,
        subjects=tuple(subjects),
    )


def cluster_binding(name: str, role: Role, *subjects: Subject) -> Binding:
    return Binding(
        name=name,
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name=role.name,
        subjects=tuple(subjects),
    )


def catalog_of(
    roles: list[Role],
    bindings: list[Binding],
    workloads: list[Workload] | None = None,
) -> Catalog:
    return Catalog(roles, bindings, [], workloads)


# ------------------------------------------------------------------------ P3


def test_p3_create_serviceaccount_token_identifies_sas_in_namespace():
    """P3: create serviceaccounts/token entrega token das SAs do namespace."""
    token_creator = namespaced_role(
        "token-creator",
        "team-a",
        rule(("create",), ("serviceaccounts/token",)),
    )
    binding = role_binding(
        "token-creator-binding", "team-a", token_creator, sa("attacker", "team-a")
    )
    # A SA alvo é conhecida porque aparece como subject de outro binding no ns.
    inventory_role = namespaced_role(
        "inventory", "team-a", rule(("get",), ("configmaps",))
    )
    inventory_binding = role_binding(
        "payments-sa-binding", "team-a", inventory_role, sa("payments-sa", "team-a")
    )

    expansion = expand(
        catalog_of([token_creator, inventory_role], [binding, inventory_binding]),
        sa("attacker", "team-a"),
    )

    target = sa("payments-sa", "team-a")
    assert target.key in expansion.identities, (
        "P3: create serviceaccounts/token no ns deve forjar token das SAs daquele ns"
    )
    _, step = expansion.identities[target.key]
    assert step.primitive == "P3", "P3: o passo de identidade deve ser atribuído ao primitivo P3"
    assert "token" in step.detail


def test_p3_token_permission_does_not_cross_namespace():
    """P3 escopo: token criado em team-a não identifica SA de team-b."""
    token_creator = namespaced_role(
        "token-creator",
        "team-a",
        rule(("create",), ("serviceaccounts/token",)),
    )
    binding = role_binding(
        "token-creator-binding", "team-a", token_creator, sa("attacker", "team-a")
    )
    local_workload = Workload(
        kind="Deployment",
        name="local",
        namespace="team-a",
        service_account="local-sa",
    )
    foreign_workload = Workload(
        kind="Deployment",
        name="foreign",
        namespace="team-b",
        service_account="foreign-sa",
    )

    expansion = expand(
        catalog_of([token_creator], [binding], [local_workload, foreign_workload]),
        sa("attacker", "team-a"),
    )

    local = sa("local-sa", "team-a")
    assert local.key in expansion.identities, (
        "P3 deve disparar no namespace em que o verbo foi concedido"
    )
    assert expansion.identities[local.key][1].primitive == "P3"
    assert sa("foreign-sa", "team-b").key not in expansion.identities, (
        "P3 escopo: token em team-a não pode dar identidade de SA em team-b"
    )


# ------------------------------------------------------------------------ P5


@pytest.mark.parametrize(
    ("resource", "api_group", "kind"),
    [
        ("deployments", "apps", "Deployment"),
        ("daemonsets", "apps", "DaemonSet"),
        ("statefulsets", "apps", "StatefulSet"),
        ("cronjobs", "batch", "CronJob"),
        ("jobs", "batch", "Job"),
    ],
)
def test_p5_create_workload_identifies_target_workload_sa(
    resource: str, api_group: str, kind: str
) -> None:
    """P5: create de workload no ns identifica a SA que roda o workload alvo."""
    creator = namespaced_role(
        "workload-creator",
        "team-a",
        rule(("create",), (resource,), api_groups=(api_group,)),
    )
    binding = role_binding(
        "workload-creator-binding", "team-a", creator, sa("attacker", "team-a")
    )
    workload = Workload(
        kind=kind,
        name="victim",
        namespace="team-a",
        service_account="victim-sa",
    )

    expansion = expand(catalog_of([creator], [binding], [workload]), sa("attacker", "team-a"))

    target = sa("victim-sa", "team-a")
    assert target.key in expansion.identities, (
        f"P5: create {resource} (apiGroup {api_group}) deve identificar a SA do workload alvo"
    )
    _, step = expansion.identities[target.key]
    assert step.primitive == "P5", "P5: o passo de identidade deve ser atribuído ao primitivo P5"


# ------------------------------------------------------------------------ P7


@pytest.mark.parametrize("verb", ["bind", "escalate"])
def test_p7_bind_or_escalate_on_clusterroles_exposes_target_role_permissions(verb: str) -> None:
    """P7: bind/escalate em clusterroles faz as permissões da role alvo aparecerem."""
    attacker_role = cluster_role(
        "rbac-binder",
        rule((verb,), ("clusterroles",), api_groups=(RBAC,)),
    )
    attacker_binding = cluster_binding(
        "rbac-binder-binding", attacker_role, sa("attacker", "team-a")
    )
    target = cluster_role("target", rule(("get",), ("secrets",)))
    # Um Role namespaced ancora team-a; sem ele o catálogo só teria o fallback "default".
    anchor = namespaced_role("anchor", "team-a", rule(("get",), ("configmaps",)))

    expansion = expand(
        catalog_of([attacker_role, target, anchor], [attacker_binding]),
        sa("attacker", "team-a"),
    )

    grant = allowed(expansion.grants, "get", "secrets", "team-a")
    assert grant is not None, (
        f"P7 ({verb}): permissões da ClusterRole alvo deveriam entrar nos grants"
    )
    assert "target" in grant.role_label, "P7: o grant deve apontar para a role alvo"


def test_p7_without_bind_or_create_rolebindings_does_not_expose_target_role() -> None:
    """P7 negativo: sem bind/escalate e sem create rolebindings, a role alvo não vaza."""
    attacker_role = namespaced_role("viewer", "team-a", rule(("get",), ("pods",)))
    binding = role_binding("viewer-binding", "team-a", attacker_role, sa("attacker", "team-a"))
    target = namespaced_role("target", "team-a", rule(("get",), ("secrets",)))

    expansion = expand(
        catalog_of([attacker_role, target], [binding]), sa("attacker", "team-a")
    )

    assert allowed(expansion.grants, "get", "secrets", "team-a") is None, (
        "P7 negativo: sem bind/escalate nem create rolebindings, a role alvo não pode vazar"
    )
    assert all("target" not in grant.role_label for grant in expansion.grants)


# ------------------------------------------------------------------------ P8


@pytest.mark.parametrize("verb", ["update", "patch"])
def test_p8_update_or_patch_roles_grants_namespaced_wildcard(verb: str) -> None:
    """P8: update/patch em roles do ns cria grant curinga restrito àquele ns."""
    editor = namespaced_role(
        "role-editor",
        "team-a",
        rule((verb,), ("roles",), api_groups=(RBAC,)),
    )
    binding = role_binding("role-editor-binding", "team-a", editor, sa("attacker", "team-a"))

    expansion = expand(catalog_of([editor], [binding]), sa("attacker", "team-a"))

    wildcards = [
        grant
        for grant in expansion.grants
        if grant.scope == "team-a"
        and grant.rule.verbs == frozenset({WILDCARD})
        and grant.rule.resources == frozenset({WILDCARD})
    ]
    assert wildcards, f"P8 ({verb}): editar Roles deve criar um grant curinga no namespace"
    assert wildcards[0].binding_label.startswith("[P8]")
    assert allowed(expansion.grants, "create", "pods", "team-a") is not None, (
        "P8: o curinga namespaced deve valer em team-a"
    )
    assert allowed(expansion.grants, "create", "pods", "team-b") is None, (
        "P8: editar Roles em team-a não pode valer em team-b"
    )
    assert "cluster-admin" not in expansion.crowns, (
        "P8 em Role é namespaced: não deve virar cluster-admin"
    )


@pytest.mark.parametrize("verb", ["update", "patch"])
def test_p8_update_or_patch_clusterroles_grants_cluster_wide_wildcard(verb: str) -> None:
    """P8: update/patch em clusterroles cria grant curinga cluster-wide."""
    editor = cluster_role(
        "clusterrole-editor",
        rule((verb,), ("clusterroles",), api_groups=(RBAC,)),
    )
    binding = cluster_binding("clusterrole-editor-binding", editor, sa("attacker", "team-a"))

    expansion = expand(catalog_of([editor], [binding]), sa("attacker", "team-a"))

    wildcards = [
        grant
        for grant in expansion.grants
        if grant.scope == CLUSTER_SCOPE
        and grant.rule.verbs == frozenset({WILDCARD})
        and grant.rule.resources == frozenset({WILDCARD})
    ]
    assert wildcards, (
        f"P8 ({verb}): editar ClusterRoles deve criar um grant curinga cluster-wide"
    )
    assert wildcards[0].binding_label.startswith("[P8]")
    assert allowed(expansion.grants, "delete", "nodes") is not None, (
        "P8: o curinga cluster-wide deve alcançar recursos de cluster"
    )
    assert allowed(expansion.grants, "get", "secrets", "kube-system") is not None
    assert "cluster-admin" in expansion.crowns, (
        "P8: curinga cluster-wide deve produzir o crown cluster-admin"
    )


# ----------------------------------------------------------------------- P10


def test_p10_get_nodes_proxy_yields_node_access_crown() -> None:
    """P10: get em /nodes/proxy alcança o crown node-access."""
    proxy_reader = cluster_role(
        "proxy-reader",
        rule(("get",), non_resource_urls=("/nodes/proxy",)),
    )
    binding = cluster_binding(
        "proxy-reader-binding", proxy_reader, sa("attacker", "team-a")
    )

    expansion = expand(catalog_of([proxy_reader], [binding]), sa("attacker", "team-a"))

    assert "node-access" in expansion.crowns, (
        "P10: get /nodes/proxy deve alcançar o crown node-access"
    )
    _, step = expansion.crowns["node-access"]
    assert step.primitive == "P10", "P10: o crown deve ser atribuído ao primitivo P10"
    assert "nodes/proxy" in step.title


def test_p10_nodes_proxy_requires_get_verb() -> None:
    """P10 negativo: outro verbo em /nodes/proxy não dá acesso ao nó."""
    proxy_writer = cluster_role(
        "proxy-writer",
        rule(("post",), non_resource_urls=("/nodes/proxy",)),
    )
    binding = cluster_binding(
        "proxy-writer-binding", proxy_writer, sa("attacker", "team-a")
    )

    expansion = expand(catalog_of([proxy_writer], [binding]), sa("attacker", "team-a"))

    assert expansion.crowns == {}, "P10: POST /nodes/proxy não é leitura do nó"


# --------------------------------------------------------- negativos de escopo


def test_p4_create_pods_does_not_identify_sas_from_other_namespaces() -> None:
    """P4 escopo: create pods em team-x não dá identidade de SA de team-y."""
    pod_maker = namespaced_role("pod-maker", "team-x", rule(("create",), ("pods",)))
    binding = role_binding("pod-maker-binding", "team-x", pod_maker, sa("attacker", "team-x"))
    workloads = [
        Workload(kind="Pod", name="local", namespace="team-x", service_account="local-sa"),
        Workload(kind="Pod", name="foreign", namespace="team-y", service_account="foreign-sa"),
    ]

    expansion = expand(
        catalog_of([pod_maker], [binding], workloads), sa("attacker", "team-x")
    )

    local = sa("local-sa", "team-x")
    foreign = sa("foreign-sa", "team-y")
    assert local.key in expansion.identities, "P4: a SA do próprio ns deve ser identificada"
    assert expansion.identities[local.key][1].primitive == "P4"
    assert foreign.key not in expansion.identities, (
        "P4 escopo: pods em team-x não podem dar identidade de SA em team-y"
    )
    assert allowed(expansion.grants, "create", "pods", "team-y") is None, (
        "P4 escopo: o grant de create pods não pode valer em team-y"
    )


def test_p2_exec_without_workload_yields_no_identity() -> None:
    """P2 sem alvo: pods/exec em ns sem workload não deriva identidade."""
    execer = namespaced_role("execer", "empty-ns", rule(("create",), ("pods/exec",)))
    binding = role_binding("execer-binding", "empty-ns", execer, sa("attacker", "empty-ns"))

    expansion = expand(catalog_of([execer], [binding]), sa("attacker", "empty-ns"))

    assert expansion.identities == {}, (
        "P2 sem alvo: pods/exec em ns sem workload não pode derivar identidade"
    )
    assert expansion.crowns == {}


def test_p6_create_rolebindings_does_not_grant_cluster_scoped_resources() -> None:
    """P6 escopo: rebobinar ClusterRole em ns N não concede recursos cluster-scoped."""
    rbac_writer = namespaced_role(
        "rbac-writer",
        "team-a",
        rule(("create",), ("rolebindings",), api_groups=(RBAC,)),
    )
    binding = role_binding("rbac-writer-binding", "team-a", rbac_writer, sa("attacker", "team-a"))
    target = cluster_role(
        "target",
        rule(("get",), ("nodes",)),
        rule(("get",), ("configmaps",)),
    )

    expansion = expand(
        catalog_of([rbac_writer, target], [binding]), sa("attacker", "team-a")
    )

    assert allowed(expansion.grants, "get", "configmaps", "team-a") is not None, (
        "P6 deve rebobinar as regras namespaced da ClusterRole alvo"
    )
    for namespace in ("team-a", "team-b", "default", None):
        assert allowed(expansion.grants, "get", "nodes", namespace) is None, (
            f"P6 escopo: nodes (cluster-scoped) não pode valer em {namespace}"
        )
    assert all("nodes" not in grant.rule.resources for grant in expansion.grants)


# ------------------------------------------------------------- resourceNames


def test_resource_names_do_not_authorize_other_secrets_in_derived_grants() -> None:
    """resourceNames: get secrets [a] não vira permissão sobre o secret b."""
    named_reader = namespaced_role(
        "named-reader",
        "team-a",
        rule(("get",), ("secrets",), resource_names=("allowed-secret",)),
    )
    binding = role_binding("named-reader-binding", "team-a", named_reader, sa("attacker", "team-a"))

    expansion = expand(catalog_of([named_reader], [binding]), sa("attacker", "team-a"))

    assert expansion.grants, "o grant base deve existir para o teste ser significativo"
    assert (
        allowed(
            expansion.grants,
            "get",
            "secrets",
            "team-a",
            resource_name="allowed-secret",
        )
        is not None
    ), "resourceNames: o secret listado deve ser autorizado"
    assert (
        allowed(
            expansion.grants,
            "get",
            "secrets",
            "team-a",
            resource_name="other-secret",
        )
        is None
    ), "resourceNames: secret fora da lista não pode ser autorizado"
    assert allowed(expansion.grants, "get", "secrets", "team-a") is None, (
        "resourceNames: consulta sem nome não casa a lista"
    )
    assert all(
        grant.allows("get", "secrets", "", resource_name="other-secret") is False
        for grant in expansion.grants
    )
