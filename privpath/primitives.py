"""Os primitivos de escalada de privilégio em Kubernetes RBAC.

Cada primitivo é uma regra explícita: dado o conjunto de permissões de um
sujeito, o que ele ganha. Nenhuma heurística escondida — se o analisador erra,
o erro aponta para um primitivo nomeado abaixo.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import Catalog
from .model import (
    CLUSTER_SCOPE,
    SERVICE_ACCOUNT,
    WILDCARD,
    Grant,
    Role,
    Rule,
    Subject,
)

# Recursos que só existem no escopo de cluster. Uma RoleBinding não pode
# concedê-los (é uma das pegadinhas mais comuns de análise de RBAC).
CLUSTER_SCOPED_RESOURCES = {
    "nodes",
    "namespaces",
    "persistentvolumes",
    "clusterroles",
    "clusterrolebindings",
    "customresourcedefinitions",
    "storageclasses",
    "priorityclasses",
    "runtimeclasses",
    "certificatesigningrequests",
    "apiservices",
    "componentstatuses",
    "csidrivers",
    "csinodes",
    "ingressclasses",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
}

WILDCARD_RULE = Rule(
    verbs=frozenset({WILDCARD}),
    api_groups=frozenset({WILDCARD}),
    resources=frozenset({WILDCARD}),
)

RBAC_API_GROUP = "rbac.authorization.k8s.io"

# (recurso, apiGroup) dos workloads que o P5 pode criar. O grupo importa:
# deployments/daemonsets/statefulsets vivem em "apps"; cronjobs/jobs em "batch".
WORKLOAD_CREATORS = (
    ("deployments", "apps"),
    ("daemonsets", "apps"),
    ("statefulsets", "apps"),
    ("cronjobs", "batch"),
    ("jobs", "batch"),
)


@dataclass(frozen=True)
class Crown:
    """O que o atacante quer alcançar."""

    key: str
    label: str
    detail: str


CLUSTER_ADMIN = Crown(
    key="cluster-admin",
    label="controle total do cluster",
    detail="equivalente a cluster-admin (verbos e recursos curinga no escopo do cluster)",
)

SECRETS_KUBE_SYSTEM = Crown(
    key="secrets:kube-system",
    label="leitura de secrets em kube-system",
    detail="tokens de ServiceAccount e credenciais de componentes do control plane",
)

NODE_ACCESS = Crown(
    key="node-access",
    label="acesso ao nó",
    detail="leitura do filesystem do nó e/ou execução em qualquer pod dele",
)


@dataclass(frozen=True)
class Step:
    """Um salto: o que foi feito e qual evidência autoriza."""

    primitive: str
    title: str
    detail: str
    evidence: str

    def __str__(self) -> str:
        return f"[{self.primitive}] {self.title} — {self.detail} (via {self.evidence})"


@dataclass
class Expansion:
    """Resultado de expandir um sujeito por um passo."""

    grants: list[Grant] = field(default_factory=list)
    identities: dict[str, tuple[Subject, Step]] = field(default_factory=dict)
    crowns: dict[str, tuple[Crown, Step]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def allowed(
    grants: list[Grant],
    verb: str,
    resource: str,
    namespace: str | None = None,
    api_group: str = "",
    resource_name: str | None = None,
) -> Grant | None:
    """Primeiro grant que autoriza a ação (cluster-wide vale em qualquer ns).

    Recursos cluster-scoped (nodes, clusterroles, namespaces, ...) só podem ser
    autorizados por grants de escopo de cluster: uma RoleBinding nunca concede
    acesso a eles, mesmo apontando para um ClusterRole que os contenha.
    """
    cluster_only = _is_cluster_scoped_resource(resource)
    for grant in grants:
        if grant.scope != CLUSTER_SCOPE:
            if grant.scope != namespace or cluster_only:
                continue
        if grant.allows(verb, resource, api_group, resource_name):
            return grant
    return None


def _is_cluster_scoped_resource(resource: str) -> bool:
    head = resource.split("/", 1)[0]
    return head in CLUSTER_SCOPED_RESOURCES


def namespaced_rule(rule: Rule) -> Rule | None:
    """Versão de uma regra válida dentro de um namespace; None se nada vale.

    Regras com subrecurso de recurso cluster-scoped (ex.: ``nodes/proxy``)
    também são consideradas cluster-scoped. Regras curinga são mantidas: a
    parte namespaced vale, e ``allowed`` cuida da parte cluster-scoped.
    """
    if rule.non_resource_urls:
        return None  # URLs não-recurso vivem no escopo do cluster
    if not rule.resources:
        return None
    if WILDCARD in rule.resources:
        return rule
    namespaced = {
        resource
        for resource in rule.resources
        if not _is_cluster_scoped_resource(resource)
    }
    if not namespaced:
        return None
    if len(namespaced) == len(rule.resources):
        return rule
    return Rule(
        verbs=rule.verbs,
        api_groups=rule.api_groups,
        resources=frozenset(namespaced),
        resource_names=rule.resource_names,
    )


def _is_cluster_only(rule: Rule) -> bool:
    return namespaced_rule(rule) is None


def _scoped_grants(role: Role, scope: str, why: str) -> list[Grant]:
    grants: list[Grant] = []
    for rule in role.rules:
        if scope != CLUSTER_SCOPE:
            effective = namespaced_rule(rule)
            if effective is None:
                continue
            rule = effective
        grants.append(
            Grant(
                scope=scope,
                rule=rule,
                role_label=str(role),
                binding_label=why,
                source=role.source,
            )
        )
    return grants


def _merge(current: dict[tuple, Grant], incoming: list[Grant]) -> bool:
    """Adiciona grants novos. Devolve True se algo mudou."""
    changed = False
    for grant in incoming:
        key = (grant.scope, grant.rule)
        if key not in current:
            current[key] = grant
            changed = True
    return changed


def _identify(
    expansion: Expansion,
    subject: Subject,
    step: Step,
) -> None:
    expansion.identities.setdefault(subject.key, (subject, step))


def _crownify(expansion: Expansion, crown: Crown, step: Step) -> None:
    expansion.crowns.setdefault(crown.key, (crown, step))


def expand(catalog: Catalog, subject: Subject) -> Expansion:
    """Aplica fechamento de permissões e deriva identidades e crown jewels."""
    expansion = Expansion()
    namespaces = catalog.namespaces() or ["default"]
    grants: dict[tuple, Grant] = {}
    for grant in catalog.grants_for(subject):
        grants[(grant.scope, grant.rule)] = grant

    # Fechamento: o que se pode fazer com o que se ganhou (máx. 4 rodadas).
    for _ in range(4):
        changed = False
        for namespace in namespaces:
            can_bind = (
                allowed(
                    list(grants.values()),
                    "create",
                    "rolebindings",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
                or allowed(
                    list(grants.values()),
                    "bind",
                    "clusterroles",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
                or allowed(
                    list(grants.values()),
                    "escalate",
                    "clusterroles",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
            )
            if can_bind:
                why = f"[P6/P7] pode criar RoleBinding em {namespace}"
                for role in catalog.roles:
                    if role.is_cluster_role:
                        changed |= _merge(grants, _scoped_grants(role, namespace, why))
                    elif role.namespace == namespace:
                        changed |= _merge(grants, _scoped_grants(role, namespace, why))

            can_edit_roles = (
                allowed(
                    list(grants.values()),
                    "update",
                    "roles",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
                or allowed(
                    list(grants.values()),
                    "patch",
                    "roles",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
                or allowed(
                    list(grants.values()),
                    "escalate",
                    "roles",
                    namespace,
                    api_group=RBAC_API_GROUP,
                )
            )
            if can_edit_roles:
                trigger = (
                    allowed(list(grants.values()), "update", "roles", namespace, api_group=RBAC_API_GROUP)
                    or allowed(list(grants.values()), "patch", "roles", namespace, api_group=RBAC_API_GROUP)
                )
                primitive = "P8" if trigger else "P7"
                changed |= _merge(
                    grants,
                    [
                        Grant(
                            scope=namespace,
                            rule=WILDCARD_RULE,
                            role_label="(Role editável)",
                            binding_label=f"[{primitive}] pode editar/elevar Roles em {namespace}",
                        )
                    ],
                )

        if allowed(
            list(grants.values()),
            "create",
            "clusterrolebindings",
            api_group=RBAC_API_GROUP,
        ):
            why = "[P6] pode criar ClusterRoleBinding"
            for role in catalog.roles:
                if role.is_cluster_role:
                    changed |= _merge(grants, _scoped_grants(role, CLUSTER_SCOPE, why))

        can_edit_clusterroles = allowed(
            list(grants.values()),
            "update",
            "clusterroles",
            api_group=RBAC_API_GROUP,
        ) or allowed(
            list(grants.values()),
            "patch",
            "clusterroles",
            api_group=RBAC_API_GROUP,
        )
        if can_edit_clusterroles:
            changed |= _merge(
                grants,
                [
                    Grant(
                        scope=CLUSTER_SCOPE,
                        rule=WILDCARD_RULE,
                        role_label="(ClusterRole editável)",
                        binding_label="[P8] pode editar ClusterRoles",
                    )
                ],
            )

        if not changed:
            break

    expansion.grants = list(grants.values())
    current = expansion.grants

    # --- crown jewels diretos -------------------------------------------
    admin_grant = allowed(current, WILDCARD, WILDCARD)
    if admin_grant is not None and admin_grant.scope == CLUSTER_SCOPE:
        _crownify(
            expansion,
            CLUSTER_ADMIN,
            Step("P0", "já é cluster-admin", "regra curinga no escopo do cluster", admin_grant.evidence),
        )

    for verb in ("get", "list"):
        grant = allowed(current, verb, "secrets", "kube-system")
        if grant is not None:
            _crownify(
                expansion,
                SECRETS_KUBE_SYSTEM,
                Step("P1", f"lê secrets em kube-system ({verb})", "credenciais do control plane", grant.evidence),
            )

    proxy_url = allowed(current, "get", "/nodes/proxy")
    proxy_sub = allowed(current, "get", "nodes/proxy")
    if proxy_url is not None or proxy_sub is not None:
        trigger = proxy_url or proxy_sub
        how = "nonResourceURL /nodes/proxy" if proxy_url else "subrecurso nodes/proxy"
        _crownify(
            expansion,
            NODE_ACCESS,
            Step("P10", f"acessa kubelet ({how})", "fala direto com a kubelet", trigger.evidence),
        )

    # --- ganho de identidade --------------------------------------------
    for namespace in namespaces:
        secret_grant = allowed(current, "get", "secrets", namespace) or allowed(
            current, "list", "secrets", namespace
        )
        if secret_grant is not None:
            for sa_name in catalog.service_accounts_in(namespace):
                target = Subject(kind=SERVICE_ACCOUNT, name=sa_name, namespace=namespace)
                _identify(
                    expansion,
                    target,
                    Step(
                        "P1",
                        f"lê secrets em {namespace}",
                        f"obtém o token de serviceaccount/{sa_name}",
                        secret_grant.evidence,
                    ),
                )

        token_grant = allowed(current, "create", "serviceaccounts/token", namespace)
        if token_grant is not None:
            for sa_name in catalog.service_accounts_in(namespace):
                target = Subject(kind=SERVICE_ACCOUNT, name=sa_name, namespace=namespace)
                _identify(
                    expansion,
                    target,
                    Step(
                        "P3",
                        f"cria token de ServiceAccount em {namespace}",
                        f"forja token de serviceaccount/{sa_name}",
                        token_grant.evidence,
                    ),
                )

        exec_grant = allowed(current, "create", "pods/exec", namespace)
        if exec_grant is not None:
            for workload in catalog.workloads:
                if workload.namespace != namespace:
                    continue
                target = Subject(
                    kind=SERVICE_ACCOUNT,
                    name=workload.service_account,
                    namespace=namespace,
                )
                _identify(
                    expansion,
                    target,
                    Step(
                        "P2",
                        f"executa em pod em {namespace}",
                        f"{workload.label} roda com {workload.sa_label}",
                        exec_grant.evidence,
                    ),
                )

        pod_grant = allowed(current, "create", "pods", namespace)
        workload_creator_grants = [
            allowed(current, "create", resource, namespace, api_group=api_group)
            for resource, api_group in WORKLOAD_CREATORS
        ]
        workload_creator_grants = [
            grant for grant in workload_creator_grants if grant is not None
        ]
        if pod_grant is not None or workload_creator_grants:
            evidence = (pod_grant or workload_creator_grants[0]).evidence
            primitive = "P4" if pod_grant else "P5"
            for sa_name in catalog.service_accounts_in(namespace):
                target = Subject(kind=SERVICE_ACCOUNT, name=sa_name, namespace=namespace)
                _identify(
                    expansion,
                    target,
                    Step(
                        primitive,
                        f"cria pod em {namespace}",
                        f"roda com serviceaccount/{sa_name}",
                        evidence,
                    ),
                )
            _crownify(
                expansion,
                NODE_ACCESS,
                Step(
                    primitive,
                    f"cria pod privilegiado em {namespace}",
                    "hostPath/privileged permitiria montar o filesystem do nó "
                    "(PodSecurity Admission pode bloquear)",
                    evidence,
                ),
            )

    # --- P9 impersonate --------------------------------------------------
    for target in catalog.subjects():
        if target.kind == SERVICE_ACCOUNT:
            resource, namespace = "serviceaccounts", target.namespace
        elif target.kind == "Group":
            resource, namespace = "groups", None
        else:
            resource, namespace = "users", None
        grant = allowed(current, "impersonate", resource, namespace, resource_name=target.name)
        if grant is not None:
            _identify(
                expansion,
                target,
                Step(
                    "P9",
                    f"impersona {resource}",
                    f"vira {target}",
                    grant.evidence,
                ),
            )

    return expansion
