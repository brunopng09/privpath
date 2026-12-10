"""Os primitivos de escalada de privilégio em Kubernetes RBAC.

Cada primitivo é uma regra explícita: dado o conjunto de permissões de um
sujeito, o que ele ganha. Nenhuma heurística escondida — se o analisador erra,
o erro aponta para um primitivo nomeado abaixo.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import Catalog
from .model import (
    CLUSTER_SCOPED_RESOURCES,
    CLUSTER_SCOPE,
    SERVICE_ACCOUNT,
    WILDCARD,
    Grant,
    Role,
    Rule,
    Subject,
    is_cluster_scoped_resource,
)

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
    detail=(
        "equivalente a cluster-admin (verbos, recursos e apiGroups curinga "
        "no escopo do cluster)"
    ),
)

SECRETS_KUBE_SYSTEM = Crown(
    key="secrets:kube-system",
    label="leitura de secrets em kube-system",
    detail=(
        "leitura de Secrets em kube-system; o conteúdo não é carregado pelo "
        "analisador e o impacto depende dos objetos presentes"
    ),
)

NODE_ACCESS = Crown(
    key="node-access",
    label="acesso ao nó",
    detail=(
        "capacidade de ler o filesystem do nó e/ou executar em pods dele "
        "quando o primitivo e as condições de admissão/runtime permitirem"
    ),
)


# Aproximação assumida pelo P6/P7: o motor não verifica se o sujeito pode
# especificamente aquele roleRef (bind/escalate por alvo) nem reproduz a
# prevenção de privilege escalation do RBAC. O grant derivado continua sendo
# útil como hipótese, mas não é prova.
P6_BINDING_ASSUMPTION = (
    "P6 aproxima: assume que quem cria RoleBinding/ClusterRoleBinding pode "
    "escolher qualquer Role/ClusterRole aplicável; bind/escalate por alvo e a "
    "prevenção de privilege escalation do RBAC não são verificados"
)

TOKEN_SECRET_ASSUMPTION = (
    "a leitura de Secrets não prova que exista um Secret de token para essa "
    "ServiceAccount; clusters modernos usam tokens projetados sem Secret legado"
)

POD_SECURITY_ASSUMPTION = (
    "criar pods/workloads não garante acesso ao nó: a admissão e o PodSecurity "
    "Admission podem bloquear hostPath/privileged"
)

P8_ESCALATION_ASSUMPTION = (
    "P8 aproxima: update/patch de Role/ClusterRole não garante acrescentar "
    "permissões além das atuais; a prevenção de privilege escalation do RBAC "
    "exige escalate (ou já possuir todas as permissões adicionadas)"
)

P7_ESCALATE_ONLY_ASSUMPTION = (
    "P7 aproxima: escalate em Roles sem update/patch não permite gravar a Role "
    "elevada; o wildcard derivado é hipótese, não prova"
)

PRIVILEGED_EXEC_ASSUMPTION = (
    "workload marcado como privilegiado; acesso ao nó não é provado — depende "
    "do runtime, do filesystem montado e das políticas de admissão"
)


@dataclass(frozen=True)
class Step:
    """Um salto: o que foi feito e qual evidência autoriza.

    `conditional_reason` é None quando a capacidade é provada pelos grants; é
    preenchido quando o passo depende de uma hipótese (ex.: P6, token legado,
    admissão de pod privilegiado). Consumidores devem exibi-lo como condição.
    """

    primitive: str
    title: str
    detail: str
    evidence: str
    conditional_reason: str | None = None

    @property
    def is_conditional(self) -> bool:
        return self.conditional_reason is not None

    def __str__(self) -> str:
        text = f"[{self.primitive}] {self.title} — {self.detail} (via {self.evidence})"
        if self.conditional_reason:
            text += f" [condicional: {self.conditional_reason}]"
        return text


@dataclass
class Expansion:
    """Resultado de expandir um sujeito por um passo.

    ``identities``/``crowns`` continuam sendo os mapas primários (o primeiro
    passo encontrado por chave), preservando a API e o comportamento default.
    ``identity_alternatives``/``crown_alternatives`` guardam passos adicionais
    para a mesma identidade/crown, sem repetir um ``Step`` idêntico.
    """

    grants: list[Grant] = field(default_factory=list)
    identities: dict[str, tuple[Subject, Step]] = field(default_factory=dict)
    crowns: dict[str, tuple[Crown, Step]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    identity_alternatives: dict[str, list[tuple[Subject, Step]]] = field(
        default_factory=dict
    )
    crown_alternatives: dict[str, list[tuple[Crown, Step]]] = field(
        default_factory=dict
    )

    def identity_candidates(self) -> list[tuple[str, Subject, Step]]:
        """Primário seguido das alternativas distintas, por chave."""
        candidates: list[tuple[str, Subject, Step]] = []
        for key, (subject, step) in self.identities.items():
            candidates.append((key, subject, step))
            for alternative_subject, alternative_step in self.identity_alternatives.get(
                key, ()
            ):
                candidates.append((key, alternative_subject, alternative_step))
        return candidates

    def crown_candidates(self) -> list[tuple[str, Crown, Step]]:
        """Primário seguido das alternativas distintas, por chave."""
        candidates: list[tuple[str, Crown, Step]] = []
        for key, (crown, step) in self.crowns.items():
            candidates.append((key, crown, step))
            for alternative_crown, alternative_step in self.crown_alternatives.get(
                key, ()
            ):
                candidates.append((key, alternative_crown, alternative_step))
        return candidates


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
    cluster_only = is_cluster_scoped_resource(resource)
    for grant in grants:
        if grant.scope != CLUSTER_SCOPE:
            if grant.scope != namespace or cluster_only:
                continue
        if grant.allows(verb, resource, api_group, resource_name):
            return grant
    return None


def _join_conditions(*conditions: str | None) -> str | None:
    """Combina condições sem duplicar; None quando nenhuma se aplica."""
    unique: list[str] = []
    for condition in conditions:
        if condition and condition not in unique:
            unique.append(condition)
    return "; ".join(unique) if unique else None


def _p8_edit_condition(edit_trigger: Grant, escalate: Grant | None) -> str | None:
    """Condição do wildcard sintético do P8.

    `escalate` só resolve a hipótese de escalation prevention quando o próprio
    grant é provado; se veio de P6 (condicional), a condição de P6 é preservada
    e a hipótese de P8 continua explícita.
    """
    escalate_is_proof = escalate is not None and not escalate.is_conditional
    return _join_conditions(
        edit_trigger.conditional_reason,
        escalate.conditional_reason if escalate is not None else None,
        None if escalate_is_proof else P8_ESCALATION_ASSUMPTION,
    )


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
        if not is_cluster_scoped_resource(resource)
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


def _scoped_grants(
    role: Role,
    scope: str,
    why: str,
    conditional_reason: str | None = None,
) -> list[Grant]:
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
                conditional_reason=conditional_reason,
            )
        )
    return grants


def _merge(current: dict[tuple, Grant], incoming: list[Grant]) -> bool:
    """Adiciona grants novos. Devolve True se algo mudou.

    A mesma permissão pode chegar por caminho provado e por aproximação; o
    grant provado substitui o condicional (nunca o contrário).
    """
    changed = False
    for grant in incoming:
        key = (grant.scope, grant.rule)
        existing = current.get(key)
        if existing is None:
            current[key] = grant
            changed = True
        elif existing.is_conditional and not grant.is_conditional:
            current[key] = grant
            changed = True
    return changed


def _identify(
    expansion: Expansion,
    subject: Subject,
    step: Step,
) -> None:
    existing = expansion.identities.get(subject.key)
    if existing is None:
        expansion.identities[subject.key] = (subject, step)
        return
    if existing[1] == step:
        return
    alternatives = expansion.identity_alternatives.setdefault(subject.key, [])
    if any(candidate == step for _, candidate in alternatives):
        return
    alternatives.append((subject, step))


def _crownify(expansion: Expansion, crown: Crown, step: Step) -> None:
    existing = expansion.crowns.get(crown.key)
    if existing is None:
        expansion.crowns[crown.key] = (crown, step)
        return
    if existing[1] == step:
        return
    alternatives = expansion.crown_alternatives.setdefault(crown.key, [])
    if any(candidate == step for _, candidate in alternatives):
        return
    alternatives.append((crown, step))


def _proves_cluster_admin(grant: Grant) -> bool:
    """Cluster-admin só é coroado se UMA regra efetiva cobrir os três eixos.

    Regras distintas não são somadas: a união de permissões não prova
    cobertura de todos os verbos para todos os recursos em todos os apiGroups.
    """
    if grant.scope != CLUSTER_SCOPE:
        return False
    rule = grant.rule
    return (
        WILDCARD in rule.verbs
        and WILDCARD in rule.resources
        and WILDCARD in rule.api_groups
        and not rule.resource_names
    )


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
            # A condição de um trigger condicional contamina o que ele deriva.
            bind_trigger = (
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
            if bind_trigger is not None:
                why = f"[P6/P7] pode criar RoleBinding em {namespace}"
                condition = _join_conditions(
                    bind_trigger.conditional_reason, P6_BINDING_ASSUMPTION
                )
                for role in catalog.roles:
                    if role.is_cluster_role:
                        changed |= _merge(
                            grants,
                            _scoped_grants(role, namespace, why, condition),
                        )
                    elif role.namespace == namespace:
                        changed |= _merge(
                            grants,
                            _scoped_grants(role, namespace, why, condition),
                        )

            edit_trigger = allowed(
                list(grants.values()),
                "update",
                "roles",
                namespace,
                api_group=RBAC_API_GROUP,
            ) or allowed(
                list(grants.values()),
                "patch",
                "roles",
                namespace,
                api_group=RBAC_API_GROUP,
            )
            escalate_role = allowed(
                list(grants.values()),
                "escalate",
                "roles",
                namespace,
                api_group=RBAC_API_GROUP,
            )
            if edit_trigger is not None or escalate_role is not None:
                primitive = "P8" if edit_trigger is not None else "P7"
                if edit_trigger is not None:
                    # Sem escalate provado, a prevenção de privilege escalation
                    # pode impedir acrescentar à Role o que o sujeito não tem.
                    condition = _p8_edit_condition(edit_trigger, escalate_role)
                else:
                    condition = _join_conditions(
                        escalate_role.conditional_reason,
                        P7_ESCALATE_ONLY_ASSUMPTION,
                    )
                changed |= _merge(
                    grants,
                    [
                        Grant(
                            scope=namespace,
                            rule=WILDCARD_RULE,
                            role_label="(Role editável)",
                            binding_label=f"[{primitive}] pode editar/elevar Roles em {namespace}",
                            conditional_reason=condition,
                        )
                    ],
                )

        create_crb = allowed(
            list(grants.values()),
            "create",
            "clusterrolebindings",
            api_group=RBAC_API_GROUP,
        )
        if create_crb is not None:
            why = "[P6] pode criar ClusterRoleBinding"
            condition = _join_conditions(
                create_crb.conditional_reason, P6_BINDING_ASSUMPTION
            )
            for role in catalog.roles:
                if role.is_cluster_role:
                    changed |= _merge(
                        grants, _scoped_grants(role, CLUSTER_SCOPE, why, condition)
                    )

        clusterrole_editor = allowed(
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
        if clusterrole_editor is not None:
            escalate_clusterrole = allowed(
                list(grants.values()),
                "escalate",
                "clusterroles",
                api_group=RBAC_API_GROUP,
            )
            # Sem escalate provado, update/patch de ClusterRole não prova que o
            # RBAC aceitaria acrescentar permissões além das atuais.
            condition = _p8_edit_condition(
                clusterrole_editor, escalate_clusterrole
            )
            changed |= _merge(
                grants,
                [
                    Grant(
                        scope=CLUSTER_SCOPE,
                        rule=WILDCARD_RULE,
                        role_label="(ClusterRole editável)",
                        binding_label="[P8] pode editar ClusterRoles",
                        conditional_reason=condition,
                    )
                ],
            )

        if not changed:
            break

    expansion.grants = list(grants.values())
    current = expansion.grants

    # --- crown jewels diretos -------------------------------------------
    admin_grant = next(
        (grant for grant in current if _proves_cluster_admin(grant)), None
    )
    if admin_grant is not None:
        _crownify(
            expansion,
            CLUSTER_ADMIN,
            Step(
                "P0",
                "já é cluster-admin",
                "regra efetiva com verbos, recursos e apiGroups curinga no "
                "escopo do cluster",
                admin_grant.evidence,
                conditional_reason=admin_grant.conditional_reason,
            ),
        )

    for verb in ("get", "list"):
        grant = allowed(current, verb, "secrets", "kube-system")
        if grant is not None:
            _crownify(
                expansion,
                SECRETS_KUBE_SYSTEM,
                Step(
                    "P1",
                    f"lê secrets em kube-system ({verb})",
                    "lê objetos Secret em kube-system; o conteúdo dos Secrets "
                    "não está no dump analisado",
                    grant.evidence,
                    conditional_reason=grant.conditional_reason,
                ),
            )

    proxy_url = allowed(current, "get", "/nodes/proxy")
    proxy_sub = allowed(current, "get", "nodes/proxy")
    # URL não-recurso primeiro: preserva o default histórico (P10 via URL).
    # O subrecurso fica como alternativa para all_paths.
    for trigger, how in (
        (proxy_url, "nonResourceURL /nodes/proxy"),
        (proxy_sub, "subrecurso nodes/proxy"),
    ):
        if trigger is None:
            continue
        _crownify(
            expansion,
            NODE_ACCESS,
            Step(
                "P10",
                f"acessa kubelet ({how})",
                "fala direto com a kubelet",
                trigger.evidence,
                conditional_reason=trigger.conditional_reason,
            ),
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
                        f"pode obter token de serviceaccount/{sa_name} se houver "
                        "Secret de token legado",
                        secret_grant.evidence,
                        conditional_reason=_join_conditions(
                            secret_grant.conditional_reason,
                            TOKEN_SECRET_ASSUMPTION,
                        ),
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
                        conditional_reason=token_grant.conditional_reason,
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
                        conditional_reason=exec_grant.conditional_reason,
                    ),
                )
                if workload.privileged:
                    _crownify(
                        expansion,
                        NODE_ACCESS,
                        Step(
                            "P2",
                            f"executa em pod privilegiado em {namespace}",
                            f"{workload.label} tem configuração de host "
                            "(hostPath/hostNetwork/hostPID/hostIPC ou container "
                            "privileged); isso pode permitir acesso ao nó",
                            exec_grant.evidence,
                            conditional_reason=_join_conditions(
                                exec_grant.conditional_reason,
                                PRIVILEGED_EXEC_ASSUMPTION,
                            ),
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
        # Ordem default preservada: P4 (pods) primeiro, depois P5 na ordem de
        # WORKLOAD_CREATORS. As demais opções viram alternativas para o modo
        # all_paths; _identify/_crownify deduplicam Steps iguais.
        applicable_grants: list[tuple[str, Grant]] = []
        if pod_grant is not None:
            applicable_grants.append(("P4", pod_grant))
        applicable_grants.extend(
            ("P5", grant) for grant in workload_creator_grants
        )
        if applicable_grants:
            targets = [
                Subject(kind=SERVICE_ACCOUNT, name=sa_name, namespace=namespace)
                for sa_name in catalog.service_accounts_in(namespace)
            ]
            for primitive, grant in applicable_grants:
                for target in targets:
                    _identify(
                        expansion,
                        target,
                        Step(
                            primitive,
                            f"cria pod em {namespace}",
                            f"roda com serviceaccount/{target.name}",
                            grant.evidence,
                            conditional_reason=grant.conditional_reason,
                        ),
                    )
                _crownify(
                    expansion,
                    NODE_ACCESS,
                    Step(
                        primitive,
                        f"pode criar workload com hostPath/privileged em {namespace}",
                        "se admitido, hostPath/privileged poderia montar o "
                        "filesystem do nó e alcançar processos/credenciais do host",
                        grant.evidence,
                        conditional_reason=_join_conditions(
                            grant.conditional_reason,
                            POD_SECURITY_ASSUMPTION,
                        ),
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
                    conditional_reason=grant.conditional_reason,
                ),
            )

    return expansion
