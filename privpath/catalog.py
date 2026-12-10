"""Índice consultável sobre os objetos de RBAC carregados."""

from __future__ import annotations

from collections import defaultdict

from .model import (
    CLUSTER_ROLE,
    CLUSTER_SCOPE,
    ROLE,
    Binding,
    Grant,
    LabelSelector,
    Role,
    Rule,
    Subject,
    Workload,
    is_cluster_scoped_resource,
)


def _union_rules(*groups: tuple[Rule, ...]) -> tuple[Rule, ...]:
    seen: dict[Rule, None] = {}
    for group in groups:
        for rule in group:
            seen[rule] = None
    return tuple(seen)


def _selector_matches(labels: dict[str, str], selector: object) -> bool:
    if isinstance(selector, LabelSelector):
        return selector.matches(labels)
    if isinstance(selector, dict):
        # Compatibilidade com a representação antiga: matchLabels achatado.
        # O parser atual sempre entrega LabelSelector; isto evita AttributeError
        # para quem constrói Role diretamente em código.
        return all(labels.get(key) == value for key, value in selector.items())
    raise ValueError(
        "seletor de agregação inválido: esperado LabelSelector; "
        f"recebido {type(selector).__name__}"
    )


def _aggregation_matches(labels: dict[str, str], selectors: tuple) -> bool:
    """`clusterRoleSelectors` são OR; dentro de cada seletor, AND."""
    return any(_selector_matches(labels, selector) for selector in selectors)


class Catalog:
    """Conjunto de roles, bindings e as consultas derivadas deles."""

    def __init__(
        self,
        roles: list[Role],
        bindings: list[Binding],
        files: list[str],
        workloads: list[Workload] | None = None,
    ) -> None:
        self.roles = roles
        self.bindings = bindings
        self.workloads = list(workloads or [])
        self.files = files
        self.warnings: list[str] = []
        self._role_index: dict[tuple[str, str | None, str], Role] = {}
        self._reindex()
        self._resolve_aggregation()
        self._check_references()

    # ------------------------------------------------------------------ setup

    def _reindex(self) -> None:
        self._role_index = {role.index_key: role for role in self.roles}

    def _resolve_aggregation(self) -> None:
        """Resolve `aggregationRule` de ClusterRoles.

        O Kubernetes recalcula isso dinamicamente; aqui fazemos um ponto fixo
        limitado (5 passadas), o que cobre agregação em um nível e é suficiente
        para o escopo do projeto.
        """
        for _ in range(5):
            changed = False
            for role in self.roles:
                if not role.aggregation_selectors or not role.is_cluster_role:
                    continue
                contributors = [
                    other.rules
                    for other in self.roles
                    if other.is_cluster_role
                    and other is not role
                    and _aggregation_matches(other.labels, role.aggregation_selectors)
                ]
                merged = _union_rules(role.rules, *contributors)
                if merged != role.rules:
                    role.rules = merged
                    changed = True
            if not changed:
                break

    def _check_references(self) -> None:
        for binding in self.bindings:
            if self._lookup_role(binding) is None:
                self.warnings.append(
                    f"{binding} referencia {binding.role_ref_kind}/{binding.role_ref_name}, "
                    "que não está no dump (dump parcial ou referência inválida)."
                )

    # ------------------------------------------------------------------ lookup

    def _lookup_role(self, binding: Binding) -> Role | None:
        if binding.role_ref_kind == CLUSTER_ROLE:
            return self._role_index.get((CLUSTER_ROLE, None, binding.role_ref_name))
        return self._role_index.get((ROLE, binding.namespace, binding.role_ref_name))

    def subjects(self) -> list[Subject]:
        unique: dict[str, Subject] = {}
        for binding in self.bindings:
            for subject in binding.subjects:
                unique[subject.key] = subject
        return sorted(unique.values(), key=lambda s: s.key)

    def namespaces(self) -> list[str]:
        found: set[str] = {role.namespace for role in self.roles if role.namespace}
        found.update(b.namespace for b in self.bindings if b.namespace)
        found.update(w.namespace for w in self.workloads if w.namespace)
        return sorted(found)

    def service_accounts_in(self, namespace: str) -> list[str]:
        """ServiceAccounts conhecidas naquele namespace (via binding ou workload)."""
        names: set[str] = {
            subject.name
            for binding in self.bindings
            if binding.namespace == namespace
            for subject in binding.subjects
            if subject.kind == "ServiceAccount" and subject.namespace == namespace
        }
        names.update(w.service_account for w in self.workloads if w.namespace == namespace)
        return sorted(names)

    def workloads_for_sa(self, namespace: str, service_account: str) -> list[Workload]:
        return [
            w
            for w in self.workloads
            if w.namespace == namespace and w.service_account == service_account
        ]

    def roles_for_namespace(self, namespace: str) -> list[Role]:
        return [r for r in self.roles if r.namespace == namespace]

    def summary(self) -> dict[str, object]:
        by_kind: dict[str, int] = defaultdict(int)
        for role in self.roles:
            by_kind[role.kind] += 1
        for binding in self.bindings:
            by_kind[binding.kind] += 1
        return {
            "files": len(self.files),
            "objects": dict(sorted(by_kind.items())),
            "workloads": len(self.workloads),
            "subjects": len(self.subjects()),
            "namespaces": self.namespaces(),
            "warnings": self.warnings,
        }

    # ------------------------------------------------------------------ grants

    def grants_for(self, subject: Subject) -> list[Grant]:
        """Permissões efetivas do sujeito, com evidência de onde vêm.

        Quando uma RoleBinding referencia um ClusterRole, as permissões valem
        apenas no namespace do binding — regras cluster-scoped (nodes,
        clusterroles, URLs não-recurso, ...) são restringidas para a parte
        namespaced, como o Kubernetes efetiva.
        """
        from .primitives import namespaced_rule

        grants: list[Grant] = []
        for binding in self.bindings:
            if not any(declared.matches(subject) for declared in binding.subjects):
                continue
            role = self._lookup_role(binding)
            if role is None:
                continue
            scope = CLUSTER_SCOPE if binding.is_cluster_binding else (binding.namespace or "")
            for rule in role.rules:
                if scope != CLUSTER_SCOPE and role.is_cluster_role:
                    effective = namespaced_rule(rule)
                    if effective is None:
                        continue
                    rule = effective
                grants.append(
                    Grant(
                        scope=scope,
                        rule=rule,
                        role_label=str(role),
                        binding_label=str(binding),
                        source=role.source or binding.source,
                    )
                )
        return grants

    def can(
        self,
        subject: Subject,
        verb: str,
        resource: str,
        api_group: str = "",
        namespace: str | None = None,
        resource_name: str | None = None,
    ) -> list[Grant]:
        """Grants que autorizam a ação. Lista vazia = negado.

        Um grant cluster-wide vale em qualquer namespace; um grant de namespace
        só vale naquele namespace. Recursos cluster-scoped (nodes,
        nodes/proxy, namespaces, ...) nunca são autorizados por grant de
        namespace, igual a ``primitives.allowed``.
        """
        cluster_only = is_cluster_scoped_resource(resource)
        allowed: list[Grant] = []
        for grant in self.grants_for(subject):
            if grant.scope != CLUSTER_SCOPE:
                if namespace != grant.scope or cluster_only:
                    continue
            if grant.allows(verb, resource, api_group, resource_name):
                allowed.append(grant)
        return allowed
