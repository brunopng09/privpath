"""Modelo de dados do RBAC e a semântica de matching de regras.

Este módulo é deliberadamente puro: nada de I/O, nada de LLM. Toda a
interpretação de política vive aqui e é testada uma regra por vez.
"""

from __future__ import annotations

from dataclasses import dataclass, field

WILDCARD = "*"
CLUSTER_SCOPE = "cluster"

USER = "User"
GROUP = "Group"
SERVICE_ACCOUNT = "ServiceAccount"

ROLE = "Role"
CLUSTER_ROLE = "ClusterRole"
ROLE_BINDING = "RoleBinding"
CLUSTER_ROLE_BINDING = "ClusterRoleBinding"


@dataclass(frozen=True)
class Subject:
    """Uma identidade sujeita a RBAC."""

    kind: str
    name: str
    namespace: str | None = None

    @property
    def key(self) -> str:
        if self.kind == SERVICE_ACCOUNT:
            return f"{SERVICE_ACCOUNT}:{self.namespace or '?'}:{self.name}"
        return f"{self.kind}:{self.name}"

    def __str__(self) -> str:
        if self.kind == SERVICE_ACCOUNT:
            return f"serviceaccount/{self.name} (ns {self.namespace or '?'})"
        return f"{self.kind.lower()}/{self.name}"

    def matches(self, other: "Subject") -> bool:
        """True se `self` (sujeito declarado num binding) cobre `other` (consulta)."""
        if self.kind != other.kind or self.name != other.name:
            return False
        if other.kind == SERVICE_ACCOUNT:
            return self.namespace == other.namespace
        return True


@dataclass(frozen=True)
class Rule:
    """Uma regra de Role/ClusterRole, como está escrita no YAML."""

    verbs: frozenset[str] = frozenset()
    api_groups: frozenset[str] = frozenset()
    resources: frozenset[str] = frozenset()
    resource_names: frozenset[str] = frozenset()
    non_resource_urls: frozenset[str] = frozenset()

    def covers(
        self,
        verb: str,
        resource: str,
        api_group: str = "",
        resource_name: str | None = None,
    ) -> bool:
        """A regra autoriza `verb` sobre `resource`?

        `resource` pode ser um nome de recurso ("pods"), um subrecurso
        ("pods/exec") ou um caminho não-recurso ("/healthz").
        """
        if not self._verb_ok(verb):
            return False

        if resource.startswith("/"):
            return self._url_ok(resource)

        if not self._group_ok(api_group):
            return False
        if not self._resource_ok(resource):
            return False
        if self.resource_names and resource_name not in self.resource_names:
            return False
        return True

    def _verb_ok(self, verb: str) -> bool:
        return WILDCARD in self.verbs or verb in self.verbs

    def _group_ok(self, api_group: str) -> bool:
        return WILDCARD in self.api_groups or api_group in self.api_groups

    def _resource_ok(self, resource: str) -> bool:
        if WILDCARD in self.resources or resource in self.resources:
            return True
        head, _, _sub = resource.partition("/")
        if head and head != resource:
            return f"{head}/{WILDCARD}" in self.resources
        return False

    def _url_ok(self, url: str) -> bool:
        for allowed in self.non_resource_urls:
            if allowed == WILDCARD or allowed == url:
                return True
            if allowed.endswith(WILDCARD) and url.startswith(allowed[:-1]):
                return True
        return False


@dataclass
class Role:
    """Role (namespaced) ou ClusterRole (cluster-scoped)."""

    name: str
    kind: str
    rules: tuple[Rule, ...] = ()
    namespace: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    aggregation_selectors: tuple[dict[str, str], ...] = ()
    source: str = ""

    @property
    def is_cluster_role(self) -> bool:
        return self.kind == CLUSTER_ROLE

    @property
    def index_key(self) -> tuple[str, str | None, str]:
        return (self.kind, self.namespace, self.name)

    def __str__(self) -> str:
        if self.is_cluster_role:
            return f"ClusterRole/{self.name}"
        return f"Role/{self.name} (ns {self.namespace})"


@dataclass
class Binding:
    """RoleBinding ou ClusterRoleBinding."""

    name: str
    kind: str
    role_ref_kind: str
    role_ref_name: str
    namespace: str | None = None
    subjects: tuple[Subject, ...] = ()
    source: str = ""

    @property
    def is_cluster_binding(self) -> bool:
        return self.kind == CLUSTER_ROLE_BINDING

    def __str__(self) -> str:
        if self.is_cluster_binding:
            return f"ClusterRoleBinding/{self.name}"
        return f"RoleBinding/{self.name} (ns {self.namespace})"


@dataclass(frozen=True)
class Grant:
    """Permissão efetiva de um sujeito, com a evidência que a origina."""
    scope: str  # CLUSTER_SCOPE ou o namespace onde vale
    rule: Rule
    role_label: str
    binding_label: str
    source: str = ""

    @property
    def scope_label(self) -> str:
        if self.scope == CLUSTER_SCOPE:
            return "cluster-wide"
        return f"ns {self.scope}"

    @property
    def evidence(self) -> str:
        return f"{self.binding_label} -> {self.role_label}"

    def allows(
        self,
        verb: str,
        resource: str,
        api_group: str = "",
        resource_name: str | None = None,
    ) -> bool:
        return self.rule.covers(verb, resource, api_group, resource_name)

    def describe(self) -> str:
        parts: list[str] = []
        if self.rule.non_resource_urls:
            urls = ", ".join(sorted(self.rule.non_resource_urls))
            return f"{', '.join(sorted(self.rule.verbs))} on URL {urls}"
        verbs = ", ".join(sorted(self.rule.verbs))
        resources = ", ".join(sorted(self.rule.resources))
        text = f"{verbs} on {resources}"
        if self.rule.resource_names:
            text += f" [{', '.join(sorted(self.rule.resource_names))}]"
        groups = sorted(g for g in self.rule.api_groups if g)
        if groups:
            text += f" (grupos: {', '.join(groups)})"
        return text


@dataclass(frozen=True)
class Workload:
    """Carga de trabalho que roda com uma ServiceAccount.

    Necessária para responder "o que eu ganho podendo dar exec num pod?".
    """

    kind: str
    name: str
    namespace: str
    service_account: str
    privileged: bool = False
    source: str = ""

    @property
    def label(self) -> str:
        return f"{self.kind}/{self.name} (ns {self.namespace})"

    @property
    def sa_label(self) -> str:
        return f"serviceaccount/{self.service_account} (ns {self.namespace})"
