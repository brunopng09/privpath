"""Modelo de dados do RBAC e a semântica de matching de regras.

Este módulo é deliberadamente puro: nada de I/O, nada de LLM. Toda a
interpretação de política vive aqui e é testada uma regra por vez.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

WILDCARD = "*"
CLUSTER_SCOPE = "cluster"

# Verbos em que o nome do objeto não chega ao authorizer: `resourceNames` não
# restringe create nem deletecollection (semântica do RBAC do Kubernetes).
RESOURCE_NAME_EXEMPT_VERBS = frozenset({"create", "deletecollection"})

# Recursos que só existem no escopo de cluster. Uma Role/RoleBinding namespaced
# não concede acesso a eles, nem a seus subrecursos (ex.: nodes/proxy). Esta é
# a fonte única da classificação, compartilhada por Catalog e primitives.
CLUSTER_SCOPED_RESOURCES = frozenset(
    {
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
)

USER = "User"
GROUP = "Group"
SERVICE_ACCOUNT = "ServiceAccount"

ROLE = "Role"
CLUSTER_ROLE = "ClusterRole"
ROLE_BINDING = "RoleBinding"
CLUSTER_ROLE_BINDING = "ClusterRoleBinding"


def is_cluster_scoped_resource(resource: str) -> bool:
    """True se o recurso (ou seu subrecurso) só existe no escopo de cluster."""
    head = resource.split("/", 1)[0]
    return head in CLUSTER_SCOPED_RESOURCES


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


LABEL_SELECTOR_OPERATORS = ("In", "NotIn", "Exists", "DoesNotExist")


@dataclass(frozen=True)
class LabelSelectorRequirement:
    """Uma `matchExpressions` de LabelSelector, com semântica do Kubernetes."""

    key: str
    operator: str
    values: tuple[str, ...] = ()

    def matches(self, labels: Mapping[str, str]) -> bool:
        present = self.key in labels
        value = labels.get(self.key)
        if self.operator == "In":
            return present and value in self.values
        if self.operator == "NotIn":
            # No Kubernetes, NotIn também casa quando a chave não existe.
            return not present or value not in self.values
        if self.operator == "Exists":
            return present
        if self.operator == "DoesNotExist":
            return not present
        raise ValueError(
            f"operador de label selector não suportado: {self.operator!r}"
        )


@dataclass(frozen=True)
class LabelSelector:
    """LabelSelector do Kubernetes: AND entre matchLabels/expressões.

    Um seletor vazio casa com todos os objetos, como no Kubernetes. A união
    (OR) de vários seletores é responsabilidade de quem usa
    `clusterRoleSelectors`.
    """

    match_labels: tuple[tuple[str, str], ...] = ()
    match_expressions: tuple[LabelSelectorRequirement, ...] = ()

    def matches(self, labels: Mapping[str, str]) -> bool:
        if any(labels.get(key) != value for key, value in self.match_labels):
            return False
        return all(requirement.matches(labels) for requirement in self.match_expressions)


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
        # `resourceNames` restringe apenas verbos em que o nome do objeto é
        # conhecido no momento da autorização. Create/deletecollection não
        # expõem o nome, então o campo é ignorado neles (RBAC do Kubernetes).
        if (
            self.resource_names
            and verb not in RESOURCE_NAME_EXEMPT_VERBS
            and resource_name not in self.resource_names
        ):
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
    aggregation_selectors: tuple[LabelSelector, ...] = ()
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
    # Preenchido quando o grant é uma aproximação (ex.: P6 assume que criar
    # binding permite escolher qualquer role). None = permissão provada.
    conditional_reason: str | None = None

    @property
    def is_conditional(self) -> bool:
        return self.conditional_reason is not None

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
