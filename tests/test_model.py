"""Semântica de matching de regras — o coração do analisador."""

from privpath.model import LabelSelector, LabelSelectorRequirement, Rule


def rule(**kwargs) -> Rule:
    return Rule(**kwargs)


def test_wildcard_verb_and_resource():
    r = rule(verbs=frozenset({"*"}), resources=frozenset({"*"}), api_groups=frozenset({"*"}))
    assert r.covers("delete", "everything")
    assert r.covers("get", "pods/exec")


def test_exact_subresource_is_not_the_resource():
    r = rule(verbs=frozenset({"create"}), resources=frozenset({"pods/exec"}), api_groups={""})
    assert r.covers("create", "pods/exec")
    assert not r.covers("create", "pods")
    assert not r.covers("get", "pods/exec")


def test_resource_star_covers_subresources():
    r = rule(verbs=frozenset({"create"}), resources=frozenset({"pods/*"}), api_groups={""})
    assert r.covers("create", "pods/exec")
    assert r.covers("create", "pods/attach")
    assert not r.covers("create", "deployments")


def test_resource_names_restrict_match():
    r = rule(
        verbs=frozenset({"get"}),
        resources=frozenset({"secrets"}),
        api_groups={""},
        resource_names=frozenset({"db-creds"}),
    )
    assert r.covers("get", "secrets", "", "db-creds")
    assert not r.covers("get", "secrets", "", "other-secret")
    assert not r.covers("get", "secrets")


def test_non_resource_urls():
    r = rule(
        verbs=frozenset({"get"}),
        non_resource_urls=frozenset({"/nodes/proxy"}),
    )
    assert r.covers("get", "/nodes/proxy")
    assert not r.covers("get", "/healthz")
    assert not r.covers("post", "/nodes/proxy")


def test_non_resource_wildcard_suffix():
    r = rule(verbs=frozenset({"get"}), non_resource_urls=frozenset({"/metrics/*"}))
    assert r.covers("get", "/metrics/cadvisor")
    assert not r.covers("get", "/healthz")


def test_api_group_must_match():
    r = rule(verbs=frozenset({"get"}), resources=frozenset({"deployments"}),
             api_groups=frozenset({"apps"}))
    assert r.covers("get", "deployments", "apps")
    assert not r.covers("get", "deployments", "")


def test_empty_rule_denies_everything():
    r = rule()
    assert not r.covers("get", "pods")


def test_resource_names_do_not_restrict_create():
    """RBAC ignora resourceNames em create: o nome não chega ao authorizer."""
    r = rule(
        verbs=frozenset({"create"}),
        resources=frozenset({"pods"}),
        api_groups={""},
        resource_names=frozenset({"pod-unico"}),
    )
    assert r.covers("create", "pods")
    assert r.covers("create", "pods", "", "outro-pod")


def test_resource_names_still_restrict_observable_name_verbs():
    r = rule(
        verbs=frozenset({"get", "delete", "update", "patch"}),
        resources=frozenset({"secrets"}),
        api_groups={""},
        resource_names=frozenset({"db-creds"}),
    )
    for verb in ("get", "delete", "update", "patch"):
        assert r.covers(verb, "secrets", "", "db-creds")
        assert not r.covers(verb, "secrets", "", "outro")
        # list/watch/delete collection não informam nome; a lista não casa.
        assert not r.covers(verb, "secrets")


def test_deletecollection_ignores_resource_names():
    """deletecollection também não tem nome observável na autorização."""
    r = rule(
        verbs=frozenset({"deletecollection"}),
        resources=frozenset({"pods"}),
        api_groups={""},
        resource_names=frozenset({"pod-unico"}),
    )
    assert r.covers("deletecollection", "pods")
    assert r.covers("deletecollection", "pods", "", "outro-pod")


def test_label_selector_expression_operators():
    def requirement(operator: str, values: tuple[str, ...] = ()) -> LabelSelectorRequirement:
        return LabelSelectorRequirement(key="env", operator=operator, values=values)

    assert requirement("In", ("prod", "staging")).matches({"env": "prod"})
    assert not requirement("In", ("prod", "staging")).matches({"env": "dev"})
    assert not requirement("In", ("prod", "staging")).matches({})

    assert requirement("NotIn", ("dev",)).matches({"env": "prod"})
    assert not requirement("NotIn", ("dev",)).matches({"env": "dev"})
    # No Kubernetes, NotIn também casa quando a label não existe.
    assert requirement("NotIn", ("dev",)).matches({})

    assert requirement("Exists").matches({"env": "prod"})
    assert not requirement("Exists").matches({})

    assert requirement("DoesNotExist").matches({})
    assert not requirement("DoesNotExist").matches({"env": "prod"})


def test_label_selector_requires_all_conditions():
    selector = LabelSelector(
        match_labels=(("team", "audit"),),
        match_expressions=(LabelSelectorRequirement("tier", "Exists"),),
    )
    assert selector.matches({"team": "audit", "tier": "backend"})
    assert not selector.matches({"team": "audit"})
    assert not selector.matches({"team": "dev", "tier": "backend"})
    # Seletor vazio casa com tudo (semântica do Kubernetes).
    assert LabelSelector().matches({})
