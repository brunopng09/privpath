"""Semântica de matching de regras — o coração do analisador."""

from privpath.model import Rule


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
