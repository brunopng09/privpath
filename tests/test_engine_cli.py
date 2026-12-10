"""Contratos do motor (limites/completude) e saída JSON da CLI."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import privpath.engine as engine_module
from privpath.catalog import Catalog
from privpath.cli import _step_payload, main
from privpath.engine import (
    TRUNCATION_MAX_DEPTH,
    TRUNCATION_MAX_EXPANSIONS,
    TRUNCATION_MAX_PATHS,
    AnalysisResult,
    EscalationPath,
    analyze,
    analyze_all,
    analyze_all_result,
    analyze_result,
)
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
    Workload,
)
from privpath.primitives import (
    Crown,
    Expansion,
    Step,
    _crownify,
    _identify,
    expand as real_expand,
)
from privpath.report import format_path
from privpath.webapp import _resolve_identity

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def sa(name: str, namespace: str = "team-a") -> Subject:
    return Subject(kind=SERVICE_ACCOUNT, name=name, namespace=namespace)


def _rule(verbs: set[str], resources: set[str], names: set[str] | None = None) -> Rule:
    return Rule(
        verbs=frozenset(verbs),
        api_groups=frozenset({""}),
        resources=frozenset(resources),
        resource_names=frozenset(names or ()),
    )


def _cluster_role(name: str, rules: tuple[Rule, ...]) -> Role:
    return Role(name=name, kind=CLUSTER_ROLE, rules=rules)


def _crb(name: str, role: str, subjects: tuple[Subject, ...]) -> Binding:
    return Binding(
        name=name,
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name=role,
        subjects=subjects,
    )


def _rb(
    name: str,
    namespace: str,
    role: str,
    subjects: tuple[Subject, ...],
) -> Binding:
    return Binding(
        name=name,
        kind=ROLE_BINDING,
        namespace=namespace,
        role_ref_kind=ROLE,
        role_ref_name=role,
        subjects=subjects,
    )


def _same_crown_catalog() -> tuple[Catalog, Subject]:
    """start -> {reader-b, reader-c} -> mesma crown secrets:kube-system."""
    start = sa("start", "team-a")
    reader_b = sa("reader-b", "team-b")
    reader_c = sa("reader-c", "team-c")
    roles = [
        _cluster_role(
            "impersonator",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"reader-b", "reader-c"}),),
        ),
        _cluster_role("secret-reader", (_rule({"get"}, {"secrets"}),)),
    ]
    bindings = [
        _crb("start-impersonates", "impersonator", (start,)),
        _crb("readers", "secret-reader", (reader_b, reader_c)),
    ]
    return Catalog(roles, bindings, []), start


def _diamond_catalog() -> tuple[Catalog, Subject]:
    """start -> {b, c} -> d -> crown: duas rotas passam pela MESMA identidade d."""
    start = sa("start", "team-a")
    b = sa("b", "team-b")
    c = sa("c", "team-c")
    d = sa("d", "team-d")
    roles = [
        _cluster_role(
            "impersonator-start",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"b", "c"}),),
        ),
        _cluster_role(
            "impersonator-bc",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"d"}),),
        ),
        _cluster_role("secret-reader", (_rule({"get"}, {"secrets"}),)),
    ]
    bindings = [
        _crb("start-binding", "impersonator-start", (start,)),
        _crb("bc-binding", "impersonator-bc", (b, c)),
        _crb("d-binding", "secret-reader", (d,)),
    ]
    return Catalog(roles, bindings, []), start


def _chain_catalog() -> tuple[Catalog, Subject]:
    """start -> b -> c(reader): cadeia para testes de profundidade/expansões."""
    start = sa("start", "team-a")
    b = sa("b", "team-b")
    c = sa("c", "team-c")
    roles = [
        _cluster_role(
            "impersonate-b",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"b"}),),
        ),
        _cluster_role(
            "impersonate-c",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"c"}),),
        ),
        _cluster_role("secret-reader", (_rule({"get"}, {"secrets"}),)),
    ]
    bindings = [
        _crb("start-binding", "impersonate-b", (start,)),
        _crb("b-binding", "impersonate-c", (b,)),
        _crb("c-binding", "secret-reader", (c,)),
    ]
    return Catalog(roles, bindings, []), start


def _admin_catalog() -> tuple[Catalog, Subject]:
    """start lê três crowns numa única expansão (cluster-admin)."""
    start = sa("start", "team-a")
    role = Role(
        name="cluster-admin",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"*"}),
                api_groups=frozenset({"*"}),
                resources=frozenset({"*"}),
            ),
        ),
    )
    return Catalog([role], [_crb("admin-binding", "cluster-admin", (start,))], []), start


def _dead_end_boundaries_catalog(count: int = 8) -> tuple[Catalog, Subject]:
    """start impersona vários SAs sem poderes; todos param no limite de depth."""
    start = sa("start", "team-a")
    dead = tuple(sa(f"dead-{index}", f"team-{index}") for index in range(count))
    roles = [
        _cluster_role(
            "impersonate-dead",
            (_rule({"impersonate"}, {"serviceaccounts"}, {s.name for s in dead}),),
        ),
        # Mantém os SAs no catálogo (catalog.subjects()) sem conceder nada.
        _cluster_role("noop", ()),
    ]
    bindings = [
        _crb("start-binding", "impersonate-dead", (start,)),
        _crb("noop-binding", "noop", dead),
    ]
    return Catalog(roles, bindings, []), start


def _p1_p2_identity_catalog() -> tuple[Catalog, Subject, Subject]:
    """P1 (secrets) e P2 (exec) do MESMO start alcançam a MESMA SA alvo."""
    start = sa("start", "team")
    target = sa("target", "team")
    roles = [
        Role(
            name="start-tools",
            kind=ROLE,
            namespace="team",
            rules=(
                _rule({"get", "list"}, {"secrets"}),
                _rule({"create"}, {"pods/exec"}),
            ),
        ),
        Role(
            name="target-reader",
            kind=ROLE,
            namespace="kube-system",
            rules=(_rule({"get"}, {"secrets"}),),
        ),
    ]
    bindings = [
        _rb("start-tools-binding", "team", "start-tools", (start,)),
        _rb("target-reader-binding", "kube-system", "target-reader", (target,)),
    ]
    workloads = [
        Workload(
            kind="Deployment",
            name="target-app",
            namespace="team",
            service_account="target",
        )
    ]
    return Catalog(roles, bindings, [], workloads), start, target


def _p2_p4_crown_catalog() -> tuple[Catalog, Subject]:
    """P2 (exec em pod privilegiado) e P4 (criar pod) levam à mesma crown."""
    start = sa("start", "team")
    roles = [
        Role(
            name="pod-ops",
            kind=ROLE,
            namespace="team",
            rules=(
                _rule({"create"}, {"pods/exec"}),
                _rule({"create"}, {"pods"}),
            ),
        )
    ]
    bindings = [_rb("pod-ops-binding", "team", "pod-ops", (start,))]
    workloads = [
        Workload(
            kind="Deployment",
            name="privileged-app",
            namespace="team",
            service_account="runner",
            privileged=True,
        )
    ]
    return Catalog(roles, bindings, [], workloads), start


def _p10_both_proxy_catalog() -> tuple[Catalog, Subject]:
    """O mesmo sujeito alcança node-access via URL e via subrecurso."""
    start = sa("start", "ops")
    role = Role(
        name="node-proxy",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                api_groups=frozenset({""}),
                resources=frozenset(),
                non_resource_urls=frozenset({"/nodes/proxy"}),
            ),
            Rule(
                verbs=frozenset({"get"}),
                api_groups=frozenset({""}),
                resources=frozenset({"nodes/proxy"}),
            ),
        ),
    )
    return Catalog([role], [_crb("proxy-binding", "node-proxy", (start,))], []), start


def _p4_p5_catalog() -> tuple[Catalog, Subject, Subject]:
    """P4 (pods) e P5 (deployments) levam à mesma SA e à mesma crown."""
    start = sa("start", "team")
    runner = sa("runner", "team")
    roles = [
        Role(
            name="pod-workload-ops",
            kind=ROLE,
            namespace="team",
            rules=(
                _rule({"create"}, {"pods"}),
                Rule(
                    verbs=frozenset({"create"}),
                    api_groups=frozenset({"apps"}),
                    resources=frozenset({"deployments"}),
                ),
            ),
        )
    ]
    bindings = [_rb("pod-workload-binding", "team", "pod-workload-ops", (start,))]
    workloads = [
        Workload(
            kind="Deployment",
            name="runner-app",
            namespace="team",
            service_account="runner",
        )
    ]
    return Catalog(roles, bindings, [], workloads), start, runner


def _two_p5_creators_catalog() -> tuple[Catalog, Subject]:
    """Dois creators P5 aplicáveis, com evidências (roles/bindings) distintas."""
    start = sa("start", "team")
    roles = [
        Role(
            name="deployer",
            kind=ROLE,
            namespace="team",
            rules=(
                Rule(
                    verbs=frozenset({"create"}),
                    api_groups=frozenset({"apps"}),
                    resources=frozenset({"deployments"}),
                ),
            ),
        ),
        Role(
            name="jobber",
            kind=ROLE,
            namespace="team",
            rules=(
                Rule(
                    verbs=frozenset({"create"}),
                    api_groups=frozenset({"batch"}),
                    resources=frozenset({"jobs"}),
                ),
            ),
        ),
    ]
    bindings = [
        _rb("deployer-binding", "team", "deployer", (start,)),
        _rb("jobber-binding", "team", "jobber", (start,)),
    ]
    return Catalog(roles, bindings, []), start


# --------------------------------------------------------------------------- #
# Motor: caminhos alternativos
# --------------------------------------------------------------------------- #


def test_default_mode_keeps_one_path_per_crown():
    catalog, start = _same_crown_catalog()
    result = analyze_result(catalog, start)

    assert result.complete is True
    assert result.truncation_reasons == ()
    assert len(result.paths) == 1
    assert result.paths[0].crown.key == "secrets:kube-system"


def test_all_paths_finds_alternative_routes_to_same_crown():
    catalog, start = _same_crown_catalog()
    result = analyze_result(catalog, start, all_paths=True)

    assert result.complete is True
    assert len(result.paths) == 2
    assert {path.crown.key for path in result.paths} == {"secrets:kube-system"}
    first_steps = [path.steps[0] for path in result.paths]
    assert {step.primitive for step in first_steps} == {"P9"}
    assert len({step.detail for step in first_steps}) == 2
    assert any("serviceaccount/reader-b" in step.detail for step in first_steps)
    assert any("serviceaccount/reader-c" in step.detail for step in first_steps)


def test_all_paths_reaches_same_identity_by_distinct_routes():
    catalog, start = _diamond_catalog()
    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert complete.complete is True
    assert len(complete.paths) == 2
    # As duas rotas convergem em d (mesma identidade), mas o prefixo difere.
    second_steps = [path.steps[1] for path in complete.paths]
    assert {step.primitive for step in second_steps} == {"P9"}
    assert all("serviceaccount/d" in step.detail for step in second_steps)
    first_steps = [path.steps[0] for path in complete.paths]
    assert len({step.detail for step in first_steps}) == 2
    assert any("serviceaccount/b" in step.detail for step in first_steps)
    assert any("serviceaccount/c" in step.detail for step in first_steps)
    assert {path.crown.key for path in complete.paths} == {"secrets:kube-system"}


def test_all_paths_cycle_is_cut_per_route_and_terminates():
    a = sa("a", "team-a")
    b = sa("b", "team-b")
    roles = [
        _cluster_role(
            "a-impersonates-b",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"b"}),),
        ),
        _cluster_role(
            "b-impersonates-a",
            (_rule({"impersonate"}, {"serviceaccounts"}, {"a"}),),
        ),
    ]
    bindings = [
        _crb("a-binding", "a-impersonates-b", (a,)),
        _crb("b-binding", "b-impersonates-a", (b,)),
    ]
    catalog = Catalog(roles, bindings, [])

    result = analyze_result(catalog, a, max_depth=10, all_paths=True)

    assert result.paths == []
    assert result.complete is True


def test_all_paths_preserves_p1_and_p2_to_same_identity():
    catalog, start, target = _p1_p2_identity_catalog()

    expansion = real_expand(catalog, start)
    assert expansion.identities[target.key][1].primitive == "P1"
    assert [
        step.primitive
        for _, step in expansion.identity_alternatives[target.key]
    ] == ["P2"]

    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert default.paths[0].steps[0].primitive == "P1"
    assert complete.complete is True
    assert len(complete.paths) == 2
    assert {path.crown.key for path in complete.paths} == {"secrets:kube-system"}
    assert sorted(path.steps[0].primitive for path in complete.paths) == ["P1", "P2"]


def test_all_paths_preserves_p2_and_p4_to_same_crown():
    catalog, start = _p2_p4_crown_catalog()

    expansion = real_expand(catalog, start)
    assert expansion.crowns["node-access"][1].primitive == "P2"
    assert [
        step.primitive for _, step in expansion.crown_alternatives["node-access"]
    ] == ["P4"]

    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert default.paths[0].steps[-1].primitive == "P2"
    assert complete.complete is True
    assert len(complete.paths) == 2
    assert {path.crown.key for path in complete.paths} == {"node-access"}
    assert sorted(path.steps[-1].primitive for path in complete.paths) == ["P2", "P4"]


def test_p10_url_and_subresource_both_reach_node_access():
    catalog, start = _p10_both_proxy_catalog()

    expansion = real_expand(catalog, start)
    assert expansion.crowns["node-access"][1].title == (
        "acessa kubelet (nonResourceURL /nodes/proxy)"
    )
    assert [
        step.title for _, step in expansion.crown_alternatives["node-access"]
    ] == ["acessa kubelet (subrecurso nodes/proxy)"]

    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert "nonResourceURL /nodes/proxy" in default.paths[0].steps[-1].title
    assert complete.complete is True
    assert len(complete.paths) == 2
    assert {path.crown.key for path in complete.paths} == {"node-access"}
    titles = {path.steps[-1].title for path in complete.paths}
    assert titles == {
        "acessa kubelet (nonResourceURL /nodes/proxy)",
        "acessa kubelet (subrecurso nodes/proxy)",
    }


def test_p4_and_p5_both_reach_same_identity_and_crown():
    catalog, start, runner = _p4_p5_catalog()

    expansion = real_expand(catalog, start)
    assert expansion.identities[runner.key][1].primitive == "P4"
    assert [
        step.primitive for _, step in expansion.identity_alternatives[runner.key]
    ] == ["P5"]
    assert expansion.crowns["node-access"][1].primitive == "P4"
    assert [
        step.primitive for _, step in expansion.crown_alternatives["node-access"]
    ] == ["P5"]

    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert default.paths[0].steps[-1].primitive == "P4"
    assert complete.complete is True
    assert len(complete.paths) == 2
    assert sorted(path.steps[-1].primitive for path in complete.paths) == ["P4", "P5"]


def test_multiple_p5_creators_keep_distinct_evidence():
    catalog, start = _two_p5_creators_catalog()

    expansion = real_expand(catalog, start)
    assert expansion.crowns["node-access"][1].primitive == "P5"
    alternatives = expansion.crown_alternatives["node-access"]
    assert len(alternatives) == 1
    assert alternatives[0][1].primitive == "P5"
    assert alternatives[0][1].evidence != expansion.crowns["node-access"][1].evidence

    default = analyze_result(catalog, start)
    complete = analyze_result(catalog, start, all_paths=True)

    assert len(default.paths) == 1
    assert "deployer-binding" in default.paths[0].steps[-1].evidence
    assert complete.complete is True
    assert len(complete.paths) == 2
    assert {path.steps[-1].primitive for path in complete.paths} == {"P5"}
    assert {path.steps[-1].evidence for path in complete.paths} == {
        default.paths[0].steps[-1].evidence,
        alternatives[0][1].evidence,
    }


def test_identity_and_crown_alternatives_do_not_duplicate_equal_steps():
    subject = sa("target", "team")
    crown = Crown(key="test-crown", label="teste", detail="teste")
    primary = Step("P1", "primeiro", "detalhe", "evidência")
    equal = Step("P1", "primeiro", "detalhe", "evidência")
    other = Step("P2", "segundo", "detalhe", "evidência")
    expansion = Expansion()

    _identify(expansion, subject, primary)
    _identify(expansion, subject, equal)
    _identify(expansion, subject, other)
    _crownify(expansion, crown, primary)
    _crownify(expansion, crown, equal)
    _crownify(expansion, crown, other)

    assert expansion.identities[subject.key][1] == primary
    assert [step.primitive for _, step in expansion.identity_alternatives[subject.key]] == [
        "P2"
    ]
    assert expansion.crowns[crown.key][1] == primary
    assert [step.primitive for _, step in expansion.crown_alternatives[crown.key]] == [
        "P2"
    ]
    assert len(expansion.identity_candidates()) == 2
    assert len(expansion.crown_candidates()) == 2


def test_webapp_resolves_alternative_identity_step():
    catalog, start, target = _p1_p2_identity_catalog()
    expansion = real_expand(catalog, start)
    alternative = expansion.identity_alternatives[target.key][0][1]

    resolved = _resolve_identity(catalog, start, alternative, {})

    assert resolved == target


def test_analyze_compatibility_wrapper_and_analyze_all():
    catalog, start = _same_crown_catalog()

    paths = analyze(catalog, start)
    assert isinstance(paths, list)
    assert all(isinstance(path, EscalationPath) for path in paths)
    assert len(paths) == len(analyze_result(catalog, start).paths)

    all_default = analyze_all(catalog)
    assert isinstance(all_default, dict)
    assert all(isinstance(paths, list) for paths in all_default.values())

    all_results = analyze_all_result(catalog)
    assert all(isinstance(result, AnalysisResult) for result in all_results.values())
    assert start in all_results
    assert len(all_results[start].paths) == 1


def test_analyze_all_result_keeps_incomplete_subjects_without_paths():
    catalog, start = _chain_catalog()

    results = analyze_all_result(catalog, max_depth=0)

    assert start in results
    assert results[start].paths == []
    assert results[start].complete is False
    assert results[start].truncation_reasons == (TRUNCATION_MAX_DEPTH,)
    assert analyze_all(catalog, max_depth=0) == {}


# --------------------------------------------------------------------------- #
# Motor: completude/limites
# --------------------------------------------------------------------------- #


def test_max_paths_truncation_and_exact_exhaustion():
    catalog, start = _admin_catalog()

    truncated = analyze_result(catalog, start, max_paths=2)
    assert truncated.complete is False
    assert truncated.truncation_reasons == (TRUNCATION_MAX_PATHS,)
    assert len(truncated.paths) == 2

    complete = analyze_result(catalog, start, max_paths=3)
    assert complete.complete is True
    assert complete.truncation_reasons == ()
    assert len(complete.paths) == 3


def test_all_paths_does_not_claim_complete_when_max_paths_truncates():
    catalog, start = _same_crown_catalog()
    result = analyze_result(catalog, start, max_paths=1, all_paths=True)

    assert result.complete is False
    assert result.truncation_reasons == (TRUNCATION_MAX_PATHS,)
    assert len(result.paths) == 1


def test_max_expansions_truncation_and_exact_exhaustion():
    catalog, start = _chain_catalog()

    truncated = analyze_result(catalog, start, max_expansions=2)
    assert truncated.complete is False
    assert truncated.truncation_reasons == (TRUNCATION_MAX_EXPANSIONS,)
    assert truncated.paths == []

    complete = analyze_result(catalog, start, max_expansions=3)
    assert complete.complete is True
    assert len(complete.paths) == 1


def test_max_depth_truncation_only_when_potential_exists():
    catalog, start = _chain_catalog()

    truncated = analyze_result(catalog, start, max_depth=2)
    assert truncated.complete is False
    assert truncated.truncation_reasons == (TRUNCATION_MAX_DEPTH,)
    assert truncated.paths == []

    complete = analyze_result(catalog, start, max_depth=3)
    assert complete.complete is True
    assert len(complete.paths) == 1


def test_max_depth_without_potential_is_complete():
    start = sa("start", "team-a")
    catalog = Catalog([], [], [])

    result = analyze_result(catalog, start, max_depth=0)

    assert result.paths == []
    assert result.complete is True
    assert result.truncation_reasons == ()


def test_depth_probes_count_against_max_expansions(monkeypatch):
    catalog, start = _dead_end_boundaries_catalog()
    calls: list[str] = []

    def counting_expand(catalog, subject):
        calls.append(subject.key)
        return real_expand(catalog, subject)

    monkeypatch.setattr(engine_module, "expand", counting_expand)

    result = analyze_result(catalog, start, max_depth=1, max_expansions=4)

    # 1 expansão normal + 3 sondagens no limite; a 4ª sonda não cabe no teto.
    assert len(calls) == 4
    assert len(calls) <= 4
    assert result.complete is False
    assert result.truncation_reasons == (TRUNCATION_MAX_EXPANSIONS,)


def test_depth_probe_without_budget_marks_max_expansions(monkeypatch):
    catalog, start = _chain_catalog()
    calls: list[str] = []

    def counting_expand(catalog, subject):
        calls.append(subject.key)
        return real_expand(catalog, subject)

    monkeypatch.setattr(engine_module, "expand", counting_expand)

    # A expansão normal consome o único crédito; b fica no limite sem orçamento
    # para a sondagem, então o truncamento é reportado como max_expansions.
    result = analyze_result(catalog, start, max_depth=1, max_expansions=1)

    assert len(calls) == 1
    assert result.complete is False
    assert result.truncation_reasons == (TRUNCATION_MAX_EXPANSIONS,)


def test_negative_limits_are_rejected():
    catalog, start = _chain_catalog()

    for kwargs in (
        {"max_depth": -1},
        {"max_paths": -1},
        {"max_expansions": -1},
    ):
        with pytest.raises(ValueError):
            analyze_result(catalog, start, **kwargs)


# --------------------------------------------------------------------------- #
# Relatório: campo condicional opcional
# --------------------------------------------------------------------------- #


def test_report_and_json_include_optional_conditional_reason():
    step = SimpleNamespace(
        primitive="P6",
        title="cria binding",
        detail="teste",
        evidence="Role/x",
        conditional_reason="somente se o webhook permitir",
    )
    path = EscalationPath(
        start=sa("start"),
        steps=(step,),
        crown=Crown(key="k", label="label", detail="detail"),
    )

    text = format_path(path)
    assert "cond. : somente se o webhook permitir" in text
    payload = _step_payload(1, step)
    assert payload["conditional_reason"] == "somente se o webhook permitir"

    no_reason = SimpleNamespace(
        primitive="P6", title="t", detail="d", evidence="e"
    )
    assert _step_payload(1, no_reason)["conditional_reason"] is None


# --------------------------------------------------------------------------- #
# CLI JSON
# --------------------------------------------------------------------------- #


def test_analyze_json_is_machine_readable(capsys):
    code = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "analyze"
    assert payload["complete"] is True
    assert payload["truncation_reasons"] == []
    assert payload["limits"] == {
        "max_depth": 6,
        "max_paths": 5,
        "max_expansions": 500,
        "all_paths": False,
    }
    subject = payload["subjects"][0]
    assert subject["subject"]["key"] == "ServiceAccount:backend:api-sa"
    assert subject["complete"] is True
    assert subject["paths"]
    first_step = subject["paths"][0]["steps"][0]
    assert set(first_step) == {
        "index",
        "primitive",
        "title",
        "detail",
        "evidence",
        "conditional_reason",
    }
    assert subject["paths"][0]["crown"]["key"] == "secrets:kube-system"
    # UTF-8 sem escapes e nenhuma prosa/warning no stdout.
    assert "acesso ao nó" in captured.out
    assert "aviso" not in captured.out


def test_analyze_json_reports_incomplete_search(capsys):
    code = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--max-depth",
            "1",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["complete"] is False
    assert payload["truncation_reasons"] == [TRUNCATION_MAX_DEPTH]
    subject = payload["subjects"][0]
    assert subject["complete"] is False
    assert subject["truncation_reasons"] == [TRUNCATION_MAX_DEPTH]
    assert subject["paths"] == []
    assert "busca" not in captured.out


def test_analyze_all_paths_json_uses_same_schema(capsys):
    code = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--all-paths",
            "--max-paths",
            "1",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["limits"]["all_paths"] is True
    assert payload["complete"] is False
    assert TRUNCATION_MAX_PATHS in payload["truncation_reasons"]
    assert len(payload["subjects"][0]["paths"]) == 1


def test_analyze_text_does_not_conclude_none_when_truncated(capsys):
    code = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--max-depth",
            "1",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert "inconclusiva" in captured.out
    assert "nenhum caminho de escalada encontrado." not in captured.out
    assert "busca incompleta" in captured.out
    assert "max_depth=1" in captured.out


def test_analyze_fail_on_find_exit_codes(capsys):
    found = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--fail-on-find",
        ]
    )
    found_out = capsys.readouterr().out
    assert found == 1
    assert "caminho" in found_out

    truncated = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--max-depth",
            "1",
            "--fail-on-find",
        ]
    )
    truncated_out = capsys.readouterr().out
    assert truncated == 2
    assert "inconclusiva" in truncated_out
    assert "busca incompleta" in truncated_out

    clean = main(
        [
            "analyze",
            str(FIXTURES / "safe"),
            "-s",
            "sa:app-sa",
            "-n",
            "app",
            "--fail-on-find",
        ]
    )
    clean_out = capsys.readouterr().out
    assert clean == 0
    assert "nenhum caminho de escalada encontrado." in clean_out


def test_analyze_fail_on_find_json_truncated_returns_2(capsys):
    code = main(
        [
            "analyze",
            str(FIXTURES / "lab"),
            "-s",
            "sa:api-sa",
            "-n",
            "backend",
            "--max-depth",
            "1",
            "--fail-on-find",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 2
    payload = json.loads(captured.out)
    assert payload["complete"] is False
    assert payload["subjects"][0]["complete"] is False


def test_analyze_json_sends_catalog_warnings_to_stderr(tmp_path, capsys):
    dump = tmp_path / "dangling.yaml"
    dump.write_text(
        """
apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: RoleBinding
    metadata:
      name: dangling
      namespace: demo
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: Role
      name: nao-existe
    subjects:
      - kind: User
        name: alice
        apiGroup: rbac.authorization.k8s.io
""",
        encoding="utf-8",
    )

    code = main(["analyze", str(dump), "-s", "user:alice", "--json"])
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["command"] == "analyze"
    assert payload["subjects"][0]["paths"] == []
    assert "aviso:" in captured.err
    assert "aviso:" not in captured.out


def test_who_can_json_has_grants_and_rule(capsys):
    code = main(
        [
            "who-can",
            str(FIXTURES / "lab"),
            "sa:payments-admin",
            "-n",
            "backend",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "who-can"
    assert payload["subject"]["key"] == "ServiceAccount:backend:payments-admin"
    assert payload["grant_count"] == len(payload["grants"]) == 1
    grant = payload["grants"][0]
    assert grant["scope"] == "cluster"
    assert grant["role"] == "ClusterRole/payments-admin"
    assert grant["binding"] == "ClusterRoleBinding/payments-admin-binding"
    assert "secrets" in grant["rule"]["resources"]
    assert "get" in grant["rule"]["verbs"]
    assert grant["evidence"]


def test_can_json_allowed(capsys):
    code = main(
        [
            "can",
            str(FIXTURES / "lab"),
            "sa:payments-admin",
            "-n",
            "backend",
            "get",
            "secrets",
            "-t",
            "kube-system",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "can"
    assert payload["decision"] == "allowed"
    assert payload["action"] == {
        "verb": "get",
        "resource": "secrets",
        "api_group": "",
        "namespace": "kube-system",
        "resource_name": None,
    }
    assert payload["grant_count"] == 1
    assert payload["grants"][0]["scope"] == "cluster"


def test_can_json_denied(capsys):
    code = main(
        [
            "can",
            str(FIXTURES / "lab"),
            "sa:api-sa",
            "-n",
            "backend",
            "get",
            "secrets",
            "-t",
            "default",
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    payload = json.loads(captured.out)
    assert payload["decision"] == "denied"
    assert payload["grant_count"] == 0
    assert payload["grants"] == []
    assert "NEGADO" not in captured.out
