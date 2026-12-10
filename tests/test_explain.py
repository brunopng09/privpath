"""Explicação ancorada: validação por código e integração com o LLM injetado."""

import argparse
import json

import httpx

import privpath.explain as explain
from privpath.catalog import Catalog
from privpath.engine import AnalysisResult, analyze_result
from privpath.llm import LLMClient, LLMConfig
from privpath.model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    ROLE,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    USER,
    Binding,
    Role,
    Rule,
    Subject,
    Workload,
)
from privpath.explain import validate_explanation


class FakeClient:
    """LLM falso: devolve uma resposta fixa e registra os prompts."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.calls: list[tuple[str, str]] = []

    def chat(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.answer


def build_catalog() -> Catalog:
    """alice -> pods/exec (team) -> SA robot -> secrets (cluster)."""
    exec_role = Role(
        name="dev-exec",
        kind=ROLE,
        namespace="team",
        rules=(
            Rule(
                verbs=frozenset({"create"}),
                api_groups=frozenset({""}),
                resources=frozenset({"pods/exec"}),
            ),
        ),
        source="teste",
    )
    secrets_role = Role(
        name="kube-reader",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"get"}),
                api_groups=frozenset({""}),
                resources=frozenset({"secrets"}),
            ),
        ),
        source="teste",
    )
    exec_binding = Binding(
        name="alice-exec",
        kind=ROLE_BINDING,
        namespace="team",
        role_ref_kind=ROLE,
        role_ref_name="dev-exec",
        subjects=(Subject(kind=USER, name="alice"),),
        source="teste",
    )
    secrets_binding = Binding(
        name="robot-secrets",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="kube-reader",
        subjects=(Subject(kind=SERVICE_ACCOUNT, name="robot", namespace="team"),),
        source="teste",
    )
    workload = Workload(
        kind="Pod",
        name="worker",
        namespace="team",
        service_account="robot",
        source="teste",
    )
    return Catalog([exec_role, secrets_role], [exec_binding, secrets_binding], ["teste"], [workload])


def build_conditional_catalog() -> Catalog:
    """alice -> create clusterrolebindings (hipótese P6) -> cluster-admin."""
    admin = Role(
        name="cluster-admin",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"*"}),
                api_groups=frozenset({"*"}),
                resources=frozenset({"*"}),
            ),
        ),
        source="teste",
    )
    binder = Role(
        name="binder",
        kind=CLUSTER_ROLE,
        rules=(
            Rule(
                verbs=frozenset({"create"}),
                api_groups=frozenset({"rbac.authorization.k8s.io"}),
                resources=frozenset({"clusterrolebindings"}),
            ),
        ),
        source="teste",
    )
    binding = Binding(
        name="alice-binder",
        kind=CLUSTER_ROLE_BINDING,
        role_ref_kind=CLUSTER_ROLE,
        role_ref_name="binder",
        subjects=(Subject(kind=USER, name="alice"),),
        source="teste",
    )
    return Catalog([admin, binder], [binding], ["teste"])


def make_args(subject: str = "user:alice", namespace: str | None = None) -> argparse.Namespace:
    return argparse.Namespace(paths=["ignorado"], subject=subject, namespace=namespace)


def use_catalog(monkeypatch, catalog: Catalog) -> None:
    monkeypatch.setattr(explain, "load", lambda paths: catalog)


# ------------------------------------------------------------------ validação


def test_anchor_to_existing_step_is_valid():
    validation = validate_explanation(
        "O pod roda com a ServiceAccount [passo 1]. O token lê secrets [passo 2].",
        2,
    )

    assert validation.total == 2
    assert validation.valid_count == 2
    assert all(sentence.valid for sentence in validation.sentences)
    assert validation.sentences[0].refs == (1,)
    assert validation.sentences[1].refs == (2,)


def test_anchor_out_of_range_is_discarded():
    validation = validate_explanation("Isso escala direto para o cluster [passo 9].", 2)

    assert validation.total == 1
    assert validation.valid_count == 0
    assert validation.sentences[0].valid is False
    assert "fora do intervalo" in validation.sentences[0].reason


def test_sentence_without_anchor_is_discarded():
    validation = validate_explanation("O atacante lê os secrets do control plane.", 2)

    assert validation.total == 1
    assert validation.valid_count == 0
    assert validation.sentences[0].valid is False
    assert "sem referência" in validation.sentences[0].reason


def test_groundedness_counts_two_of_three():
    text = (
        "1. O executor usa pods/exec [passo 1].\n"
        "2. Com a identidade assumida, lê secrets [passo 2].\n"
        "3. Isso garante domínio total do cluster.\n"
    )

    validation = validate_explanation(text, 2)

    assert validation.total == 3
    assert validation.valid_count == 2
    assert validation.invalid_count == 1
    assert abs(validation.groundedness - (2 / 3)) < 1e-9


def test_groundedness_is_zero_without_sentences():
    validation = validate_explanation("", 2)

    assert validation.total == 0
    assert validation.groundedness == 0.0


def test_mixed_valid_and_invalid_anchors_invalidate_the_sentence():
    validation = validate_explanation("Conclusão sustentada por [passo 1] e [passo 7].", 2)

    assert validation.total == 1
    assert validation.sentences[0].valid is False


# ------------------------------------------------------------- explain_command


def test_explain_marks_discarded_sentences(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    answer = (
        "A ServiceAccount executa no pod [passo 1]. "
        "O token permite ler secrets em kube-system [passo 2]. "
        "Por isso o cluster está comprometido."
    )
    client = FakeClient(answer)

    code = explain.explain_command(make_args(), client=client)

    output = capsys.readouterr().out
    assert code == 0
    assert "[SEM ÂNCORA — DESCARTADA] Por isso o cluster está comprometido." in output
    assert "[OK] A ServiceAccount executa no pod [passo 1]." in output
    assert "frases      : 3" in output
    assert "válidas     : 2" in output
    assert "groundedness: 0.667" in output
    assert "serviceaccount/robot" in output
    assert len(client.calls) == 1


def test_explain_no_path_returns_zero_with_message(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())

    code = explain.explain_command(make_args(subject="user:ninguem"), client=FakeClient(""))

    captured = capsys.readouterr()
    assert code == 0
    assert "nenhum caminho" in captured.out.lower()


def test_explain_service_account_without_namespace_is_an_error(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())

    code = explain.explain_command(make_args(subject="sa:robot"), client=FakeClient(""))

    captured = capsys.readouterr()
    assert code == 2
    assert "namespace" in captured.err.lower()


def test_explain_without_configuration_is_exit_2_not_a_crash(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    monkeypatch.delenv("PRIVPATH_LLM_API_KEY", raising=False)
    monkeypatch.delenv("PRIVPATH_LLM_MODEL", raising=False)

    code = explain.explain_command(make_args())

    captured = capsys.readouterr()
    assert code == 2
    assert "PRIVPATH_LLM_API_KEY" in captured.err
    assert "PRIVPATH_LLM_MODEL" in captured.err


def test_explain_uses_injected_llm_client_and_sends_the_path(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": (
                                "O executor usa pods/exec [passo 1]. "
                                "A identidade resultante lê secrets [passo 2]."
                            )
                        }
                    }
                ]
            },
        )

    client = LLMClient(
        LLMConfig(base_url="https://llm.test/v1", api_key="sk-teste", model="modelo"),
        transport=httpx.MockTransport(handler),
    )

    code = explain.explain_command(make_args(), client=client)

    output = capsys.readouterr().out
    body = captured["body"]
    assert code == 0
    assert isinstance(body, dict)
    messages = body["messages"]
    system = messages[0]["content"]
    user = messages[1]["content"]
    assert body["model"] == "modelo"
    assert body["temperature"] == 0
    assert "português" in system
    assert "[passo N]" in system
    assert "entre 1 e 2" in system
    assert "[passo 1]" in user
    assert "primitive: P2" in user
    assert "primitive: P1" in user
    assert "evidence: ClusterRoleBinding/robot-secrets" in user
    assert "RoleBinding/alice-exec" in user
    assert "groundedness: 1.000" in output


def test_explain_prompt_carries_conditional_reason_and_rule(monkeypatch, capsys):
    use_catalog(monkeypatch, build_conditional_catalog())
    client = FakeClient("O sujeito pode ligar cluster-admin a si mesmo [passo 1].")

    code = explain.explain_command(make_args(), client=client)

    output = capsys.readouterr().out
    assert code == 0
    assert len(client.calls) == 1
    system, user = client.calls[0]
    assert "conditional_reason:" in user
    assert "P6 aproxima" in user
    assert "HIPÓTESE" in system
    assert "fato garantido" in system
    assert "cond. :" in output


def test_explain_incomplete_without_path_is_inconclusive_and_skips_llm(
    monkeypatch, capsys
):
    use_catalog(monkeypatch, build_catalog())
    monkeypatch.setattr(
        explain,
        "analyze_result",
        lambda catalog, subject: AnalysisResult(
            paths=[], complete=False, truncation_reasons=("max_depth",)
        ),
    )
    client = FakeClient("não deveria ser chamado")

    code = explain.explain_command(make_args(), client=client)

    captured = capsys.readouterr()
    assert code != 0
    assert client.calls == []
    assert "inconclusiva" in captured.out
    assert "max_depth" in captured.out
    assert "nenhum caminho de escalada encontrado" not in captured.out


def test_explain_incomplete_without_path_needs_no_llm_configuration(
    monkeypatch, capsys
):
    use_catalog(monkeypatch, build_catalog())
    monkeypatch.setattr(
        explain,
        "analyze_result",
        lambda catalog, subject: AnalysisResult(
            paths=[], complete=False, truncation_reasons=("max_expansions",)
        ),
    )
    monkeypatch.delenv("PRIVPATH_LLM_API_KEY", raising=False)
    monkeypatch.delenv("PRIVPATH_LLM_MODEL", raising=False)

    code = explain.explain_command(make_args())

    captured = capsys.readouterr()
    assert code == 1
    assert "inconclusiva" in captured.out
    assert "max_expansions" in captured.out
    assert "PRIVPATH_LLM_API_KEY" not in captured.err


def test_explain_incomplete_with_path_warns_and_does_not_claim_completeness(
    monkeypatch, capsys
):
    catalog = build_conditional_catalog()
    use_catalog(monkeypatch, catalog)
    found = analyze_result(catalog, Subject(kind=USER, name="alice"))
    assert found.paths
    monkeypatch.setattr(
        explain,
        "analyze_result",
        lambda catalog, subject: AnalysisResult(
            paths=found.paths,
            complete=False,
            truncation_reasons=("max_paths",),
        ),
    )
    client = FakeClient("O sujeito pode ligar cluster-admin a si mesmo [passo 1].")

    code = explain.explain_command(make_args(), client=client)

    captured = capsys.readouterr()
    assert code == 0
    assert len(client.calls) == 1
    system, _ = client.calls[0]
    assert "TRUNCADA" in system
    assert "não" in system
    assert "busca incompleta" in captured.out
    assert "max_paths" in captured.out
    assert "nenhum caminho" not in captured.out
