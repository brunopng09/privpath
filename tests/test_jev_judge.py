"""Juiz semântico Jev: perguntas em uma chamada, limiares, métricas e integração."""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace

import httpx2
import pytest

import privpath.explain as explain
import privpath.jev_judge as jev
from privpath.catalog import Catalog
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
from privpath.primitives import Step

STEPS = [
    Step(
        primitive="P2",
        title="executa em pod no namespace team",
        detail="Pod/worker roda com serviceaccount/robot (ns team)",
        evidence="RoleBinding/alice-exec -> Role/dev-exec (ns team)",
    ),
    Step(
        primitive="P1",
        title="lê secrets em kube-system",
        detail="credenciais do control plane",
        evidence="ClusterRoleBinding/robot-secrets -> ClusterRole/kube-reader",
    ),
]


class FakeLLMClient:
    """LLM falso: devolve uma resposta fixa e registra os prompts."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.calls: list[tuple[str, str]] = []

    def chat(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.answer


class FakeJudgeClient:
    """Jev falso: devolve nouls pré-definidos e captura o payload da chamada."""

    def __init__(self, nouls: list[float] | None = None) -> None:
        self.nouls = list(nouls or [])
        self.calls: list[dict[str, object]] = []

    def system_one(self, *, state, questions, **kwargs):
        self.calls.append({"state": state, "questions": questions, "kwargs": kwargs})
        answers = {
            question_id: SimpleNamespace(noul=self.nouls[index])
            for index, question_id in enumerate(questions)
        }
        return SimpleNamespace(answers=answers)


class EmptyAnswersJudge:
    """Jev falso que devolve uma resposta sem ``answers``."""

    def system_one(self, *, state, questions, **kwargs):
        return SimpleNamespace(answers={})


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
    return Catalog(
        [exec_role, secrets_role],
        [exec_binding, secrets_binding],
        ["teste"],
        [workload],
    )


def make_args(
    subject: str = "user:alice",
    namespace: str | None = None,
    yes: float = 0.7,
    no: float = 0.3,
) -> argparse.Namespace:
    return argparse.Namespace(
        paths=["ignorado"],
        subject=subject,
        namespace=namespace,
        yes=yes,
        no=no,
    )


def use_catalog(monkeypatch, catalog: Catalog) -> None:
    monkeypatch.setattr(explain, "load", lambda paths: catalog)


def clear_env(monkeypatch) -> None:
    for name in (
        "TYPESAFE_API_KEY",
        "PRIVPATH_LLM_BASE_URL",
        "PRIVPATH_LLM_API_KEY",
        "PRIVPATH_LLM_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------- judge_phrases


def test_judge_phrases_sends_one_call_with_all_questions():
    client = FakeJudgeClient([0.92, 0.08])
    sentences = [
        ("A SA executa no pod [passo 1].", [1]),
        ("O token lê secrets [passo 2].", [2]),
    ]

    scores = jev.judge_phrases(sentences, STEPS, client)

    assert [score.noul for score in scores] == [0.92, 0.08]
    assert [score.refs for score in scores] == [(1,), (2,)]
    assert len(client.calls) == 1

    call = client.calls[0]
    questions = call["questions"]
    assert list(questions) == ["q0", "q1"]
    assert questions["q0"].instructions == {
        "frase": "A SA executa no pod [passo 1].",
        "passos_citados": [1],
        "pergunta": jev.JEV_QUESTION,
    }
    assert questions["q1"].instructions["passos_citados"] == [2]
    assert questions["q0"].criteria["true"] == jev.JEV_TRUE
    assert questions["q0"].criteria["false"] == jev.JEV_FALSE

    state = call["state"]
    assert state["passos"][0] == {
        "passo": 1,
        "primitive": "P2",
        "title": STEPS[0].title,
        "detail": STEPS[0].detail,
        "evidence": STEPS[0].evidence,
    }
    assert state["passos"][1]["primitive"] == "P1"


def test_judge_phrases_without_sentences_never_calls_the_client():
    client = FakeJudgeClient([])

    assert jev.judge_phrases([], STEPS, client) == []
    assert client.calls == []


def test_judge_phrases_missing_answer_is_a_protocol_error():
    with pytest.raises(jev.JevError, match="answers"):
        jev.judge_phrases([("Frase [passo 1].", [1])], STEPS, EmptyAnswersJudge())


def test_build_questions_rejects_anchor_out_of_range():
    with pytest.raises(jev.JevError, match="passo 3"):
        jev.build_questions([("Frase [passo 3].", [3])], 2)


# ------------------------------------------------------------------- thresholds


@pytest.mark.parametrize(
    ("noul", "expected"),
    [
        (1.0, jev.ACCEPTED),
        (0.7, jev.ACCEPTED),
        (0.699999, jev.INCONCLUSIVE),
        (0.5, jev.INCONCLUSIVE),
        (0.300001, jev.INCONCLUSIVE),
        (0.3, jev.REJECTED),
        (0.0, jev.REJECTED),
    ],
)
def test_classify_uses_yes_and_no_thresholds(noul, expected):
    assert jev.classify(noul, yes=0.7, no=0.3) == expected


def test_classify_honours_custom_thresholds():
    assert jev.classify(0.8, yes=0.9, no=0.2) == jev.INCONCLUSIVE
    assert jev.classify(0.15, yes=0.9, no=0.2) == jev.REJECTED


# ------------------------------------------------------------------ integração


def test_judge_command_produces_three_verdicts_and_metrics(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    answer = (
        "A ServiceAccount executa no pod [passo 1]. "
        "O token permite ler secrets [passo 2]. "
        "A terceira frase também cita o primeiro passo [passo 1]. "
        "Por isso o cluster está comprometido."
    )
    llm = FakeLLMClient(answer)
    judge = FakeJudgeClient([0.91, 0.12, 0.50])

    code = jev.judge_command(make_args(), judge_client=judge, llm_client=llm)

    output = capsys.readouterr().out
    assert code == 0
    assert len(llm.calls) == 1
    assert len(judge.calls) == 1
    assert list(judge.calls[0]["questions"]) == ["q0", "q1", "q2"]

    assert "veredito: ACEITA" in output
    assert "veredito: REJEITA" in output
    assert "veredito: INCONCLUSIVO" in output
    assert "frases totais        : 4" in output
    assert "com âncora (válidas) : 3" in output
    assert "aceitas              : 1" in output
    assert "rejeitadas           : 1" in output
    assert "inconclusivas        : 1" in output
    assert "semantic_groundedness: 0.333" in output
    assert "serviceaccount/robot" in output
    assert "[SEM ÂNCORA — DESCARTADA] Por isso o cluster está comprometido." in output
    assert "validação ESTRUTURAL" in output
    assert "julgamento SEMÂNTICO" in output


def test_judge_command_metric_is_zero_without_anchored_sentences(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    llm = FakeLLMClient("O cluster está comprometido. Nada cita um passo.")
    judge = FakeJudgeClient([0.99, 0.99])

    code = jev.judge_command(make_args(), judge_client=judge, llm_client=llm)

    output = capsys.readouterr().out
    assert code == 0
    assert judge.calls == []
    assert "com âncora (válidas) : 0" in output
    assert "semantic_groundedness: 0.000" in output
    assert "(nenhuma frase válida para julgar)" in output


def test_judge_command_without_path_is_not_an_error(monkeypatch, capsys):
    use_catalog(monkeypatch, build_catalog())
    judge = FakeJudgeClient([])

    code = jev.judge_command(
        make_args(subject="user:ninguem"),
        judge_client=judge,
        llm_client=FakeLLMClient(""),
    )

    captured = capsys.readouterr()
    assert code == 0
    assert "nenhum caminho" in captured.out.lower()
    assert judge.calls == []


# ------------------------------------------------------------- configuração


def test_judge_command_without_env_is_exit_2(monkeypatch, capsys):
    clear_env(monkeypatch)

    code = jev.judge_command(make_args())

    captured = capsys.readouterr()
    assert code == 2
    assert "configure TYPESAFE_API_KEY" in captured.err
    assert "PRIVPATH_LLM_API_KEY" in captured.err
    assert "PRIVPATH_LLM_MODEL" in captured.err


def test_judge_command_without_typesafe_key_is_exit_2(monkeypatch, capsys):
    clear_env(monkeypatch)
    monkeypatch.setenv("PRIVPATH_LLM_API_KEY", "sk-teste")
    monkeypatch.setenv("PRIVPATH_LLM_MODEL", "modelo")

    code = jev.judge_command(make_args())

    captured = capsys.readouterr()
    assert code == 2
    assert "configure TYPESAFE_API_KEY" in captured.err


def test_judge_command_without_llm_config_is_exit_2(monkeypatch, capsys):
    clear_env(monkeypatch)
    monkeypatch.setenv("TYPESAFE_API_KEY", "ts-teste")

    code = jev.judge_command(make_args())

    captured = capsys.readouterr()
    assert code == 2
    assert "PRIVPATH_LLM_API_KEY" in captured.err
    assert "PRIVPATH_LLM_MODEL" in captured.err


def test_judge_command_rejects_inverted_thresholds(monkeypatch, capsys):
    clear_env(monkeypatch)

    code = jev.judge_command(make_args(yes=0.3, no=0.7))

    captured = capsys.readouterr()
    assert code == 2
    assert "--no" in captured.err
    assert "--yes" in captured.err


# --------------------------------------------------- transporte real (sem rede)


def test_judge_phrases_with_typesafe_client_over_mock_transport():
    """httpx2.MockTransport funciona direto como `transport` do TypeSafeClient."""
    captured: dict[str, object] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx2.Response(
            200,
            json={
                "model": "jev-latest",
                "usage": {"input_tokens": 42, "output_tokens": 2},
                "answers": {"q0": {"type": "noul", "noul": 0.88}},
            },
        )

    client = jev.build_judge_client(
        jev.JevConfig(api_key="ts-teste"),
        transport=httpx2.MockTransport(handler),
    )
    try:
        scores = jev.judge_phrases(
            [("A SA executa no pod [passo 1].", [1])],
            STEPS,
            client,
        )
    finally:
        client.close()

    assert [score.noul for score in scores] == [0.88]
    assert captured["url"] == "https://api.typesafe.ai/v1/systemone"
    body = captured["body"]
    assert body["state"]["passos"][0]["primitive"] == "P2"
    assert body["questions"]["q0"]["type"] == "noul"
    assert body["questions"]["q0"]["instructions"]["frase"] == (
        "A SA executa no pod [passo 1]."
    )
    assert body["questions"]["q0"]["criteria"]["true"] == jev.JEV_TRUE
