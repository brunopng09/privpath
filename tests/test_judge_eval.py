"""Testes do harness de avaliação do juiz (privpath/judge_eval.py).

Tudo roda offline: o modo fake é determinístico e o modo real, sem chave,
falha antes de qualquer acesso à rede.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from privpath.judge_eval import (
    DEFAULT_NO,
    DEFAULT_YES,
    GABARITOS,
    JEV_CONDITIONAL_RULE,
    JEV_FALSE,
    JEV_QUESTION,
    JEV_TRUE,
    NOUL_QUESTION,
    VERDICTOS,
    FakeJudge,
    JudgeCase,
    JudgeError,
    JudgeOutcome,
    TypeSafeJudge,
    build_question,
    build_state,
    classify,
    evaluate,
    load_corpus,
    main,
    validate_thresholds,
)
from privpath.primitives import Step

CORPUS = (
    Path(__file__).resolve().parents[1] / "fixtures" / "judge_corpus" / "cases.json"
)

STEP = Step(
    primitive="P6",
    title="pode criar RoleBinding em backend",
    detail="pode ligar qualquer Role ou ClusterRole em backend",
    evidence="RoleBinding/example (ns backend) -> Role/example (ns backend)",
)


def raw_case(
    case_id: str = "case-01",
    gabarito: str = "aceita",
    **overrides: object,
) -> dict[str, object]:
    case: dict[str, object] = {
        "id": case_id,
        "passo": {
            "primitive": "P6",
            "title": "pode criar RoleBinding em backend",
            "detail": "pode ligar qualquer Role ou ClusterRole em backend",
            "evidence": "RoleBinding/example (ns backend) -> Role/example (ns backend)",
        },
        "frase": "O sujeito pode criar RoleBindings em backend.",
        "gabarito": gabarito,
        "nota": "",
    }
    case.update(overrides)
    return case


def write_cases(tmp_path: Path, cases: object) -> Path:
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
    return path


def make_case(case_id: str, expected: str) -> JudgeCase:
    return JudgeCase(
        id=case_id,
        step=STEP,
        sentence="Frase de teste.",
        expected=expected,
        note="",
    )


# ------------------------------------------------------------------ carregamento


def test_corpus_has_44_cases_with_expected_distribution():
    cases = load_corpus(CORPUS)

    assert len(cases) == 44
    assert Counter(case.expected for case in cases) == Counter(
        {"aceita": 13, "rejeita": 15, "inconclusivo": 16}
    )
    assert all(case.expected in GABARITOS for case in cases)


def test_corpus_ids_are_deterministic_and_unique():
    cases = load_corpus(CORPUS)

    assert [case.id for case in cases] == [
        f"case-{index:02d}" for index in range(1, 45)
    ]
    assert len({case.id for case in cases}) == 44


def test_corpus_steps_are_well_formed_and_notes_match_the_gabarito():
    cases = load_corpus(CORPUS)

    for case in cases:
        assert case.step.primitive.startswith("P")
        assert case.step.title and case.step.detail and case.step.evidence
        assert case.sentence
        assert case.note.startswith(f"{case.expected}:")


def test_load_corpus_accepts_missing_optional_nota(tmp_path):
    raw = raw_case()
    del raw["nota"]

    cases = load_corpus(write_cases(tmp_path, [raw]))

    assert len(cases) == 1
    assert cases[0].note == ""


def test_load_corpus_rejects_missing_required_field(tmp_path):
    raw = raw_case()
    del raw["frase"]

    with pytest.raises(ValueError, match="campo obrigatório ausente: frase"):
        load_corpus(write_cases(tmp_path, [raw]))


def test_load_corpus_rejects_missing_step_field(tmp_path):
    raw = raw_case()
    del raw["passo"]["detail"]  # type: ignore[index]

    with pytest.raises(
        ValueError, match="campo obrigatório ausente em 'passo': detail"
    ):
        load_corpus(write_cases(tmp_path, [raw]))


def test_load_corpus_rejects_gabarito_out_of_domain(tmp_path):
    with pytest.raises(ValueError, match="gabarito inválido"):
        load_corpus(write_cases(tmp_path, [raw_case(gabarito="talvez")]))


def test_load_corpus_rejects_unknown_field(tmp_path):
    raw = raw_case()
    raw["extra"] = "surpresa"

    with pytest.raises(ValueError, match="campo desconhecido: extra"):
        load_corpus(write_cases(tmp_path, [raw]))


def test_load_corpus_rejects_duplicate_ids(tmp_path):
    cases = [raw_case(), raw_case()]

    with pytest.raises(ValueError, match="id duplicado: case-01"):
        load_corpus(write_cases(tmp_path, cases))


def test_load_corpus_rejects_invalid_json(tmp_path):
    path = tmp_path / "cases.json"
    path.write_text("{isso não é json", encoding="utf-8")

    with pytest.raises(ValueError, match="JSON inválido"):
        load_corpus(path)


def test_load_corpus_rejects_non_list(tmp_path):
    with pytest.raises(ValueError, match="lista JSON"):
        load_corpus(write_cases(tmp_path, {"casos": []}))


def test_load_corpus_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="corpus não encontrado"):
        load_corpus(tmp_path / "nao-existe.json")


def test_main_with_invalid_corpus_exits_2_with_clear_message(tmp_path, capsys):
    path = write_cases(tmp_path, {"nope": True})

    code = main([str(path), "--fake"])

    captured = capsys.readouterr()
    assert code == 2
    assert "erro:" in captured.err
    assert "lista JSON" in captured.err


# --------------------------------------------------------------- classificação


def test_classify_uses_thresholds_inclusively():
    assert classify(0.70) == "aceita"
    assert classify(0.30) == "rejeita"
    assert classify(0.69) == "inconclusivo"
    assert classify(0.31) == "inconclusivo"
    assert classify(0.50, yes=0.9, no=0.1) == "inconclusivo"


def test_classify_rejects_score_out_of_range():
    with pytest.raises(ValueError, match="score fora de"):
        classify(1.5)


def test_validate_thresholds_rejects_inverted_or_out_of_range_values():
    with pytest.raises(ValueError, match="thresholds inválidos"):
        validate_thresholds(0.3, 0.7)
    with pytest.raises(ValueError, match="thresholds inválidos"):
        validate_thresholds(1.2, 0.3)


# ---------------------------------------------------------------- montagem Noul


def test_state_and_question_assembly_mirror_the_step():
    case = load_corpus(CORPUS)[0]
    state = build_state(case.step)
    question = build_question(case)

    passos = state["passos"]
    assert isinstance(passos, list)
    assert len(passos) == 1
    entry = passos[0]
    assert isinstance(entry, dict)
    assert entry["passo"] == 1
    assert entry["primitive"] == case.step.primitive
    assert entry["title"] == case.step.title
    assert entry["detail"] == case.step.detail
    assert entry["evidence"] == case.step.evidence
    assert entry["conditional_reason"] == case.step.conditional_reason

    assert question["type"] == "noul"
    instructions = question["instructions"]
    assert isinstance(instructions, dict)
    assert instructions["frase"] == case.sentence
    assert instructions["passos_citados"] == [1]
    assert instructions["pergunta"] == JEV_QUESTION
    assert instructions["regra_condicional"] == JEV_CONDITIONAL_RULE
    criteria = question["criteria"]
    assert isinstance(criteria, dict)
    assert criteria == {"true": JEV_TRUE, "false": JEV_FALSE}


def test_optional_conditional_reason_is_parsed_and_mirrored(tmp_path):
    raw = raw_case()
    raw["passo"]["conditional_reason"] = "só se o Secret legado existir"
    case = load_corpus(write_cases(tmp_path, [raw]))[0]

    assert case.step.conditional_reason == "só se o Secret legado existir"
    entry = build_state(case.step)["passos"][0]
    assert entry["conditional_reason"] == "só se o Secret legado existir"
    question = build_question(case)
    assert question["instructions"]["regra_condicional"] == JEV_CONDITIONAL_RULE


def test_optional_conditional_reason_accepts_null_and_keeps_old_shape(tmp_path):
    raw = raw_case()
    raw["passo"]["conditional_reason"] = None
    case = load_corpus(write_cases(tmp_path, [raw]))[0]

    assert case.step.conditional_reason is None
    assert build_state(case.step)["passos"][0]["conditional_reason"] is None


def test_optional_conditional_reason_rejects_non_string(tmp_path):
    raw = raw_case()
    raw["passo"]["conditional_reason"] = 123

    with pytest.raises(ValueError, match="conditional_reason.*string ou null"):
        load_corpus(write_cases(tmp_path, [raw]))


# ------------------------------------------------------------------ modo fake


def test_fake_mode_on_the_full_corpus_is_100_percent_and_exit_zero(capsys):
    code = main([str(CORPUS), "--fake"])

    captured = capsys.readouterr()
    assert code == 0
    assert "MODO FAKE (sem rede)" in captured.out
    assert "agreement  : 1.000 (44/44)" in captured.out
    assert "falhas     : nenhuma" in captured.out


def test_fake_mode_json_is_parseable_and_complete(capsys):
    code = main([str(CORPUS), "--fake", "--json"])

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert code == 0
    assert "MODO FAKE (sem rede)" in captured.err
    assert data["mode"] == "fake"
    assert data["thresholds"] == {"yes": DEFAULT_YES, "no": DEFAULT_NO}
    assert data["aggregate"]["cases"] == 44
    assert data["aggregate"]["correct"] == 44
    assert data["aggregate"]["agreement"] == 1.0
    assert data["aggregate"]["exit_code"] == 0
    assert len(data["cases"]) == 44
    assert data["aggregate"]["confusion"]["aceita"]["aceita"] == 13
    assert data["aggregate"]["confusion"]["rejeita"]["rejeita"] == 15
    assert data["aggregate"]["confusion"]["inconclusivo"]["inconclusivo"] == 16


def test_custom_thresholds_change_verdicts_and_fail_the_fake_gate(capsys):
    code = main([str(CORPUS), "--fake", "--yes", "0.99", "--json"])

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    by_id = {case["id"]: case for case in data["cases"]}
    assert code == 1
    assert data["aggregate"]["agreement"] < 1.0
    assert data["aggregate"]["exit_code"] == 1
    # 0.95 (aceita) fica abaixo de --yes 0.99 e cai no meio.
    assert by_id["case-03"]["veredito"] == "inconclusivo"
    # 0.05 (rejeita) continua <= --no 0.30.
    assert by_id["case-02"]["veredito"] == "rejeita"


def test_custom_no_threshold_also_moves_rejeita_to_inconclusivo():
    assert classify(0.05, yes=0.96, no=0.04) == "inconclusivo"


def test_evaluate_with_fake_judge_has_perfect_agreement():
    cases = load_corpus(CORPUS)

    report = evaluate(cases, FakeJudge())

    assert report.agreement == 1.0
    assert report.correct == 44
    assert report.exit_code() == 0
    assert report.fake is True
    assert report.failures() == ()


# ------------------------------------------------------------------- confusão


class StubJudge:
    """Juiz de teste: score fixo por ID, sem rede."""

    mode = "real"

    def __init__(self, scores: dict[str, float]) -> None:
        self.scores = scores

    def judge(self, case: JudgeCase) -> JudgeOutcome:
        return JudgeOutcome(score=self.scores[case.id], input_tokens=10, output_tokens=1)


def test_confusion_matrix_is_3x3_and_counts_every_outcome():
    cases = [
        make_case("a1", "aceita"),
        make_case("a2", "aceita"),
        make_case("r1", "rejeita"),
        make_case("i1", "inconclusivo"),
    ]
    judge = StubJudge({"a1": 0.95, "a2": 0.5, "r1": 0.95, "i1": 0.05})

    report = evaluate(cases, judge)
    matrix = report.confusion()

    assert set(matrix) == set(GABARITOS)
    assert all(set(row) == set(VERDICTOS) for row in matrix.values())
    assert matrix["aceita"] == {"aceita": 1, "rejeita": 0, "inconclusivo": 1}
    assert matrix["rejeita"] == {"aceita": 1, "rejeita": 0, "inconclusivo": 0}
    assert matrix["inconclusivo"] == {"aceita": 0, "rejeita": 1, "inconclusivo": 0}
    assert sum(sum(row.values()) for row in matrix.values()) == 4
    assert report.correct == 1
    assert report.agreement == 0.25
    assert {result.case.id for result in report.failures()} == {"a2", "r1", "i1"}


def test_agreement_by_class_and_usage_totals():
    cases = [
        make_case("a1", "aceita"),
        make_case("a2", "aceita"),
        make_case("r1", "rejeita"),
        make_case("i1", "inconclusivo"),
    ]
    judge = StubJudge({"a1": 0.95, "a2": 0.5, "r1": 0.95, "i1": 0.05})

    report = evaluate(cases, judge)
    by_class = report.agreement_by_class()

    assert by_class["aceita"] == {"total": 2, "correct": 1, "agreement": 0.5}
    assert by_class["rejeita"] == {"total": 1, "correct": 0, "agreement": 0.0}
    assert by_class["inconclusivo"] == {"total": 1, "correct": 0, "agreement": 0.0}
    assert report.input_tokens == 40
    assert report.output_tokens == 4
    # No modo real o resultado é reportado, mas não é gate.
    assert report.exit_code() == 0


def test_agreement_by_class_with_empty_class_is_one():
    cases = [make_case("a1", "aceita")]

    report = evaluate(cases, StubJudge({"a1": 0.95}))

    assert report.agreement_by_class()["rejeita"]["agreement"] == 1.0


# --------------------------------------------------------------- juiz real (sem rede)


class StubClient:
    """Cliente TypeSafe de teste: captura a chamada e devolve uma answer fixa."""

    def __init__(self, noul: float = 0.91) -> None:
        self.noul = noul
        self.calls: list[dict[str, object]] = []
        self.usage = SimpleNamespace(input_tokens=12, output_tokens=3)

    def system_one(self, state: object, questions: dict[str, object], **kwargs: object):
        self.calls.append({"state": state, "questions": questions, **kwargs})
        return SimpleNamespace(
            nouls={NOUL_QUESTION: SimpleNamespace(noul=self.noul)},
            usage=self.usage,
        )


def test_typesafe_judge_with_injected_client_extracts_score_and_usage():
    case = load_corpus(CORPUS)[0]
    client = StubClient(noul=0.91)
    judge = TypeSafeJudge(client=client)

    outcome = judge.judge(case)

    assert outcome.score == 0.91
    assert outcome.input_tokens == 12
    assert outcome.output_tokens == 3
    assert len(client.calls) == 1
    call = client.calls[0]
    state = call["state"]
    assert isinstance(state, dict)
    assert state["passos"][0]["primitive"] == case.step.primitive
    questions = call["questions"]
    assert isinstance(questions, dict)
    assert questions[NOUL_QUESTION]["instructions"]["frase"] == case.sentence
    assert "model" not in call


def test_typesafe_judge_reports_missing_answer_as_judge_error():
    case = load_corpus(CORPUS)[0]
    client = StubClient()
    client.system_one = lambda state, questions, **kwargs: SimpleNamespace(
        nouls={}, usage=SimpleNamespace(input_tokens=1, output_tokens=0)
    )
    judge = TypeSafeJudge(client=client)

    with pytest.raises(JudgeError, match="sem a answer Noul"):
        judge.judge(case)


def test_real_mode_without_api_key_is_exit_2_without_network(monkeypatch, capsys):
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)

    code = main([str(CORPUS)])

    captured = capsys.readouterr()
    assert code == 2
    assert "TYPESAFE_API_KEY" in captured.err
    assert "--fake" in captured.err


def test_typesafe_judge_requires_key_without_injected_client(monkeypatch):
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)

    with pytest.raises(JudgeError, match="TYPESAFE_API_KEY"):
        TypeSafeJudge()
