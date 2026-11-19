"""Testes da remediação verificada: loop propõe -> valida -> reexecuta -> prova."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

import pytest
import yaml

from privpath.engine import analyze
from privpath.model import Subject
from privpath.parser import load
from privpath.remediate import (
    extract_yaml,
    remediate_command,
)

ROOT = Path(__file__).resolve().parents[1]

ORIGINAL = """apiVersion: rbac.authorization.k8s.io/v1
kind: ServiceAccount
metadata:
  name: runner
  namespace: x
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: x
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: runner-pods
  namespace: x
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-creator
subjects:
  - kind: ServiceAccount
    name: runner
    namespace: x
"""

FIXED = ORIGINAL.replace('verbs: ["create"]', 'verbs: ["get"]')
NO_ROLE = ORIGINAL.split("---")[0] + "---" + ORIGINAL.split("---")[2]
NO_SUBJECT = FIXED.replace(
    "subjects:\n  - kind: ServiceAccount\n    name: runner\n    namespace: x",
    "subjects: []",
)
BROKEN_RULES = ORIGINAL.replace(
    'rules:\n  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["create"]',
    'rules: {isto: "nao e uma lista de regras"}',
)


class FakeClient:
    """Transporte falso: devolve respostas pré-programadas e registra chamadas."""

    def __init__(self, responses, fenced: bool = True) -> None:
        if isinstance(responses, str):
            responses = [responses]
        self.responses = list(responses)
        self.fenced = fenced
        self.calls: list[tuple[str, str]] = []

    def chat(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        response = self.responses[min(len(self.calls) - 1, len(self.responses) - 1)]
        if self.fenced:
            return f"```yaml\n{response}\n```"
        return response


def write_dump(path: Path, text: str = ORIGINAL) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def make_args(source: Path, out: Path, iterations: int = 3) -> argparse.Namespace:
    return argparse.Namespace(
        paths=[str(source)],
        subject="sa:runner",
        namespace="x",
        max_iterations=iterations,
        out=str(out),
    )


def document_keys(text: str):
    """Multiset de (kind, namespace, name), achatando kind: List como o parser."""
    documents = list(yaml.safe_load_all(text))
    keys: Counter = Counter()
    for document in documents:
        if document is None:
            continue
        if document.get("kind") == "List":
            for item in document.get("items") or []:
                metadata = item.get("metadata") or {}
                keys[(item.get("kind"), metadata.get("namespace"), metadata.get("name"))] += 1
        else:
            metadata = document.get("metadata") or {}
            keys[(document.get("kind"), metadata.get("namespace"), metadata.get("name"))] += 1
    return keys


# --------------------------------------------------------------------------- #
# Convergência
# --------------------------------------------------------------------------- #


def test_converges_in_one_iteration_and_proves_by_reexecution(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 1
    assert out.exists()
    # Nunca toca no arquivo original.
    assert source.read_text(encoding="utf-8") == ORIGINAL
    # O YAML final parseia e preserva o multiset de objetos.
    final_text = out.read_text(encoding="utf-8")
    assert document_keys(final_text) == document_keys(ORIGINAL)
    # E a prova é a análise reexecutada no arquivo gravado.
    catalog = load([str(out)])
    assert analyze(catalog, Subject(kind="ServiceAccount", name="runner", namespace="x")) == []
    assert "análise reexecutada: 0 caminhos para node-access" in captured.out
    assert "remediação verificada em 1 iteração" in captured.out
    assert "Role/pod-creator" in captured.out


def test_no_path_exits_0_without_needing_llm_config(tmp_path, capsys, monkeypatch):
    for name in ("PRIVPATH_LLM_API_KEY", "PRIVPATH_LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.subject = "user:alice"

    code = remediate_command(args, client=None)

    captured = capsys.readouterr()
    assert code == 0
    assert "nenhum caminho para remediar" in captured.out
    assert not out.exists()


def test_kind_list_dump_is_flattened_for_validation(tmp_path, capsys):
    source = tmp_path / "rbac.yaml"
    source.write_text(
        yaml.safe_dump(
            {"apiVersion": "v1", "kind": "List", "items": list(yaml.safe_load_all(ORIGINAL))},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    fixed_docs = list(yaml.safe_load_all(ORIGINAL))
    fixed_docs[1]["rules"][0]["verbs"] = ["get"]
    fixed = yaml.safe_dump(
        {"apiVersion": "v1", "kind": "List", "items": fixed_docs},
        sort_keys=False,
    )
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(fixed)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert "análise reexecutada: 0 caminhos para node-access" in captured.out
    written = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert written["kind"] == "List"
    assert len(written["items"]) == 3


def test_converges_on_second_iteration_using_corrected_yaml_as_new_base(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([ORIGINAL, FIXED])

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 2
    assert "remediação verificada em 2 iteração" in captured.out
    # A segunda chamada recebe o estado corrigido (ainda inseguro) + o motivo.
    second_prompt = fake.calls[1][1]
    assert "ainda há 1 caminho(s) para node-access" in second_prompt
    assert out.read_text(encoding="utf-8").strip() == FIXED.strip()


def test_recovers_after_a_rejected_proposal(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient([NO_ROLE, FIXED])

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 0
    assert len(fake.calls) == 2
    assert "objetos do dump não preservados" in captured.out
    assert "remediação verificada em 2 iteração" in captured.out
    assert out.exists()


def test_prompt_carries_full_dump_path_evidence_and_crown(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(FIXED)

    assert remediate_command(make_args(source, out), client=fake) == 0

    system, user = fake.calls[0]
    assert "APENAS" in system and "```yaml" in system
    assert "Mantenha" in system
    assert "node-access" in user
    assert "RoleBinding/runner-pods" in user
    assert "Role/pod-creator" in user
    assert 'verbs: ["create"]' in user  # dump completo, não um fragmento
    assert "ServiceAccount" in user and "metadata:" in user
    capsys.readouterr()


def test_deterministic_iteration_path(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out_a = tmp_path / "a.yaml"
    out_b = tmp_path / "b.yaml"
    fake_a = FakeClient(FIXED)
    fake_b = FakeClient(FIXED)

    code_a = remediate_command(make_args(source, out_a), client=fake_a)
    first = capsys.readouterr().out
    code_b = remediate_command(make_args(source, out_b), client=fake_b)
    second = capsys.readouterr().out

    assert (code_a, code_b) == (0, 0)
    assert fake_a.calls == fake_b.calls
    assert out_a.read_text(encoding="utf-8") == out_b.read_text(encoding="utf-8")
    # Mesmas iterações: a única diferença esperada é o caminho do arquivo.
    assert first.replace(str(out_a), "<out>") == second.replace(str(out_b), "<out>")


# --------------------------------------------------------------------------- #
# Falhas de validação
# --------------------------------------------------------------------------- #


def test_removing_an_object_fails_and_writes_only_suffixed_last_state(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(NO_ROLE)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert len(fake.calls) == 3
    assert not out.exists()
    last = tmp_path / "remediated-last.yaml"
    assert last.exists()
    assert "Role/pod-creator" in captured.out
    assert "objetos do dump não preservados" in captured.out
    assert "não convergiu em 3 iterações" in captured.out
    # O original permanece intacto mesmo no caminho de falha.
    assert source.read_text(encoding="utf-8") == ORIGINAL
    # O estado sufixado é exatamente a proposta reprovada (sem exagero de confiança).
    assert last.read_text(encoding="utf-8").strip() == NO_ROLE.strip()


def test_removing_the_subject_from_binding_fails_validation(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(NO_SUBJECT)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "sujeito-alvo" in captured.out
    assert "nenhum binding" in captured.out


@pytest.mark.parametrize(
    "payload",
    [
        "```yaml\napiVersion: [\n```",  # YAML sintaticamente inválido
        "```yaml\nisto nao e yaml de verdade\n```",  # escalar, não objeto
        "desculpe, nao consigo responder",  # sem bloco nem apiVersion
    ],
)
def test_invalid_yaml_fails_with_reason(tmp_path, capsys, payload):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(payload, fenced=False)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "yaml inválido" in captured.out
    assert "não convergiu em 3 iterações" in captured.out


def test_structurally_invalid_rbac_is_rejected_without_crashing(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(BROKEN_RULES)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert not out.exists()
    assert "não pôde ser analisado pelo motor" in captured.out
    assert "não convergiu em 3 iterações" in captured.out


def test_identical_yaml_runs_all_iterations_and_never_claims_success(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    fake = FakeClient(ORIGINAL)

    code = remediate_command(make_args(source, out), client=fake)

    captured = capsys.readouterr()
    assert code == 1
    assert len(fake.calls) == 3
    assert not out.exists()
    assert captured.out.count("iteração ") == 3
    assert "ainda 1 caminho(s) para node-access" in captured.out
    assert "não convergiu em 3 iterações" in captured.out


# --------------------------------------------------------------------------- #
# Configuração, proteção de arquivos e extração
# --------------------------------------------------------------------------- #


def test_service_account_without_namespace_exits_2(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    args = make_args(source, out)
    args.namespace = None

    code = remediate_command(args, client=FakeClient(FIXED))

    captured = capsys.readouterr()
    assert code == 2
    assert "ServiceAccount exige -n" in captured.err
    assert not out.exists()


def test_missing_llm_config_exits_2_without_calling_anything(tmp_path, capsys, monkeypatch):
    for name in (
        "PRIVPATH_LLM_BASE_URL",
        "PRIVPATH_LLM_API_KEY",
        "PRIVPATH_LLM_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"

    code = remediate_command(make_args(source, out), client=None)

    captured = capsys.readouterr()
    assert code == 2
    assert "PRIVPATH_LLM_API_KEY" in captured.err
    assert "PRIVPATH_LLM_MODEL" in captured.err
    assert not out.exists()


def test_default_client_is_built_from_llm_config(tmp_path, capsys, monkeypatch):
    import privpath.llm as llm

    config = llm.LLMConfig(base_url="http://unused.local/v1", api_key="k", model="m")
    built: dict = {}

    class FakeLLMClient:
        def __init__(self, received_config) -> None:
            built["config"] = received_config

        def chat(self, system, user):
            return f"```yaml\n{FIXED}\n```"

    monkeypatch.setattr(llm.LLMConfig, "from_env", classmethod(lambda cls: config))
    monkeypatch.setattr(llm, "LLMClient", FakeLLMClient)

    source = write_dump(tmp_path / "rbac.yaml")
    out = tmp_path / "remediated.yaml"
    code = remediate_command(make_args(source, out), client=None)

    assert code == 0
    assert built["config"] is config
    assert out.exists()
    capsys.readouterr()


def test_never_overwrites_original_or_existing_output(tmp_path, capsys):
    source = write_dump(tmp_path / "rbac.yaml")
    fake = FakeClient(FIXED)

    # 1) saída apontando para o próprio dump de entrada: recusa.
    code = remediate_command(make_args(source, source), client=fake)
    assert code == 2
    assert source.read_text(encoding="utf-8") == ORIGINAL
    assert fake.calls == []

    # 2) saída já existente: recusa sem sobrescrever.
    out = tmp_path / "remediated.yaml"
    out.write_text("sentinel\n", encoding="utf-8")
    code = remediate_command(make_args(source, out), client=fake)
    assert code == 2
    assert out.read_text(encoding="utf-8") == "sentinel\n"
    assert fake.calls == []
    assert "já existe" in capsys.readouterr().err


def test_extract_yaml_variants():
    assert extract_yaml("```yaml\napiVersion: v1\nkind: List\n```") == (
        "apiVersion: v1\nkind: List"
    )
    assert extract_yaml("prosa antes\napiVersion: v1\nkind: List\nprosa depois") == (
        "apiVersion: v1\nkind: List\nprosa depois"
    )
    assert extract_yaml("```\napiVersion: v1\nkind: List\n```") == (
        "apiVersion: v1\nkind: List"
    )
    assert extract_yaml("sem nada relevante") is None


def test_cli_remediate_without_env_exits_2(tmp_path, capsys, monkeypatch):
    """Smoke do comando real: sem configuração, mensagem + exit 2."""
    for name in (
        "PRIVPATH_LLM_BASE_URL",
        "PRIVPATH_LLM_API_KEY",
        "PRIVPATH_LLM_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    from privpath.cli import main

    out = tmp_path / "remediated.yaml"
    code = main(
        [
            "remediate",
            str(ROOT / "fixtures" / "lab"),
            "-s",
            "sa:ci-runner",
            "-n",
            "backend",
            "-o",
            str(out),
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "configuração de LLM ausente" in captured.err
    assert not out.exists()
