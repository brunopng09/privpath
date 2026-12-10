"""Remediação de RBAC por LLM, verificada pelo próprio motor de análise.

O LLM propõe um dump YAML inteiro corrigido; este módulo não confia na
proposta. Antes de gravar qualquer coisa ele:

1. extrai e parseia o YAML (bloco ```yaml ou a partir de ``apiVersion``);
2. valida o contrato do candidato: mesmo multiset de objetos e, em
   Role/ClusterRole, **somente** a lista ``rules`` pode mudar. Nenhum outro
   campo (metadata, labels, subjects, roleRef, workload spec, ...) pode ser
   tocado; documentos de outros kinds precisam ficar idênticos;
3. reexecuta a busca COMPLETA para o sujeito com ``engine.analyze_result``,
   comparando todas as crowns antes/depois. A crown alvo precisa desaparecer,
   nenhuma crown nova pode surgir e a busca não pode estar truncada;
4. só considera ``last_attempt`` uma proposta que parseou, passou no contrato
   e foi carregada/analisada pelo motor. Respostas inválidas, objetos
   removidos, mudanças fora de ``rules`` e o dump original nunca viram
   ``-last``.

A saída nunca sobrescreve o dump original nem arquivos pré-existentes: tanto
``--out`` quanto ``<out>-last.yaml`` são criados de forma exclusiva (sem
sobrescrita em corrida).

Limites explícitos (sem truncamento silencioso):

* o dump enviado ao LLM deve ter no máximo ``MAX_DUMP_BYTES`` (256 KiB) em
  UTF-8; acima disso o comando falha ANTES de chamar o cliente;
* ``LLMClient.chat`` recusa system+user acima de ``MAX_CONTEXT_BYTES``
  (512 KiB) e pede ``max_tokens=4096``;
* a verificação usa ``max_paths``/``max_expansions`` altos; se o motor ainda
  assim marcar a busca como incompleta, a convergência NÃO é declarada.
"""

from __future__ import annotations

import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Protocol, Sequence

import yaml

from . import engine
from .engine import EscalationPath
from .model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    ROLE,
    ROLE_BINDING,
    Subject,
)
from .parser import load
from .report import format_path
from .subjects import parse_subject

BINDING_KINDS = frozenset({ROLE_BINDING, CLUSTER_ROLE_BINDING})
VERBOSE_KINDS = frozenset({ROLE, CLUSTER_ROLE})

# Limite de entrada da remediação. O dump inteiro vai no prompt, então recusar
# cedo é mais honesto (e mais barato) do que truncar o contexto em silêncio.
MAX_DUMP_BYTES = 256 * 1024

# A verificação não usa os defaults curtos do CLI/engine: a remediação precisa
# de uma busca exaustiva para poder comparar TODAS as crowns. Se mesmo estes
# limites truncarem, o resultado é "não convergiu", nunca sucesso.
REMEDIATE_MAX_PATHS = 1_000
REMEDIATE_MAX_EXPANSIONS = 100_000

# ``all_paths=True`` enumera rotas alternativas (inclusive para o mesmo crown)
# e deixa o prompt mais completo. A completude continua sendo reportada pelo
# motor; nenhuma rota é assumida como inexistente quando há truncamento.
REMEDIATE_ALL_PATHS = True

_TRUNCATION_LABELS = {
    "max_depth": "limite de profundidade (max_depth)",
    "max_paths": "limite de caminhos (max_paths)",
    "max_expansions": "limite de expansões (max_expansions)",
}

# Mensagem única de configuração: o LLM precisa de chave e modelo.
_CONFIG_MESSAGE = (
    "configuração de LLM ausente: defina PRIVPATH_LLM_BASE_URL, "
    "PRIVPATH_LLM_API_KEY e PRIVPATH_LLM_MODEL (ou injete um client com chat())."
)

# Ponto de injeção para testes; em produção a implementação viva do engine é
# usada (``engine.analyze_result``).
analyze_result = None


class ChatClient(Protocol):
    """Interface mínima esperada de privpath.llm.LLMClient (injetável em teste)."""

    def chat(self, system: str, user: str) -> str:  # pragma: no cover - protocolo
        ...


SYSTEM_PROMPT = """Você é um engenheiro de segurança de RBAC do Kubernetes.
Você recebe um dump YAML completo de RBAC e um caminho de escalada de privilégio \
encontrado pelo analisador. Sua tarefa é devolver o dump YAML INTEIRO corrigido, \
removendo ou apertando as permissões que causam o caminho.

REGRAS:
1. A ÚNICA alteração permitida é a lista `rules` de objetos Role e ClusterRole. \
Remova ou restrinja somente regras que contribuem para o caminho de escalada.
2. Mantenha todo o resto do dump intacto. NÃO altere nenhum outro campo: \
metadata, labels, annotations, subjects, roleRef, namespace, apiVersion, kind, \
aggregationRule ou specs de workloads. Não crie, não renomeie e não remova \
objetos.
3. O sujeito-alvo deve continuar como subject de ao menos um binding.
4. Não introduza nenhuma crown jewel nova. Crowns que já existiam fora do alvo \
podem permanecer; não é necessário removê-las, mas não as amplie.
5. Se for necessário, troque verbos por equivalentes mais fracos (ex.: "*" -> "get") \
ou remova apenas o recurso/verbo perigoso da regra.
6. O YAML resultante precisa ser sintaticamente válido (apiVersion/kind/metadata).

FORMATO DE RESPOSTA (obrigatório):
Responda APENAS com um único bloco ```yaml ... ``` contendo o dump YAML inteiro \
corrigido. Sem prosa, sem explicações e sem diff fora do bloco."""


# --------------------------------------------------------------------------- #
# YAML: leitura, extração e parse
# --------------------------------------------------------------------------- #


def _read_dump(files: Iterable[str]) -> str:
    """Concatena os arquivos carregados num único dump YAML."""
    parts: list[str] = []
    for raw in files:
        path = Path(raw)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = path.read_text(encoding="utf-8-sig")
        text = text.strip()
        if text:
            parts.append(text)
    return "\n---\n".join(parts)


_FENCED_YAML = re.compile(
    r"```[ \t]*(?:yaml|yml)[ \t]*\r?\n(.*?)```",
    re.IGNORECASE | re.DOTALL,
)
_FENCED_ANY = re.compile(r"```[ \t]*\r?\n(.*?)```", re.DOTALL)


def extract_yaml(response: str) -> str | None:
    """Extrai o YAML da resposta do LLM.

    Ordem: bloco ```yaml/```yml; bloco genérico que contenha ``apiVersion``;
    do primeiro ``apiVersion`` até o fim. Devolve None se não achar nada.
    """
    if not isinstance(response, str):
        return None
    match = _FENCED_YAML.search(response)
    if match is not None:
        candidate = match.group(1)
    else:
        generic = next(
            (
                m.group(1)
                for m in _FENCED_ANY.finditer(response)
                if "apiVersion" in m.group(1)
            ),
            None,
        )
        if generic is not None:
            candidate = generic
        else:
            index = response.find("apiVersion")
            if index < 0:
                return None
            candidate = response[index:]
    candidate = candidate.strip()
    return candidate or None


def _flatten_documents(raw_documents: Iterable[object]) -> list[dict]:
    docs: list[dict] = []
    for document in raw_documents:
        if document is None:
            continue
        if not isinstance(document, dict):
            raise ValueError("yaml inválido: documento não é um mapeamento/objeto")
        if document.get("kind") == "List":
            raw_items = document.get("items")
            if raw_items is None:
                items = []
            elif isinstance(raw_items, list):
                items = raw_items
            else:
                raise ValueError("yaml inválido: objeto kind=List sem lista em items")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("yaml inválido: item de kind=List não é um objeto")
                docs.append(item)
            continue
        docs.append(document)
    return docs


def _parse_raw_documents(text: str) -> list[dict]:
    """Parseia os documentos de topo, preservando wrappers ``kind: List``."""
    try:
        raw_documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ValueError(f"yaml inválido: {exc}") from exc
    documents: list[dict] = []
    for document in raw_documents:
        if document is None:
            continue
        if not isinstance(document, dict):
            raise ValueError("yaml inválido: documento não é um mapeamento/objeto")
        documents.append(document)
    if not documents:
        raise ValueError("yaml inválido: nenhum objeto YAML encontrado")
    return documents


def _parse_documents(text: str) -> list[dict]:
    """Parseia o dump inteiro; qualquer problema vira ValueError com motivo."""
    return _flatten_documents(_parse_raw_documents(text))


def _object_key(document: dict) -> tuple[str, str | None, str | None] | None:
    kind = document.get("kind")
    if not isinstance(kind, str) or not kind:
        return None
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    namespace = metadata.get("namespace")
    name = metadata.get("name")
    return (
        kind,
        str(namespace) if namespace else None,
        str(name) if name is not None else None,
    )


def _object_keys(documents: Iterable[dict]) -> Counter:
    keys: Counter = Counter()
    for document in documents:
        key = _object_key(document)
        if key is not None:
            keys[key] += 1
    return keys


def _format_key(key: tuple[str, str | None, str | None] | None) -> str:
    if key is None:
        return "documento sem kind/metadata"
    kind, namespace, name = key
    label = f"{kind}/{name}"
    if namespace:
        label += f" (ns {namespace})"
    return label


def _canonical(document: object) -> str:
    return yaml.safe_dump(document, sort_keys=True, allow_unicode=True)


# --------------------------------------------------------------------------- #
# Validações do contrato do candidato
# --------------------------------------------------------------------------- #

_RULE_LIST_FIELDS = frozenset(
    {"verbs", "apiGroups", "resources", "resourceNames", "nonResourceURLs"}
)


def _validate_rules_structure(documents: Iterable[dict]) -> str | None:
    """Garante que ``rules`` de Role/ClusterRole tem a forma aceita pelo K8s."""
    for document in documents:
        if document.get("kind") not in VERBOSE_KINDS:
            continue
        if "rules" not in document:
            continue
        rules = document.get("rules")
        if rules is None:
            continue  # equivale a ausência de regras
        label = _format_key(_object_key(document))
        if not isinstance(rules, list):
            return (
                f"estrutura de rules inválida em {label}: rules deve ser uma "
                "lista de mapeamentos"
            )
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                return (
                    f"estrutura de rules inválida em {label}: rules[{index}] "
                    "não é um mapeamento"
                )
            for field in sorted(_RULE_LIST_FIELDS):
                if field not in rule or rule[field] is None:
                    continue
                values = rule[field]
                if not isinstance(values, list) or any(
                    not isinstance(value, str) for value in values
                ):
                    return (
                        f"estrutura de rules inválida em {label}: "
                        f"rules[{index}].{field} deve ser uma lista de strings"
                    )
    return None


def _list_envelopes(raw_documents: Iterable[dict]) -> list[dict]:
    """Documentos ``kind: List`` sem ``items`` (o envelope não pode mudar)."""
    return [
        {key: value for key, value in document.items() if key != "items"}
        for document in raw_documents
        if document.get("kind") == "List"
    ]


def _validate_list_envelopes(
    original_raw_documents: Sequence[dict],
    proposed_raw_documents: Sequence[dict],
) -> str | None:
    """Um wrapper ``kind: List`` é documento de outro kind: envelope idêntico."""
    before = _list_envelopes(original_raw_documents)
    after = _list_envelopes(proposed_raw_documents)
    if Counter(_canonical(envelope) for envelope in before) == Counter(
        _canonical(envelope) for envelope in after
    ):
        return None
    remaining = list(after)
    for old_envelope in before:
        old_canonical = _canonical(old_envelope)
        matched = next(
            (
                index
                for index, new_envelope in enumerate(remaining)
                if _canonical(new_envelope) == old_canonical
            ),
            None,
        )
        if matched is not None:
            remaining.pop(matched)
            continue
        for new_envelope in remaining:
            field = _first_difference(old_envelope, new_envelope)
            if field:
                return (
                    "campo fora de rules alterado em objeto kind=List: "
                    f"{field}. O envelope do List (tudo fora de items) precisa "
                    "permanecer idêntico."
                )
        return (
            "objetos do dump não preservados: documento kind=List "
            "adicionado/removido ou com envelope alterado."
        )
    return (
        "objetos do dump não preservados: documento kind=List "
        "adicionado/removido ou com envelope alterado."
    )


def _stripped_for_contract(document: dict) -> dict:
    """Cópia rasa sem ``rules`` para Role/ClusterRole.

    Todo o resto do documento (inclusive campos desconhecidos) permanece e é
    comparado. Para outros kinds, o documento inteiro é comparado.
    """
    if document.get("kind") in VERBOSE_KINDS:
        return {key: value for key, value in document.items() if key != "rules"}
    return document


def _group_all_documents(
    documents: Iterable[dict],
) -> dict[tuple[str, str | None, str | None] | None, list[dict]]:
    grouped: dict[tuple[str, str | None, str | None] | None, list[dict]] = {}
    for document in documents:
        grouped.setdefault(_object_key(document), []).append(document)
    return grouped


def _first_difference(before: object, after: object, path: str = "") -> str:
    """Primeiro caminho (ex.: ``spec.template.spec.serviceAccountName``)."""
    if type(before) is not type(after):
        return path or "<documento>"
    if isinstance(before, dict):
        for key in sorted(set(before) | set(after), key=str):
            child = f"{path}.{key}" if path else str(key)
            if key not in before or key not in after:
                return child
            difference = _first_difference(before[key], after[key], child)
            if difference:
                return difference
        return ""
    if isinstance(before, list):
        if len(before) != len(after):
            return path or "<lista>"
        for index, (old_item, new_item) in enumerate(zip(before, after)):
            difference = _first_difference(
                old_item, new_item, f"{path}[{index}]"
            )
            if difference:
                return difference
        return ""
    if before != after:
        return path or "<documento>"
    return ""


def _changed_field(
    old_documents: Sequence[dict],
    new_documents: Sequence[dict],
) -> str:
    """Acha o primeiro campo não-rules alterado entre dois grupos de mesma chave."""
    remaining = list(new_documents)
    for old_document in old_documents:
        old_stripped = _stripped_for_contract(old_document)
        old_canonical = _canonical(old_stripped)
        matched = next(
            (
                index
                for index, new_document in enumerate(remaining)
                if _canonical(_stripped_for_contract(new_document)) == old_canonical
            ),
            None,
        )
        if matched is not None:
            remaining.pop(matched)
            continue
        for new_document in remaining:
            difference = _first_difference(
                old_stripped, _stripped_for_contract(new_document)
            )
            if difference:
                return difference
        return "<documento>"
    return "<documento>"


def _validate_only_rules_changed(
    original_documents: Sequence[dict],
    proposed_documents: Sequence[dict],
) -> str | None:
    before_map = _group_all_documents(original_documents)
    after_map = _group_all_documents(proposed_documents)
    for key in sorted(
        set(before_map) | set(after_map),
        key=lambda item: (
            item is None,
            tuple(str(part) if part is not None else "" for part in (item or ())),
        ),
    ):
        old_documents = before_map.get(key, [])
        new_documents = after_map.get(key, [])
        if not old_documents or not new_documents:
            return (
                "objetos do dump não preservados: documentos sem "
                "kind/metadata mudaram de quantidade"
            )
        old_counter = Counter(
            _canonical(_stripped_for_contract(document))
            for document in old_documents
        )
        new_counter = Counter(
            _canonical(_stripped_for_contract(document))
            for document in new_documents
        )
        if old_counter == new_counter:
            continue
        field = _changed_field(old_documents, new_documents)
        label = _format_key(key)
        if key is not None and key[0] in VERBOSE_KINDS:
            return (
                f"campo fora de rules alterado em {label}: {field}. "
                "Somente a lista rules de Role/ClusterRole pode mudar."
            )
        return (
            f"campo fora de rules alterado em {label}: {field}. Documentos que "
            "não são Role/ClusterRole precisam permanecer idênticos; somente a "
            "lista rules de Role/ClusterRole pode mudar."
        )
    return None


def _validate_candidate(
    documents: list[dict],
    original_documents: Sequence[dict],
    subject: Subject,
    *,
    original_raw_documents: Sequence[dict] | None = None,
    proposed_raw_documents: Sequence[dict] | None = None,
) -> str | None:
    """Devolve o motivo da reprovação, ou None se o candidato for aceitável."""
    original_keys = _object_keys(original_documents)
    proposed_keys = _object_keys(documents)
    if proposed_keys != original_keys:
        missing = original_keys - proposed_keys
        added = proposed_keys - original_keys
        details: list[str] = []
        if missing:
            details.append(
                "faltando: "
                + ", ".join(_format_key(key) for key in list(missing)[:5])
            )
        if added:
            details.append(
                "a mais: "
                + ", ".join(_format_key(key) for key in list(added)[:5])
            )
        return (
            "objetos do dump não preservados (o fix deve remover permissões, "
            "não objetos)"
            + ("; " + "; ".join(details) if details else "")
        )

    if not _subject_in_some_binding(documents, subject):
        return (
            f"sujeito-alvo {subject} não está mais presente como subject de "
            "nenhum binding"
        )

    if (
        original_raw_documents is not None
        and proposed_raw_documents is not None
    ):
        envelope = _validate_list_envelopes(
            original_raw_documents, proposed_raw_documents
        )
        if envelope is not None:
            return envelope

    structural = _validate_rules_structure(documents)
    if structural is not None:
        return structural

    return _validate_only_rules_changed(original_documents, documents)


def _subject_in_some_binding(documents: Iterable[dict], target: Subject) -> bool:
    for document in documents:
        if document.get("kind") not in BINDING_KINDS:
            continue
        subjects = document.get("subjects") or []
        if not isinstance(subjects, list):
            continue
        for raw in subjects:
            if not isinstance(raw, dict):
                continue
            declared = Subject(
                kind=str(raw.get("kind") or ""),
                name=str(raw.get("name") or ""),
                namespace=raw.get("namespace"),
            )
            if declared.matches(target):
                return True
    return False


def _rules_signature(
    documents: Iterable[dict],
) -> dict[tuple[str, str | None, str | None] | None, tuple[str, ...]]:
    """Assinatura apenas das listas ``rules`` (para detectar no-op)."""
    grouped = _group_all_documents(documents)
    signature: dict[
        tuple[str, str | None, str | None] | None, tuple[str, ...]
    ] = {}
    for key, docs in grouped.items():
        if key is None or key[0] not in VERBOSE_KINDS:
            continue
        signature[key] = tuple(
            sorted(_canonical(document.get("rules")) for document in docs)
        )
    return signature


def _rules_changed(before: Sequence[dict], after: Sequence[dict]) -> bool:
    return _rules_signature(before) != _rules_signature(after)


# --------------------------------------------------------------------------- #
# Reexecução do motor
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Analysis:
    """Resultado normalizado da busca (com o motivo do truncamento traduzido)."""

    paths: tuple[EscalationPath, ...]
    complete: bool
    truncation_reasons: tuple[str, ...]

    @property
    def is_complete(self) -> bool:
        return self.complete and not self.truncation_reasons

    @property
    def crown_keys(self) -> frozenset[str]:
        return frozenset(path.crown.key for path in self.paths)

    @property
    def truncation_text(self) -> str:
        if not self.truncation_reasons:
            return "busca marcada como incompleta pelo motor"
        parts = [
            _TRUNCATION_LABELS.get(reason, reason)
            for reason in self.truncation_reasons
        ]
        return ", ".join(parts)


def _normalize_analysis(result: object) -> _Analysis:
    """Aceita ``engine.AnalysisResult`` (e variantes de teste com atributos)."""
    if isinstance(result, dict):
        paths = result.get("paths")
        complete = result.get("complete")
        reasons = result.get("truncation_reasons") or ()
    else:
        paths = getattr(result, "paths", None)
        complete = getattr(result, "complete", None)
        reasons = getattr(result, "truncation_reasons", ()) or ()
    if paths is None or complete is None:
        raise TypeError(
            "analyze_result deve devolver .paths e .complete "
            f"(recebido: {type(result).__name__})"
        )
    if isinstance(reasons, str):
        reasons = (reasons,)
    normalized_reasons = tuple(str(reason) for reason in reasons)
    return _Analysis(
        paths=tuple(paths),
        complete=bool(complete),
        truncation_reasons=normalized_reasons,
    )


def _analysis_backend():
    override = globals().get("analyze_result")
    if callable(override):
        return override
    backend = getattr(engine, "analyze_result", None)
    if not callable(backend):  # pragma: no cover - engine antigo
        raise RuntimeError(
            "engine.analyze_result indisponível; a remediação exige a busca "
            "com metadados de completude"
        )
    return backend


def _run_analysis(
    catalog,
    subject: Subject,
    *,
    max_depth: int,
    max_paths: int,
    max_expansions: int,
) -> _Analysis:
    result = _analysis_backend()(
        catalog,
        subject,
        max_depth=max_depth,
        max_paths=max_paths,
        max_expansions=max_expansions,
        all_paths=REMEDIATE_ALL_PATHS,
    )
    return _normalize_analysis(result)


def _analyze_text(
    text: str,
    subject: Subject,
    *,
    max_depth: int,
    max_paths: int,
    max_expansions: int,
) -> _Analysis:
    """Grava o YAML num arquivo temporário, carrega e reanalisa o sujeito."""
    with tempfile.TemporaryDirectory(prefix="privpath-remediate-") as directory:
        candidate_path = Path(directory) / "candidate.yaml"
        candidate_path.write_text(text, encoding="utf-8", newline="")
        catalog = load([str(candidate_path)])
        return _run_analysis(
            catalog,
            subject,
            max_depth=max_depth,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )


def _paths_for_crown(
    paths: Sequence[EscalationPath],
    crown_key: str,
) -> list[EscalationPath]:
    return [path for path in paths if path.crown.key == crown_key]


def _representative_paths(
    paths: Sequence[EscalationPath],
) -> dict[str, EscalationPath]:
    """Menor caminho por crown, para relatórios curtos e determinísticos."""
    selected: dict[str, EscalationPath] = {}
    for path in paths:
        current = selected.get(path.crown.key)
        if current is None or (path.depth, str(path.steps)) < (
            current.depth,
            str(current.steps),
        ):
            selected[path.crown.key] = path
    return selected


def _crown_summary(
    keys: Iterable[str],
    paths: Sequence[EscalationPath],
) -> str:
    unique = sorted(set(keys))
    if not unique:
        return "nenhuma"
    representatives = _representative_paths(paths)
    labels: list[str] = []
    for key in unique:
        path = representatives.get(key)
        if path is None:
            labels.append(key)
        else:
            labels.append(f"{key} ({path.crown.label})")
    return ", ".join(labels)


def _route_signature(path: EscalationPath) -> tuple:
    """Assinatura determinística de uma rota para uma crown.

    Critério: o sujeito inicial + a sequência ORDENADA de passos, cada um com
    ``primitive``, ``title``, ``detail``, ``evidence`` e ``conditional_reason``.
    O condicional é normalizado como ``(é_condicional, texto)``: ``None``
    (rota provada) não pode ser equiparado a uma hipótese, e o par mantém a
    assinatura ordenável de forma determinística. ``getattr(..., None)``
    preserva compatibilidade com steps anteriores ao campo.

    Não usamos a posição da rota na lista devolvida pelo BFS (com
    ``all_paths=True`` a ordem de descoberta não é identidade) nem identidade
    de objeto Python. Assim, uma rota que já existia no baseline não vira
    "nova" só porque foi descoberta em outra ordem. Mudança de
    primitive/evidência/condição (por exemplo, o binding que autoriza o passo
    ou uma hipótese de admissão) é uma rota diferente de propósito: é outro
    estado probatório, não o mesmo caminho reclassificado.
    """
    steps: list[tuple[str, str, str, str, tuple[bool, str]]] = []
    for step in path.steps:
        conditional = getattr(step, "conditional_reason", None)
        steps.append(
            (
                step.primitive,
                step.title,
                step.detail,
                step.evidence,
                (
                    conditional is not None,
                    "" if conditional is None else str(conditional),
                ),
            )
        )
    return (path.start.key, tuple(steps))


def _route_counters(
    paths: Sequence[EscalationPath],
) -> dict[str, Counter]:
    """Conta assinaturas de rota por crown (multiplicidade preservada)."""
    counters: dict[str, Counter] = {}
    for path in paths:
        counters.setdefault(path.crown.key, Counter())[
            _route_signature(path)
        ] += 1
    return counters


def _new_non_target_routes(
    baseline_paths: Sequence[EscalationPath],
    proposed_paths: Sequence[EscalationPath],
    target_key: str,
) -> list[tuple[str, EscalationPath, int]]:
    """Rotas da proposta que excedem a multiplicidade do baseline.

    A comparação é por crown (exceto a alvo), por assinatura de rota e por
    ``Counter``: uma assinatura já presente no baseline pode aparecer de novo
    sem ser nova; só contagem ACIMA da baseline é uma ampliação. Crowns que
    desapareceram não têm rotas na proposta e portanto não geram rejeição.
    """
    before = _route_counters(baseline_paths)
    after = _route_counters(proposed_paths)
    new_routes: list[tuple[str, EscalationPath, int]] = []
    for crown_key in sorted(after):
        if crown_key == target_key:
            continue
        before_counter = before.get(crown_key, Counter())
        representatives: dict[tuple, EscalationPath] = {}
        for path in proposed_paths:
            if path.crown.key != crown_key:
                continue
            representatives.setdefault(_route_signature(path), path)
        for signature in sorted(representatives):
            extra = after[crown_key][signature] - before_counter.get(signature, 0)
            if extra > 0:
                new_routes.append(
                    (crown_key, representatives[signature], extra)
                )
    return new_routes


def _format_new_routes(
    routes: Sequence[tuple[str, EscalationPath, int]],
    limit: int = 3,
) -> str:
    parts: list[str] = []
    for crown_key, path, extra in routes[:limit]:
        steps = " -> ".join(
            f"{step.primitive} ({step.evidence})" for step in path.steps
        ) or "(sem passos)"
        multiplicity = f" x{extra}" if extra > 1 else ""
        parts.append(f"{crown_key}{multiplicity} via {steps}")
    if len(routes) > limit:
        parts.append(f"... +{len(routes) - limit} assinatura(s) de rota nova")
    return "; ".join(parts)


# --------------------------------------------------------------------------- #
# Prompt
# --------------------------------------------------------------------------- #


def _build_user_prompt(
    dump: str,
    subject: Subject,
    crown_paths: Sequence[EscalationPath],
    iteration: int,
    previous_reason: str | None = None,
    other_crowns: Sequence[str] = (),
) -> str:
    crown = crown_paths[0].crown
    lines: list[str] = [
        f"Iteração {iteration}. Sujeito-alvo: {subject} (chave {subject.key}).",
        f"Crown alvo a eliminar: {crown.key} — {crown.label}.",
        f"Detalhe do crown: {crown.detail}.",
        "",
    ]
    if previous_reason:
        lines.extend(
            [
                "Atenção: a tentativa anterior foi reprovada ou insuficiente.",
                f"Motivo: {previous_reason}",
                "Corrija esse problema na resposta atual.",
                "",
            ]
        )
    lines.append(
        f"O motor encontrou {len(crown_paths)} caminho(s) para este crown. "
        "TODOS precisam deixar de existir após a correção."
    )
    if other_crowns:
        lines.append(
            "Crowns já existentes fora do alvo (podem permanecer; NÃO crie "
            "caminhos novos para elas): " + ", ".join(other_crowns) + "."
        )
    else:
        lines.append("Não há outras crowns preexistentes no dump.")
    lines.append("")
    for index, path in enumerate(crown_paths, start=1):
        lines.append(f"--- caminho {index} ({path.depth} salto(s)) ---")
        lines.append(format_path(path))
        lines.append("")
    lines.extend(
        [
            "Corrija o dump removendo ou apertando as permissões que causam esse(s) caminho(s).",
            "Só a lista rules de Role/ClusterRole pode mudar; todo o resto do dump deve ficar idêntico.",
            "Mantenha todos os objetos existentes (mesmos kinds, nomes, namespaces, subjects e workloads).",
            "O sujeito-alvo deve continuar como subject de ao menos um binding.",
            "Não introduza nenhuma crown nova.",
            "",
            "Dump YAML completo atual:",
            dump,
        ]
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Diff simples por objeto
# --------------------------------------------------------------------------- #


def _group_documents(
    documents: Iterable[dict],
) -> dict[tuple[str, str | None, str | None], list[dict]]:
    grouped: dict[tuple[str, str | None, str | None], list[dict]] = {}
    for document in documents:
        key = _object_key(document)
        if key is None:
            continue
        grouped.setdefault(key, []).append(document)
    return grouped


def _summarize_changes(
    before: Iterable[dict],
    after: Iterable[dict],
) -> list[str]:
    before_map = _group_documents(before)
    after_map = _group_documents(after)
    changes: list[str] = []
    for key in sorted(before_map, key=lambda item: (item[0], item[1] or "", item[2] or "")):
        old_docs = before_map[key]
        new_docs = after_map.get(key, [])
        old_text = sorted(_canonical(doc) for doc in old_docs)
        new_text = sorted(_canonical(doc) for doc in new_docs)
        if old_text == new_text:
            continue
        kind = key[0]
        if kind in VERBOSE_KINDS and old_docs and new_docs:
            old_rules = len(old_docs[0].get("rules") or [])
            new_rules = len(new_docs[0].get("rules") or [])
            if old_rules != new_rules:
                changes.append(
                    f"{_format_key(key)}: {old_rules} -> {new_rules} regra(s)"
                )
            else:
                changes.append(f"{_format_key(key)}: regras alteradas")
        else:
            changes.append(f"{_format_key(key)}: conteúdo alterado")
    for key in sorted(after_map, key=lambda item: (item[0], item[1] or "", item[2] or "")):
        if key not in before_map:
            changes.append(f"{_format_key(key)}: objeto adicionado")
    return changes


def _print_changes(changes: Sequence[str]) -> None:
    if not changes:
        print("  mudanças: nenhuma alteração textual detectada (YAML idêntico)")
        return
    print("  mudanças:")
    for change in changes:
        print(f"    ~ {change}")


# --------------------------------------------------------------------------- #
# Saída e cliente
# --------------------------------------------------------------------------- #


def _last_path(out: Path) -> Path:
    suffix = out.suffix or ".yaml"
    return out.with_name(f"{out.stem}-last{suffix}")


def _preexisting_last_error(path: Path) -> str:
    return (
        f"o arquivo de último estado já existe: {path}; ele foi mantido "
        "intacto. Remova-o ou escolha outro --out."
    )


def _ensure_output_available(
    out: Path,
    input_files: Sequence[str],
    last: Path | None = None,
) -> None:
    """Recusa sobrescrever a saída, o ``-last`` ou qualquer arquivo de entrada."""
    resolved_inputs: set[Path] = set()
    for raw in input_files:
        try:
            resolved_inputs.add(Path(raw).resolve())
        except OSError:  # pragma: no cover - caminho exótico
            continue

    targets: list[tuple[str, Path]] = [("saída", out)]
    if last is not None:
        targets.append(("último estado", last))
    for label, target in targets:
        if target.exists():
            if label == "saída":
                raise ValueError(
                    f"o arquivo de saída já existe: {target}. Escolha outro nome; "
                    "esta remediação nunca sobrescreve arquivos."
                )
            raise ValueError(_preexisting_last_error(target))
        try:
            resolved = target.resolve()
        except OSError:  # pragma: no cover - caminho exótico
            continue
        if resolved in resolved_inputs:
            raise ValueError(
                f"o arquivo de {label} não pode ser um dos arquivos de entrada: "
                f"{target}. O dump original nunca é sobrescrito."
            )


def _utf8_size(text: str) -> int:
    return len(text.encode("utf-8"))


def _dump_limit_message(size: int, *, proposal: bool = False) -> str:
    message = (
        f"dump com {size} bytes UTF-8 excede o limite de {MAX_DUMP_BYTES} "
        "bytes (256 KiB) da remediação; o contexto não é truncado em "
        "silêncio. Reduza o dump ou escolha um escopo menor."
    )
    if proposal:
        return message + " A proposta não será enviada em nova chamada ao LLM."
    return message + " O cliente LLM não foi chamado."


def _write_new_text(path: Path, text: str) -> None:
    """Cria o arquivo de forma exclusiva; nunca sobrescreve (inclusive em corrida)."""
    with path.open("x", encoding="utf-8", newline="") as handle:
        handle.write(text)


def _resolve_client(
    client: ChatClient | None,
) -> tuple[ChatClient | None, str | None]:
    """Usa o client injetado ou constrói o padrão via privpath.llm."""
    if client is not None:
        return client, None
    try:
        from .llm import LLMClient, LLMConfig
    except ImportError as exc:  # pragma: no cover - módulo do outro agente
        return None, (
            f"módulo de LLM indisponível ({exc}); configure privpath/llm.py "
            "ou injete um client com chat()."
        )
    try:
        config = LLMConfig.from_env()
    except Exception as exc:  # pragma: no cover - validação do outro módulo
        return None, f"{_CONFIG_MESSAGE} ({exc})"
    api_key = str(getattr(config, "api_key", "") or "").strip()
    model = str(getattr(config, "model", "") or "").strip()
    if not api_key or not model:
        return None, _CONFIG_MESSAGE
    try:
        return LLMClient(config), None
    except Exception as exc:  # pragma: no cover - validação do outro módulo
        return None, f"falha ao configurar o cliente LLM: {exc}"


# --------------------------------------------------------------------------- #
# Comando
# --------------------------------------------------------------------------- #


def remediate_command(args, client: ChatClient | None = None) -> int:
    """Executa o loop propor -> validar -> reexecutar -> provar.

    Devolve: 0 convergiu, 1 não convergiu/esgotou iterações (ou busca inicial
    truncada), 2 erro de uso/configuração/arquivo/limite de contexto.
    """
    paths_arg = getattr(args, "paths", None) or []
    if isinstance(paths_arg, (str, Path)):
        paths_arg = [str(paths_arg)]
    catalog = load([str(path) for path in paths_arg])

    try:
        subject = parse_subject(
            str(getattr(args, "subject", "")),
            getattr(args, "namespace", None),
        )
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    def _int_option(name: str, default: int) -> int:
        raw = getattr(args, name, None)
        return default if raw is None else int(raw)

    max_depth = _int_option("max_depth", 6)
    max_paths = _int_option("max_paths", REMEDIATE_MAX_PATHS)
    max_expansions = _int_option("max_expansions", REMEDIATE_MAX_EXPANSIONS)
    max_iterations = _int_option("max_iterations", 3)
    if max_iterations < 1:
        print("erro: --max-iterations deve ser >= 1", file=sys.stderr)
        return 2
    if max_depth < 0 or max_paths < 0 or max_expansions < 0:
        print(
            "erro: max_depth, max_paths e max_expansions devem ser >= 0",
            file=sys.stderr,
        )
        return 2
    out_path = Path(getattr(args, "out", None) or "remediated.yaml")
    failure_path = _last_path(out_path)
    if failure_path.exists():
        print(f"erro: {_preexisting_last_error(failure_path)}", file=sys.stderr)
        return 2

    original_text = _read_dump(catalog.files)
    original_size = _utf8_size(original_text)
    if original_size > MAX_DUMP_BYTES:
        print(f"erro: {_dump_limit_message(original_size)}", file=sys.stderr)
        return 2

    try:
        original_raw_docs = _parse_raw_documents(original_text)
        original_docs = _flatten_documents(original_raw_docs)
    except ValueError as exc:
        print(
            f"erro: não foi possível interpretar o dump original: {exc}",
            file=sys.stderr,
        )
        return 2

    try:
        baseline = _run_analysis(
            catalog,
            subject,
            max_depth=max_depth,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
    except Exception as exc:
        print(
            "erro: não foi possível executar a análise inicial: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    if not baseline.is_complete:
        message = (
            "análise inicial truncada/incompleta: "
            f"{baseline.truncation_text}. Não é possível afirmar ausência de "
            "caminhos nem comparar crowns com segurança; aumente os limites "
            "de análise."
        )
        print(f"erro: {message}", file=sys.stderr)
        print(f"não convergiu: {message}")
        return 1

    if not baseline.paths:
        print(f"nenhum caminho para remediar para {subject}.")
        return 0

    chosen = min(
        baseline.paths,
        key=lambda path: (path.depth, path.crown.key, str(path.steps)),
    )
    crown = chosen.crown
    crown_paths = _paths_for_crown(baseline.paths, crown.key)
    baseline_crowns = baseline.crown_keys
    other_before = baseline_crowns - {crown.key}
    other_before_summary = _crown_summary(other_before, baseline.paths)

    try:
        _ensure_output_available(out_path, catalog.files, failure_path)
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    client, client_error = _resolve_client(client)
    if client is None:
        print(f"erro: {client_error}", file=sys.stderr)
        return 2

    print(f"remediando {subject} (crown alvo: {crown.key} — {crown.label})")
    print(
        "análise inicial completa: "
        f"{len(baseline.paths)} caminho(s) em {len(baseline_crowns)} crown(s); "
        f"crowns: {_crown_summary(baseline_crowns, baseline.paths)}"
    )
    print(
        f"menor caminho: {chosen.depth} salto(s); "
        f"iterações máximas: {max_iterations}"
    )
    print(f"outras crowns preexistentes (relatadas, não obrigatoriamente removidas): "
          f"{other_before_summary}")

    current_text = original_text
    current_docs = original_docs
    last_attempt: str | None = None
    last_reason: str | None = None

    for iteration in range(1, max_iterations + 1):
        current_size = _utf8_size(current_text)
        if current_size > MAX_DUMP_BYTES:  # pragma: no cover - defensivo
            print(f"erro: {_dump_limit_message(current_size)}", file=sys.stderr)
            return 2

        print(f"\niteração {iteration}/{max_iterations}")
        user_prompt = _build_user_prompt(
            current_text,
            subject,
            crown_paths,
            iteration,
            previous_reason=last_reason,
            other_crowns=sorted(other_before),
        )
        try:
            response = client.chat(system=SYSTEM_PROMPT, user=user_prompt)
        except Exception as exc:
            # Falha de API numa iteração não descarta o estado já validado:
            # registra a falha e tenta a próxima, se houver orçamento.
            last_reason = f"erro do cliente LLM: {exc}"
            print(f"  iteração {iteration} falhou: {last_reason}")
            continue

        candidate = extract_yaml(response)
        if candidate is None:
            last_reason = (
                "yaml inválido: resposta sem bloco YAML (```yaml ... ```) "
                "nem a partir de apiVersion"
            )
            print(f"  falhou: {last_reason}")
            continue

        candidate_size = _utf8_size(candidate)
        if candidate_size > MAX_DUMP_BYTES:
            last_reason = _dump_limit_message(candidate_size, proposal=True)
            print(f"  falhou: {last_reason}")
            continue

        try:
            proposed_raw_docs = _parse_raw_documents(candidate)
            proposed_docs = _flatten_documents(proposed_raw_docs)
        except ValueError as exc:
            last_reason = str(exc)
            print(f"  falhou: {last_reason}")
            continue

        violation = _validate_candidate(
            proposed_docs,
            original_docs,
            subject,
            original_raw_documents=original_raw_docs,
            proposed_raw_documents=proposed_raw_docs,
        )
        if violation is not None:
            last_reason = violation
            print(f"  falhou: {last_reason}")
            continue

        print(
            "  validação do contrato: ok (objetos preservados; somente rules "
            "de Role/ClusterRole alteradas)"
        )
        try:
            proposed_analysis = _analyze_text(
                candidate,
                subject,
                max_depth=max_depth,
                max_paths=max_paths,
                max_expansions=max_expansions,
            )
        except ValueError as exc:
            last_reason = f"yaml inválido: {exc}"
            print(f"  falhou: {last_reason}")
            continue
        except Exception as exc:  # dump parseável, mas estruturalmente inválido
            last_reason = (
                "dump proposto não pôde ser analisado pelo motor: "
                f"{type(exc).__name__}: {exc}"
            )
            print(f"  falhou: {last_reason}")
            continue

        proposed_crowns = proposed_analysis.crown_keys
        if not proposed_analysis.is_complete:
            last_reason = (
                "análise reexecutada truncada/incompleta: "
                f"{proposed_analysis.truncation_text}; a convergência não pode "
                "ser provada"
            )
            print(f"  falhou: {last_reason}")
            continue

        new_crowns = proposed_crowns - baseline_crowns
        if new_crowns:
            last_reason = (
                "a proposta removeu/alterou permissões mas introduziu crown(s) "
                "nova(s): "
                + _crown_summary(new_crowns, proposed_analysis.paths)
                + "; a correção não pode criar novos caminhos"
            )
            print(f"  falhou: {last_reason}")
            continue

        # Crowns preexistentes podem permanecer, mas não ser ampliadas: uma
        # rota nova para uma crown não-alvo é uma permissão nova, mesmo que a
        # crown já existisse no baseline.
        new_routes = _new_non_target_routes(
            baseline.paths, proposed_analysis.paths, crown.key
        )
        if new_routes:
            last_reason = (
                "a proposta adicionou rota(s) nova(s) para crown(s) não-alvo: "
                + _format_new_routes(new_routes)
                + "; crowns preexistentes podem permanecer, mas não podem ser "
                "ampliadas"
            )
            print(f"  falhou: {last_reason}")
            continue

        # Só uma proposta que parseou, passou no contrato, teve análise
        # COMPLETA, não criou crown/rota nova e realmente alterou rules pode
        # virar último estado. Uma proposta completa que apenas não removeu o
        # caminho da crown alvo ainda é um estado válido e pode ser registrada.
        if _rules_changed(original_docs, proposed_docs) and _rules_changed(
            current_docs, proposed_docs
        ):
            last_attempt = candidate

        remaining = _paths_for_crown(proposed_analysis.paths, crown.key)
        if remaining:
            print(
                f"  reexecução: ainda {len(remaining)} caminho(s) para "
                f"{crown.key} ({len(proposed_analysis.paths)} caminho(s) no total)"
            )
            _print_changes(_summarize_changes(current_docs, proposed_docs))
            current_text = candidate
            current_docs = proposed_docs
            # A próxima iteração descreve os caminhos que AINDA existem no
            # estado atual.
            crown_paths = remaining
            last_reason = f"ainda há {len(remaining)} caminho(s) para {crown.key}"
            continue

        # Prova: busca completa, alvo sem caminhos, nenhuma crown nova e
        # nenhuma rota nova para crown não-alvo.
        other_after = proposed_crowns - {crown.key}
        remaining_other = other_before & other_after
        removed_other = other_before - other_after
        try:
            _write_new_text(out_path, candidate)
        except FileExistsError:
            print(
                f"erro: a saída já existe: {out_path}; o arquivo existente foi "
                "mantido intacto.",
                file=sys.stderr,
            )
            return 2
        except OSError as exc:
            print(
                f"erro: não foi possível gravar {out_path}: {exc}",
                file=sys.stderr,
            )
            return 2

        print(
            f"  reexecução: 0 caminho(s) para {crown.key} "
            f"({len(proposed_analysis.paths)} caminho(s) no total)"
        )
        _print_changes(_summarize_changes(original_docs, proposed_docs))
        print("  convergiu.")
        print(f"arquivo gravado: {out_path}")
        print(f"análise reexecutada: 0 caminhos para {crown.key}")
        print(f"crown validada: {crown.key} — {crown.label}")
        print(
            "outras crowns preexistentes que permanecem: "
            + _crown_summary(remaining_other, proposed_analysis.paths)
        )
        if removed_other:
            print(
                "outras crowns preexistentes removidas junto: "
                + _crown_summary(removed_other, baseline.paths)
            )
        print("crowns novas: nenhuma")
        print("rotas novas para crowns não-alvo: nenhuma")
        print(f"remediação verificada em {iteration} iteração(ões).")
        return 0

    if last_attempt is None:
        # Sem proposta válida, não existe "último estado tentado": gravar o
        # dump original (ou uma resposta reprovada) como -last fabricaria um
        # resultado que o LLM nunca produziu de forma aceitável.
        print(
            "nenhuma proposta YAML utilizável foi produzida; "
            "nenhum arquivo -last foi gravado."
        )
        print(f"motivo final: {last_reason or 'iterações esgotadas'}")
        print(f"não convergiu em {max_iterations} iterações.")
        return 1

    written = True
    try:
        _write_new_text(failure_path, last_attempt)
    except FileExistsError:
        written = False
        print(
            f"erro: o arquivo de último estado já existe: {failure_path}; "
            "ele foi mantido intacto.",
            file=sys.stderr,
        )
    except OSError as exc:
        written = False
        print(
            f"erro: não foi possível gravar o último estado em {failure_path}: {exc}",
            file=sys.stderr,
        )

    print(f"motivo final: {last_reason or 'iterações esgotadas'}")
    if written:
        print(
            f"não convergiu em {max_iterations} iterações; "
            f"último estado validado em {failure_path}"
        )
    else:
        print(f"não convergiu em {max_iterations} iterações.")
    return 1
