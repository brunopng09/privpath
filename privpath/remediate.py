"""Remediação de RBAC por LLM, verificada pelo próprio motor de análise.

O LLM propõe um dump YAML inteiro corrigido; este módulo não confia na
proposta. Antes de gravar qualquer coisa ele:

1. extrai e parseia o YAML (bloco ```yaml ou a partir de ``apiVersion``);
2. valida a integridade semântica do dump (mesmos objetos e sujeito-alvo
   ainda presente em algum binding);
3. REEXECUTA o motor no YAML proposto e só aceita quando não sobra nenhum
   caminho para o crown jewel escolhido.

A saída nunca sobrescreve o dump original: vai sempre para ``args.out`` e,
em caso de não convergência, para ``<out>-last.yaml``.
"""

from __future__ import annotations

import re
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Iterable, Protocol, Sequence

import yaml

from .engine import EscalationPath, analyze
from .model import (
    CLUSTER_ROLE,
    CLUSTER_ROLE_BINDING,
    GROUP,
    ROLE,
    ROLE_BINDING,
    SERVICE_ACCOUNT,
    USER,
    Subject,
)
from .parser import load
from .report import format_path

SUBJECT_ALIASES = {
    "user": USER,
    "u": USER,
    "group": GROUP,
    "g": GROUP,
    "sa": SERVICE_ACCOUNT,
    "serviceaccount": SERVICE_ACCOUNT,
    "service-account": SERVICE_ACCOUNT,
}

BINDING_KINDS = frozenset({ROLE_BINDING, CLUSTER_ROLE_BINDING})
VERBOSE_KINDS = frozenset({ROLE, CLUSTER_ROLE})

# Mensagem única de configuração: o LLM precisa de chave e modelo.
_CONFIG_MESSAGE = (
    "configuração de LLM ausente: defina PRIVPATH_LLM_BASE_URL, "
    "PRIVPATH_LLM_API_KEY e PRIVPATH_LLM_MODEL (ou injete um client com chat())."
)


class ChatClient(Protocol):
    """Interface mínima esperada de privpath.llm.LLMClient (injetável em teste)."""

    def chat(self, system: str, user: str) -> str:  # pragma: no cover - protocolo
        ...


SYSTEM_PROMPT = """Você é um engenheiro de segurança de RBAC do Kubernetes.
Você recebe um dump YAML completo de RBAC e um caminho de escalada de privilégio \
encontrado pelo analisador. Sua tarefa é devolver o dump YAML INTEIRO corrigido, \
removendo ou apertando as permissões que causam o caminho.

REGRAS:
1. Remova ou restrinja somente regras (rules) que contribuem para o caminho de escalada.
2. Mantenha TODO o resto do dump intacto: todos os objetos, kinds, nomes, namespaces, \
labels, subjects, roleRefs e workloads existentes.
3. Não crie, não renomeie e não remova objetos. O sujeito-alvo deve continuar \
como subject de ao menos um binding.
4. Se for necessário, troque verbos por equivalentes mais fracos (ex.: \"*\" -> \"get\") \
ou remova apenas o recurso/verbo perigoso da regra.
5. O YAML resultante precisa ser sintaticamente válido (apiVersion/kind/metadata).

FORMATO DE RESPOSTA (obrigatório):
Responda APENAS com um único bloco ```yaml ... ``` contendo o dump YAML inteiro \
corrigido. Sem prosa, sem explicações e sem diff fora do bloco."""


# --------------------------------------------------------------------------- #
# Sujeito
# --------------------------------------------------------------------------- #


def parse_subject(raw: str, namespace: str | None) -> Subject:
    """Aceita "user:alice", "group:devs", "sa:api-sa" e "api-sa" (com -n).

    Reimplementação local de cli.parse_subject: não importamos o CLI para
    manter remediate.py desacoplado do parser de argumentos.
    """
    if ":" in raw:
        prefix, _, name = raw.partition(":")
        kind = SUBJECT_ALIASES.get(prefix.lower())
        if kind is None:
            raise ValueError(f"sujeito inválido: {raw!r}. Use user:, group: ou sa:")
    else:
        kind, name = SERVICE_ACCOUNT, raw
    if not name:
        raise ValueError(f"sujeito inválido: {raw!r}")
    if kind == SERVICE_ACCOUNT and not namespace:
        raise ValueError("ServiceAccount exige -n <namespace>")
    return Subject(
        kind=kind,
        name=name,
        namespace=namespace if kind == SERVICE_ACCOUNT else None,
    )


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
            items = document.get("items") or []
            if not isinstance(items, list):
                raise ValueError("yaml inválido: objeto kind=List sem lista em items")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("yaml inválido: item de kind=List não é um objeto")
                docs.append(item)
            continue
        docs.append(document)
    return docs


def _parse_documents(text: str) -> list[dict]:
    """Parseia o dump inteiro; qualquer problema vira ValueError com motivo."""
    try:
        raw_documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ValueError(f"yaml inválido: {exc}") from exc
    docs = _flatten_documents(raw_documents)
    if not docs:
        raise ValueError("yaml inválido: nenhum objeto YAML encontrado")
    return docs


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


def _format_key(key: tuple[str, str | None, str | None]) -> str:
    kind, namespace, name = key
    label = f"{kind}/{name}"
    if namespace:
        label += f" (ns {namespace})"
    return label


# --------------------------------------------------------------------------- #
# Validações semânticas
# --------------------------------------------------------------------------- #


def _validate_candidate(
    documents: list[dict],
    original_keys: Counter,
    subject: Subject,
) -> str | None:
    """Devolve o motivo da reprovação, ou None se o candidato for aceitável."""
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
    return None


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


# --------------------------------------------------------------------------- #
# Reexecução do motor
# --------------------------------------------------------------------------- #


def _analyze_text(
    text: str,
    subject: Subject,
    max_depth: int,
) -> list[EscalationPath]:
    """Grava o YAML num arquivo temporário, carrega e reanalisa o sujeito."""
    with tempfile.TemporaryDirectory(prefix="privpath-remediate-") as directory:
        candidate_path = Path(directory) / "candidate.yaml"
        candidate_path.write_text(text, encoding="utf-8", newline="")
        catalog = load([str(candidate_path)])
        return analyze(catalog, subject, max_depth=max_depth)


def _paths_for_crown(
    paths: Sequence[EscalationPath],
    crown_key: str,
) -> list[EscalationPath]:
    return [path for path in paths if path.crown.key == crown_key]


# --------------------------------------------------------------------------- #
# Prompt
# --------------------------------------------------------------------------- #


def _build_user_prompt(
    dump: str,
    subject: Subject,
    crown_paths: Sequence[EscalationPath],
    iteration: int,
    previous_reason: str | None = None,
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
    lines.append("")
    for index, path in enumerate(crown_paths, start=1):
        lines.append(f"--- caminho {index} ({path.depth} salto(s)) ---")
        lines.append(format_path(path))
        lines.append("")
    lines.extend(
        [
            "Corrija o dump removendo ou apertando as permissões que causam esse(s) caminho(s).",
            "Mantenha todos os objetos existentes (mesmos kinds, nomes, namespaces, subjects e workloads).",
            "O sujeito-alvo deve continuar como subject de ao menos um binding.",
            "",
            "Dump YAML completo atual:",
            dump,
        ]
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Diff simples por objeto
# --------------------------------------------------------------------------- #


def _canonical(document: dict) -> str:
    return yaml.safe_dump(document, sort_keys=True, allow_unicode=True)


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


def _ensure_output_available(out: Path, input_files: Sequence[str]) -> None:
    """Recusa sobrescrever a saída existente ou qualquer arquivo de entrada."""
    if out.exists():
        raise ValueError(
            f"o arquivo de saída já existe: {out}. Escolha outro nome; "
            "esta remediação nunca sobrescreve arquivos."
        )
    resolved = out.resolve()
    for raw in input_files:
        try:
            source = Path(raw).resolve()
        except OSError:  # pragma: no cover - caminho exótico
            continue
        if source == resolved:
            raise ValueError(
                f"a saída não pode ser um dos arquivos de entrada: {raw}. "
                "O dump original nunca é sobrescrito."
            )


def _last_path(out: Path) -> Path:
    suffix = out.suffix or ".yaml"
    return out.with_name(f"{out.stem}-last{suffix}")


def _write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="")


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

    Devolve: 0 convergiu, 1 não convergiu/esgotou iterações, 2 erro de uso
    ou de configuração.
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

    max_depth = int(getattr(args, "max_depth", 6) or 6)
    max_iterations = int(getattr(args, "max_iterations", 3) or 3)
    if max_iterations < 1:
        print("erro: --max-iterations deve ser >= 1", file=sys.stderr)
        return 2
    out_path = Path(getattr(args, "out", None) or "remediated.yaml")

    initial_paths = analyze(catalog, subject, max_depth=max_depth)
    if not initial_paths:
        print(f"nenhum caminho para remediar para {subject}.")
        return 0

    chosen = min(initial_paths, key=lambda path: (path.depth, path.crown.key))
    crown = chosen.crown
    crown_paths = _paths_for_crown(initial_paths, crown.key)

    try:
        _ensure_output_available(out_path, catalog.files)
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    client, client_error = _resolve_client(client)
    if client is None:
        print(f"erro: {client_error}", file=sys.stderr)
        return 2

    original_text = _read_dump(catalog.files)
    try:
        original_docs = _parse_documents(original_text)
    except ValueError as exc:
        print(
            f"erro: não foi possível interpretar o dump original: {exc}",
            file=sys.stderr,
        )
        return 2
    original_keys = _object_keys(original_docs)

    print(f"remediando {subject} (crown alvo: {crown.key} — {crown.label})")
    print(
        f"menor caminho: {chosen.depth} salto(s); "
        f"iterações máximas: {max_iterations}"
    )

    current_text = original_text
    current_docs = original_docs
    last_attempt: str | None = None
    last_reason: str | None = None

    for iteration in range(1, max_iterations + 1):
        print(f"\niteração {iteration}/{max_iterations}")
        user_prompt = _build_user_prompt(
            current_text,
            subject,
            crown_paths,
            iteration,
            previous_reason=last_reason,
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
        last_attempt = candidate

        try:
            proposed_docs = _parse_documents(candidate)
        except ValueError as exc:
            last_reason = str(exc)
            print(f"  falhou: {last_reason}")
            continue

        violation = _validate_candidate(proposed_docs, original_keys, subject)
        if violation is not None:
            last_reason = violation
            print(f"  falhou: {last_reason}")
            continue

        print("  validação semântica: ok (objetos preservados, sujeito presente)")
        try:
            new_paths = _analyze_text(candidate, subject, max_depth)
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

        remaining = _paths_for_crown(new_paths, crown.key)
        if not remaining:
            print(
                f"  reexecução: 0 caminho(s) para {crown.key} "
                f"({len(new_paths)} caminho(s) no total)"
            )
            print("  convergiu.")
            _print_changes(_summarize_changes(original_docs, proposed_docs))
            try:
                _write_text(out_path, candidate)
            except OSError as exc:
                print(f"erro: não foi possível gravar {out_path}: {exc}", file=sys.stderr)
                return 2
            print(f"arquivo gravado: {out_path}")
            print(f"análise reexecutada: 0 caminhos para {crown.key}")
            print(f"remediação verificada em {iteration} iteração(ões).")
            return 0

        print(
            f"  reexecução: ainda {len(remaining)} caminho(s) para {crown.key} "
            f"({len(new_paths)} caminho(s) no total)"
        )
        _print_changes(_summarize_changes(current_docs, proposed_docs))
        current_text = candidate
        current_docs = proposed_docs
        # A próxima iteração descreve os caminhos que AINDA existem no estado atual.
        crown_paths = remaining
        last_reason = f"ainda há {len(remaining)} caminho(s) para {crown.key}"

    if last_attempt is None:
        # Sem nenhuma proposta YAML, não existe "último estado tentado": gravar
        # o dump original como -last fabricaria um resultado que o LLM nunca
        # produziu. A falha é reportada, o exit é 1 e nada é gravado.
        print(
            "nenhuma proposta YAML utilizável foi produzida; "
            "nenhum arquivo -last foi gravado."
        )
        print(f"motivo final: {last_reason or 'iterações esgotadas'}")
        print(f"não convergiu em {max_iterations} iterações.")
        return 1

    failure_path = _last_path(out_path)
    written = True
    try:
        _write_text(failure_path, last_attempt)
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
            f"último estado em {failure_path}"
        )
    else:
        print(f"não convergiu em {max_iterations} iterações.")
    return 1
