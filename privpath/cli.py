"""CLI do PrivPath.

Saída ``--json`` — schema_version 1
===================================

Todas as saídas JSON são um único objeto, sem texto/warnings misturados em
stdout (avisos do catálogo vão para stderr). Chaves são estáveis e os arrays
preservam ordem determinística.

``analyze --json``::

    {
      "schema_version": 1,
      "command": "analyze",
      "complete": bool,                 # todos os sujeitos exaustivos?
      "truncation_reasons": [str],      # códigos: max_depth|max_paths|max_expansions
      "limits": {"max_depth": int, "max_paths": int,
                  "max_expansions": int, "all_paths": bool},
      "subjects": [
        {
          "subject": {"kind": str, "name": str, "namespace": str|null, "key": str},
          "complete": bool,
          "truncation_reasons": [str],
          "paths": [
            {
              "depth": int,
              "crown": {"key": str, "label": str, "detail": str},
              "steps": [
                {"index": int, "primitive": str, "title": str,
                 "detail": str, "evidence": str,
                 "conditional_reason": str|null}
              ]
            }
          ]
        }
      ]
    }

Com ``--fail-on-find``, o código de saída de ``analyze`` é: 0 quando a busca
terminou completa e não achou caminho; 1 quando achou caminho; 2 quando não
achou caminho mas algum sujeito ficou incompleto (busca truncada/inconclusiva).

``who-can --json``::

    {
      "schema_version": 1,
      "command": "who-can",
      "subject": {"kind": str, "name": str, "namespace": str|null, "key": str},
      "grant_count": int,
      "grants": [
        {"scope": str, "scope_label": str, "role": str, "binding": str,
         "rule": {"verbs": [str], "api_groups": [str], "resources": [str],
                  "resource_names": [str], "non_resource_urls": [str]},
         "describe": str, "evidence": str, "source": str}
      ]
    }

``can --json``::

    {
      "schema_version": 1,
      "command": "can",
      "subject": {...},
      "action": {"verb": str, "resource": str, "api_group": str,
                  "namespace": str|null, "resource_name": str|null},
      "decision": "allowed" | "denied",
      "grant_count": int,
      "grants": [...]                    # mesmo formato de who-can
    }
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict

from . import __version__
from .catalog import Catalog
from .engine import (
    TRUNCATION_MAX_DEPTH,
    TRUNCATION_MAX_EXPANSIONS,
    TRUNCATION_MAX_PATHS,
    TRUNCATION_REASON_ORDER,
    AnalysisResult,
    EscalationPath,
    analyze_result,
)
from .eval import evaluate
from .model import CLUSTER_SCOPE, Grant, Subject
from .parser import load
from .primitives import Crown, Step
from .report import conditional_reason, format_path, format_summary
from .subjects import parse_subject

SCHEMA_VERSION = 1


def print_table(rows: list[list[str]], headers: list[str]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))


def warn(catalog: Catalog) -> None:
    for message in catalog.warnings:
        print(f"aviso: {message}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# JSON: schema_version 1 (ver docstring do módulo)
# --------------------------------------------------------------------------- #


def _subject_payload(subject: Subject) -> dict[str, object]:
    return {
        "kind": subject.kind,
        "name": subject.name,
        "namespace": subject.namespace,
        "key": subject.key,
    }


def _crown_payload(crown: Crown) -> dict[str, object]:
    return {"key": crown.key, "label": crown.label, "detail": crown.detail}


def _step_payload(index: int, step: Step) -> dict[str, object]:
    return {
        "index": index,
        "primitive": step.primitive,
        "title": step.title,
        "detail": step.detail,
        "evidence": step.evidence,
        "conditional_reason": conditional_reason(step),
    }


def _path_payload(path: EscalationPath) -> dict[str, object]:
    return {
        "depth": path.depth,
        "crown": _crown_payload(path.crown),
        "steps": [
            _step_payload(index, step)
            for index, step in enumerate(path.steps, start=1)
        ],
    }


def _grant_payload(grant: Grant) -> dict[str, object]:
    rule = grant.rule
    return {
        "scope": grant.scope,
        "scope_label": grant.scope_label,
        "role": grant.role_label,
        "binding": grant.binding_label,
        "rule": {
            "verbs": sorted(rule.verbs),
            "api_groups": sorted(rule.api_groups),
            "resources": sorted(rule.resources),
            "resource_names": sorted(rule.resource_names),
            "non_resource_urls": sorted(rule.non_resource_urls),
        },
        "describe": grant.describe(),
        "evidence": grant.evidence,
        "source": grant.source,
    }


def _sorted_grants(grants: list[Grant]) -> list[Grant]:
    return sorted(
        grants,
        key=lambda grant: (
            grant.scope != CLUSTER_SCOPE,
            grant.scope,
            grant.role_label,
            grant.binding_label,
            grant.describe(),
            grant.evidence,
        ),
    )


def _grants_payload(grants: list[Grant]) -> list[dict[str, object]]:
    return [_grant_payload(grant) for grant in _sorted_grants(grants)]


def _ordered_reasons(reasons: set[str]) -> list[str]:
    known = [reason for reason in TRUNCATION_REASON_ORDER if reason in reasons]
    return known + sorted(reasons - set(TRUNCATION_REASON_ORDER))


def _emit_json(payload: dict[str, object]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _reason_label(reason: str, args: argparse.Namespace) -> str:
    if reason == TRUNCATION_MAX_DEPTH:
        return (
            f"limite de profundidade (max_depth={args.max_depth}): "
            "sujeitos no limite ainda tinham expansão possível"
        )
    if reason == TRUNCATION_MAX_PATHS:
        return (
            f"limite de caminhos (max_paths={args.max_paths}): "
            "há resultados além do limite"
        )
    if reason == TRUNCATION_MAX_EXPANSIONS:
        return (
            f"limite de expansões (max_expansions={args.max_expansions}): "
            "a fila de busca ainda tinha sujeitos pendentes"
        )
    return reason


def _report_incomplete(
    analyses: dict[Subject, AnalysisResult], args: argparse.Namespace
) -> None:
    counts: Counter[str] = Counter()
    for result in analyses.values():
        counts.update(result.truncation_reasons)
    if not counts:
        return
    print("busca incompleta: podem existir caminhos não listados.")
    for reason in _ordered_reasons(set(counts)):
        print(f"  - {_reason_label(reason, args)} ({counts[reason]} sujeito(s))")


def _analyze_exit_code(
    args: argparse.Namespace, analyses: dict[Subject, AnalysisResult]
) -> int:
    """Código de saída de ``analyze``.

    Com ``--fail-on-find``: 1 se achou caminho, 2 se não achou mas a busca foi
    truncada (inconclusiva) e 0 somente quando a busca completa não achou nada.
    Sem a flag, o comportamento histórico de 0/1 é preservado.
    """
    if not args.fail_on_find:
        return 0
    if any(result.paths for result in analyses.values()):
        return 1
    if any(not result.complete for result in analyses.values()):
        return 2
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    summary = catalog.summary()
    print(f"arquivos lidos : {summary['files']}")
    print(f"objetos RBAC   : {summary['objects']}")
    print(f"workloads      : {summary['workloads']}")
    print(f"sujeitos       : {summary['subjects']}")
    namespaces = summary["namespaces"]
    print(f"namespaces     : {', '.join(namespaces) if namespaces else '(nenhum)'}")
    warn(catalog)
    return 0


def cmd_subjects(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    rows = [
        [subject.kind, subject.name, subject.namespace or "-", subject.key]
        for subject in catalog.subjects()
    ]
    if not rows:
        print("nenhum sujeito encontrado")
        return 0
    print_table(rows, ["tipo", "nome", "namespace", "chave"])
    warn(catalog)
    return 0


def cmd_who_can(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    subject = parse_subject(args.subject, args.namespace)
    grants = catalog.grants_for(subject)
    if args.json:
        _emit_json(
            {
                "schema_version": SCHEMA_VERSION,
                "command": "who-can",
                "subject": _subject_payload(subject),
                "grant_count": len(grants),
                "grants": _grants_payload(grants),
            }
        )
        warn(catalog)
        return 0

    if not grants:
        print(f"{subject} não possui permissões nos objetos carregados.")
        warn(catalog)
        return 0

    grouped: dict[str, list[str]] = defaultdict(list)
    for grant in grants:
        grouped[grant.scope].append(f"{grant.describe():<58} {grant.evidence}")

    for scope in sorted(grouped, key=lambda s: (s != CLUSTER_SCOPE, s)):
        title = "cluster-wide" if scope == CLUSTER_SCOPE else f"namespace {scope}"
        print(f"\n[{title}]")
        for line in sorted(set(grouped[scope])):
            print(f"  {line}")
    warn(catalog)
    return 0


def cmd_can(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    subject = parse_subject(args.subject, args.namespace)
    target_namespace = args.target_namespace or args.namespace
    grants = catalog.can(
        subject,
        verb=args.verb,
        resource=args.resource,
        api_group=args.api_group,
        namespace=target_namespace,
        resource_name=args.resource_name,
    )
    action = f"{args.verb} {args.resource}"
    if args.resource_name:
        action += f" {args.resource_name}"
    if args.json:
        _emit_json(
            {
                "schema_version": SCHEMA_VERSION,
                "command": "can",
                "subject": _subject_payload(subject),
                "action": {
                    "verb": args.verb,
                    "resource": args.resource,
                    "api_group": args.api_group,
                    "namespace": target_namespace,
                    "resource_name": args.resource_name,
                },
                "decision": "allowed" if grants else "denied",
                "grant_count": len(grants),
                "grants": _grants_payload(grants),
            }
        )
        warn(catalog)
        return 0 if grants else 1

    if grants:
        print(f"PERMITIDO: {subject} pode {action}")
        for grant in grants:
            scope_note = " (cluster-wide)" if grant.scope == CLUSTER_SCOPE else ""
            print(f"  via {grant.evidence}{scope_note}")
        warn(catalog)
        return 0
    print(f"NEGADO: {subject} não pode {action}")
    warn(catalog)
    return 1


def cmd_analyze(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    if args.subject:
        targets = [parse_subject(args.subject, args.namespace)]
    else:
        targets = catalog.subjects()

    analyses: dict[Subject, AnalysisResult] = {
        target: analyze_result(
            catalog,
            target,
            max_depth=args.max_depth,
            max_paths=args.max_paths,
            max_expansions=args.max_expansions,
            all_paths=args.all_paths,
        )
        for target in targets
    }

    if args.json:
        reasons: set[str] = set()
        for result in analyses.values():
            reasons.update(result.truncation_reasons)
        _emit_json(
            {
                "schema_version": SCHEMA_VERSION,
                "command": "analyze",
                "complete": all(result.complete for result in analyses.values()),
                "truncation_reasons": _ordered_reasons(reasons),
                "limits": {
                    "max_depth": args.max_depth,
                    "max_paths": args.max_paths,
                    "max_expansions": args.max_expansions,
                    "all_paths": args.all_paths,
                },
                "subjects": [
                    {
                        "subject": _subject_payload(subject),
                        "complete": result.complete,
                        "truncation_reasons": list(result.truncation_reasons),
                        "paths": [_path_payload(path) for path in result.paths],
                    }
                    for subject, result in analyses.items()
                ],
            }
        )
        warn(catalog)
        return _analyze_exit_code(args, analyses)

    results: dict[Subject, list[EscalationPath]] = {
        subject: result.paths
        for subject, result in analyses.items()
        if result.paths
    }
    incomplete = {
        subject: result
        for subject, result in analyses.items()
        if not result.complete
    }

    if not results:
        if incomplete:
            print(
                "busca inconclusiva: nenhum caminho encontrado dentro dos limites, "
                "mas a análise foi truncada."
            )
            _report_incomplete(incomplete, args)
        else:
            print("nenhum caminho de escalada encontrado.")
        warn(catalog)
        return _analyze_exit_code(args, analyses)

    for subject, paths in results.items():
        for path in paths:
            print(format_path(path))
            print()

    print(format_summary(results))
    if incomplete:
        print()
        _report_incomplete(incomplete, args)
    warn(catalog)
    return _analyze_exit_code(args, analyses)


def cmd_eval(args: argparse.Namespace) -> int:
    report = evaluate(args.paths)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return report.exit_code(args.tolerant)

    rows = [
        [
            result.scenario.name,
            result.status,
            ", ".join(result.expected_crowns) or "-",
            ", ".join(result.found_crowns) or "-",
            f"{result.duration_seconds * 1000:.1f} ms",
        ]
        for result in report.results
    ]
    print_table(rows, ["cenário", "status", "esperado", "encontrado", "tempo"])
    print()
    for result in report.results:
        for message in result.warnings:
            print(f"aviso ({result.scenario.name}): {message}", file=sys.stderr)

    counts = report.status_counts()
    print(f"cenários   : {len(report.results)}")
    print(f"precisão   : {report.precision:.3f}")
    print(f"recall     : {report.recall:.3f}")
    print(
        f"fp_rate    : {report.fp_rate:.3f} "
        f"({report.safe_with_findings}/{report.safe_scenarios} cenário(s) safe com path)"
    )
    print(f"tempo médio: {report.avg_seconds * 1000:.1f} ms")
    print(
        "status     : "
        + ", ".join(f"{status}={count}" for status, count in counts.items())
    )
    print(f"resultado  : {'OK' if report.passed else 'FALHOU'}")
    return report.exit_code(args.tolerant)


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        from .webapp import run
    except ImportError as exc:  # pragma: no cover - webapp ainda não implementado
        print(f"erro: interface web indisponível ({exc})", file=sys.stderr)
        return 2
    run(
        paths=list(args.paths),
        host=args.host,
        port=args.port,
    )
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    try:
        from .explain import explain_command
    except ImportError as exc:  # pragma: no cover - explain ainda não implementado
        print(f"erro: explicação por LLM indisponível ({exc})", file=sys.stderr)
        return 2
    return explain_command(args)


def cmd_remediate(args: argparse.Namespace) -> int:
    try:
        from .remediate import remediate_command
    except ImportError as exc:  # pragma: no cover - remediate ainda não implementado
        print(f"erro: remediação por LLM indisponível ({exc})", file=sys.stderr)
        return 2
    return remediate_command(args)


def cmd_judge(args: argparse.Namespace) -> int:
    try:
        from .jev_judge import judge_command
    except ImportError as exc:  # pragma: no cover - judge ainda não implementado
        print(f"erro: juiz Jev indisponível ({exc})", file=sys.stderr)
        return 2
    return judge_command(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privpath",
        description="Analisa RBAC de Kubernetes e responde quem pode o quê.",
    )
    parser.add_argument("--version", action="version", version=f"privpath {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_paths(p: argparse.ArgumentParser) -> None:
        p.add_argument("paths", nargs="+", help="arquivos ou diretórios de YAML")

    p_summary = sub.add_parser("summary", help="resumo do dump carregado")
    add_paths(p_summary)
    p_summary.set_defaults(func=cmd_summary)

    p_subjects = sub.add_parser("subjects", help="lista sujeitos encontrados")
    add_paths(p_subjects)
    p_subjects.set_defaults(func=cmd_subjects)

    p_who = sub.add_parser("who-can", help="mostra as permissões efetivas de um sujeito")
    add_paths(p_who)
    p_who.add_argument("subject", help="user:alice, group:devs ou sa:api-sa")
    p_who.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_who.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    p_who.set_defaults(func=cmd_who_can)

    p_can = sub.add_parser("can", help="testa uma ação específica")
    add_paths(p_can)
    p_can.add_argument("subject")
    p_can.add_argument("verb")
    p_can.add_argument("resource")
    p_can.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_can.add_argument("-t", "--target-namespace", help="namespace onde a ação ocorre")
    p_can.add_argument("-g", "--api-group", default="")
    p_can.add_argument("--resource-name", help="nome do recurso (resourceNames)")
    p_can.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    p_can.set_defaults(func=cmd_can)

    p_analyze = sub.add_parser(
        "analyze", help="procura caminhos de escalada até os crown jewels"
    )
    add_paths(p_analyze)
    p_analyze.add_argument("-s", "--subject", help="analisa só este sujeito")
    p_analyze.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_analyze.add_argument("--max-depth", type=int, default=6, help="saltos máximos (default 6)")
    p_analyze.add_argument(
        "--max-paths", type=int, default=5, help="caminhos máximos por sujeito (default 5)"
    )
    p_analyze.add_argument(
        "--max-expansions",
        type=int,
        default=500,
        help="expansões máximas por sujeito (default 500)",
    )
    p_analyze.add_argument(
        "--all-paths",
        action="store_true",
        help="enumera rotas alternativas para a mesma crown/identidade",
    )
    p_analyze.add_argument(
        "--json", action="store_true", help="imprime o resultado em JSON"
    )
    p_analyze.add_argument(
        "--fail-on-find",
        action="store_true",
        help=(
            "sai 1 se encontrar caminho e 2 se a busca truncar sem caminho "
            "(CI); 0 só com busca completa sem achado"
        ),
    )
    p_analyze.set_defaults(func=cmd_analyze)

    p_eval = sub.add_parser(
        "eval", help="avalia o motor contra um corpus de cenários rotulados"
    )
    add_paths(p_eval)
    p_eval.add_argument(
        "--tolerant",
        action="store_true",
        help="sai com código 0 mesmo quando o corpus falha (CI informativo)",
    )
    p_eval.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    p_eval.set_defaults(func=cmd_eval)

    p_serve = sub.add_parser(
        "serve", help="serve a interface web de análise (UI mínima)"
    )
    p_serve.add_argument(
        "paths",
        nargs="*",
        default=["fixtures/lab"],
        help="arquivos/diretórios de YAML (default: fixtures/lab)",
    )
    p_serve.add_argument("--host", default="127.0.0.1", help="bind (default 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="porta (default 8000)")
    p_serve.set_defaults(func=cmd_serve)

    p_explain = sub.add_parser(
        "explain", help="explica um caminho de escalada com LLM ancorado por passo"
    )
    add_paths(p_explain)
    p_explain.add_argument("-s", "--subject", required=True, help="sujeito a explicar")
    p_explain.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_explain.set_defaults(func=cmd_explain)

    p_remediate = sub.add_parser(
        "remediate", help="propõe e VERIFICA correção do RBAC para eliminar o caminho"
    )
    add_paths(p_remediate)
    p_remediate.add_argument("-s", "--subject", required=True, help="sujeito a remediar")
    p_remediate.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_remediate.add_argument("--max-iterations", type=int, default=3)
    p_remediate.add_argument(
        "-o", "--out", default="remediated.yaml", help="arquivo de saída do YAML corrigido"
    )
    p_remediate.set_defaults(func=cmd_remediate)

    judge_help = (
        "OPCIONAL: juiz semântico Jev (exige TYPESAFE_API_KEY separada) — "
        "segunda verificação das frases da explicação"
    )
    p_judge = sub.add_parser("judge", help=judge_help, description=judge_help)
    add_paths(p_judge)
    p_judge.add_argument("-s", "--subject", required=True, help="sujeito a explicar e julgar")
    p_judge.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_judge.add_argument(
        "--yes", type=float, default=0.7, help="threshold de sim (default 0.7)"
    )
    p_judge.add_argument("--no", type=float, default=0.3, help="threshold de não (default 0.3)")
    p_judge.set_defaults(func=cmd_judge)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
