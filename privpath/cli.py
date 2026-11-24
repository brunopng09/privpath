"""CLI do PrivPath."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict

from . import __version__
from .catalog import Catalog
from .engine import analyze
from .eval import evaluate
from .model import CLUSTER_SCOPE, GROUP, SERVICE_ACCOUNT, USER, Subject
from .parser import load
from .report import format_path, format_summary

SUBJECT_ALIASES = {
    "user": USER,
    "u": USER,
    "group": GROUP,
    "g": GROUP,
    "sa": SERVICE_ACCOUNT,
    "serviceaccount": SERVICE_ACCOUNT,
    "service-account": SERVICE_ACCOUNT,
}


def parse_subject(raw: str, namespace: str | None) -> Subject:
    """Aceita "user:alice", "group:devs", "sa:api-sa" e "api-sa" (com -n)."""
    if ":" in raw:
        prefix, _, name = raw.partition(":")
        kind = SUBJECT_ALIASES.get(prefix.lower())
        if kind is None:
            raise SystemExit(
                f"sujeito inválido: {raw!r}. Use user:, group: ou sa:"
            )
    else:
        kind, name = SERVICE_ACCOUNT, raw
    if kind == SERVICE_ACCOUNT and not namespace:
        raise SystemExit("ServiceAccount exige -n <namespace>")
    return Subject(kind=kind, name=name, namespace=namespace if kind == SERVICE_ACCOUNT else None)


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
    grants = catalog.can(
        subject,
        verb=args.verb,
        resource=args.resource,
        api_group=args.api_group,
        namespace=args.target_namespace or args.namespace,
        resource_name=args.resource_name,
    )
    action = f"{args.verb} {args.resource}"
    if args.resource_name:
        action += f" {args.resource_name}"
    if grants:
        print(f"PERMITIDO: {subject} pode {action}")
        for grant in grants:
            scope_note = " (cluster-wide)" if grant.scope == CLUSTER_SCOPE else ""
            print(f"  via {grant.evidence}{scope_note}")
        return 0
    print(f"NEGADO: {subject} não pode {action}")
    return 1


def cmd_analyze(args: argparse.Namespace) -> int:
    catalog = load(args.paths)
    if args.subject:
        targets = [parse_subject(args.subject, args.namespace)]
    else:
        targets = catalog.subjects()

    results: dict[Subject, list] = {}
    for target in targets:
        paths = analyze(catalog, target, max_depth=args.max_depth)
        if paths:
            results[target] = paths

    if not results:
        print("nenhum caminho de escalada encontrado.")
        warn(catalog)
        return 0

    for subject, paths in results.items():
        for path in paths:
            print(format_path(path))
            print()

    print(format_summary(results))
    warn(catalog)
    return 1 if args.fail_on_find else 0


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
    p_can.set_defaults(func=cmd_can)

    p_analyze = sub.add_parser(
        "analyze", help="procura caminhos de escalada até os crown jewels"
    )
    add_paths(p_analyze)
    p_analyze.add_argument("-s", "--subject", help="analisa só este sujeito")
    p_analyze.add_argument("-n", "--namespace", help="namespace do ServiceAccount")
    p_analyze.add_argument("--max-depth", type=int, default=6, help="saltos máximos (default 6)")
    p_analyze.add_argument(
        "--fail-on-find",
        action="store_true",
        help="sai com código 1 se encontrar caminho (útil em CI)",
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
