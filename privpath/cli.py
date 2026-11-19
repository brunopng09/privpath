"""CLI do PrivPath."""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict

from . import __version__
from .catalog import Catalog
from .engine import analyze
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
            print(f"  via {grant.evidence} ({grant.scope_label})")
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
