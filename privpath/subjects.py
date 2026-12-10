"""Interpretação do sujeito informado na linha de comando.

A mesma sintaxe vale para ``who-can``, ``can``, ``analyze``, ``explain`` e
``judge``: ``user:alice``, ``group:devs``, ``sa:api-sa`` (ou os aliases
``u:``, ``g:``, ``serviceaccount:`` e ``service-account:``). Um nome sem
prefixo é interpretado como ServiceAccount e exige ``--namespace``.

Toda recusa é ``ValueError`` com a mesma mensagem, para que a CLI traduza em
exit code 2 sem depender de ``SystemExit`` de um parser específico.
"""

from __future__ import annotations

from .model import GROUP, SERVICE_ACCOUNT, USER, Subject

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
            raise ValueError(
                f"sujeito inválido: {raw!r}. Use user:, group: ou sa:"
            )
    else:
        kind, name = SERVICE_ACCOUNT, raw
    if not name.strip():
        raise ValueError(f"sujeito inválido: {raw!r} (nome vazio)")
    if kind == SERVICE_ACCOUNT and not namespace:
        raise ValueError("ServiceAccount exige -n <namespace>")
    return Subject(
        kind=kind,
        name=name,
        namespace=namespace if kind == SERVICE_ACCOUNT else None,
    )
