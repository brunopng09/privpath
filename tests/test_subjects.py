"""Contrato do parser de sujeito compartilhado por CLI, explain e judge."""

from __future__ import annotations

from pathlib import Path

import pytest

from privpath.cli import main
from privpath.cli import parse_subject as cli_parse_subject
from privpath.explain import parse_subject as explain_parse_subject
from privpath.model import GROUP, SERVICE_ACCOUNT, USER, Subject
from privpath.subjects import parse_subject

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize("alias", ["user", "u", "USER", "U"])
def test_user_aliases_are_case_insensitive(alias: str):
    assert parse_subject(f"{alias}:alice", None) == Subject(
        kind=USER, name="alice"
    )


@pytest.mark.parametrize("alias", ["group", "g", "GROUP", "G"])
def test_group_aliases_are_case_insensitive(alias: str):
    assert parse_subject(f"{alias}:devs", None) == Subject(
        kind=GROUP, name="devs"
    )


@pytest.mark.parametrize(
    "alias", ["sa", "serviceaccount", "service-account", "SA"]
)
def test_service_account_aliases_require_and_keep_namespace(alias: str):
    assert parse_subject(f"{alias}:api-sa", "backend") == Subject(
        kind=SERVICE_ACCOUNT, name="api-sa", namespace="backend"
    )


def test_bare_name_is_a_service_account():
    assert parse_subject("api-sa", "backend") == Subject(
        kind=SERVICE_ACCOUNT, name="api-sa", namespace="backend"
    )


def test_namespace_is_ignored_for_user_and_group():
    assert parse_subject("user:alice", "backend") == Subject(
        kind=USER, name="alice"
    )
    assert parse_subject("group:devs", "backend") == Subject(
        kind=GROUP, name="devs"
    )


@pytest.mark.parametrize("raw", ["", "user:", "u:", "group:", "g:", "sa:", "sa:   "])
def test_empty_subject_name_is_rejected(raw: str):
    with pytest.raises(ValueError, match="sujeito inválido"):
        parse_subject(raw, "backend")


@pytest.mark.parametrize("raw", ["sa:api-sa", "api-sa"])
def test_service_account_without_namespace_is_rejected(raw: str):
    with pytest.raises(ValueError, match="ServiceAccount exige -n <namespace>"):
        parse_subject(raw, None)


def test_unknown_prefix_is_rejected_uniformly():
    with pytest.raises(ValueError, match="Use user:, group: ou sa:"):
        parse_subject("robot:api-sa", "backend")


def test_cli_and_explain_use_the_shared_parser():
    assert cli_parse_subject is parse_subject
    assert explain_parse_subject is parse_subject


def test_cli_reports_empty_subject_as_exit_2(capsys):
    code = main(["who-can", str(FIXTURES / "safe"), "user:"])

    captured = capsys.readouterr()
    assert code == 2
    assert "sujeito inválido" in captured.err
    assert "Traceback" not in captured.err
