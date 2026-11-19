"""Testes do harness de avaliação (privpath/eval.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from privpath.cli import main
from privpath.eval import (
    STATUS_FALSE_POSITIVE,
    STATUS_OK,
    STATUS_PRECISION_MISS,
    STATUS_RECALL_MISS,
    EvaluationReport,
    discover_scenarios,
    evaluate,
    load_expected,
)
from privpath.model import SERVICE_ACCOUNT, Subject

READER_RBAC = """
apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: Role
    metadata:
      name: reader
      namespace: app
    rules:
      - apiGroups: [""]
        resources: ["pods"]
        verbs: ["get", "list"]

  - apiVersion: rbac.authorization.k8s.io/v1
    kind: RoleBinding
    metadata:
      name: reader-binding
      namespace: app
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: Role
      name: reader
    subjects:
      - kind: ServiceAccount
        name: app-sa
        namespace: app
"""

POD_CREATOR_RBAC = """
apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: Role
    metadata:
      name: pod-creator
      namespace: app
    rules:
      - apiGroups: [""]
        resources: ["pods"]
        verbs: ["create"]

  - apiVersion: rbac.authorization.k8s.io/v1
    kind: RoleBinding
    metadata:
      name: pod-creator-binding
      namespace: app
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: Role
      name: pod-creator
    subjects:
      - kind: ServiceAccount
        name: app-sa
        namespace: app
"""

PODS_AND_SECRETS_RBAC = POD_CREATOR_RBAC + """
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: secret-reader
    rules:
      - apiGroups: [""]
        resources: ["secrets"]
        verbs: ["get"]

  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata:
      name: secret-reader-binding
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: ClusterRole
      name: secret-reader
    subjects:
      - kind: ServiceAccount
        name: app-sa
        namespace: app
"""


def expected_sa(
    name: str = "app-sa",
    namespace: str = "app",
    safe: bool = True,
    crowns: list[str] | None = None,
    notes: str = "",
) -> dict[str, object]:
    return {
        "subject_kind": "ServiceAccount",
        "subject_name": name,
        "subject_namespace": namespace,
        "safe": safe,
        "expected_crowns": crowns or [],
        "notes": notes,
    }


def write_scenario(
    root: Path,
    name: str,
    rbac: str,
    expected: dict[str, object],
) -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    (directory / "rbac.yaml").write_text(rbac, encoding="utf-8")
    (directory / "expected.json").write_text(
        json.dumps(expected), encoding="utf-8"
    )
    return directory


# ----------------------------------------------------------------- carregamento


def test_discover_and_load_scenario(tmp_path: Path) -> None:
    directory = write_scenario(
        tmp_path,
        "reader",
        READER_RBAC,
        expected_sa(safe=True, notes="só leitura"),
    )

    scenarios = discover_scenarios([tmp_path])

    assert len(scenarios) == 1
    scenario = scenarios[0]
    assert scenario.name == "reader"
    assert scenario.directory == directory
    assert scenario.rbac_path == directory / "rbac.yaml"
    assert scenario.expected.subject == Subject(
        kind=SERVICE_ACCOUNT, name="app-sa", namespace="app"
    )
    assert scenario.expected.safe is True
    assert scenario.expected.crowns == ()
    assert scenario.expected.notes == "só leitura"


def test_discover_accepts_a_single_scenario_directory(tmp_path: Path) -> None:
    directory = write_scenario(tmp_path, "reader", READER_RBAC, expected_sa())
    scenarios = discover_scenarios([directory])
    assert [scenario.name for scenario in scenarios] == ["reader"]


def test_discover_rejects_incomplete_scenario(tmp_path: Path) -> None:
    directory = tmp_path / "broken"
    directory.mkdir()
    (directory / "rbac.yaml").write_text(READER_RBAC, encoding="utf-8")

    with pytest.raises(ValueError, match="expected.json"):
        discover_scenarios([tmp_path])


def test_discover_rejects_empty_corpus(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="nenhum cenário"):
        discover_scenarios([tmp_path])


def test_load_expected_requires_namespace_for_service_account(tmp_path: Path) -> None:
    path = tmp_path / "expected.json"
    path.write_text(json.dumps(expected_sa(namespace="")), encoding="utf-8")

    with pytest.raises(ValueError, match="subject_namespace"):
        load_expected(path)


def test_load_expected_rejects_unknown_crown(tmp_path: Path) -> None:
    path = tmp_path / "expected.json"
    payload = expected_sa(safe=False, crowns=["root"])
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="desconhecido"):
        load_expected(path)


def test_load_expected_requires_empty_crowns_when_safe(tmp_path: Path) -> None:
    path = tmp_path / "expected.json"
    payload = expected_sa(safe=True, crowns=["node-access"])
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="safe=true"):
        load_expected(path)


# ---------------------------------------------------------------- classificação


def test_safe_scenario_is_ok(tmp_path: Path) -> None:
    write_scenario(tmp_path, "reader", READER_RBAC, expected_sa(safe=True))

    report = evaluate([tmp_path])

    assert report.results[0].status == STATUS_OK
    assert report.results[0].found_crowns == ()
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.fp_rate == 0.0
    assert report.passed is True
    assert report.exit_code() == 0


def test_safe_scenario_with_path_is_false_positive(tmp_path: Path) -> None:
    write_scenario(tmp_path, "wat", POD_CREATOR_RBAC, expected_sa(safe=True))

    report = evaluate([tmp_path])

    result = report.results[0]
    assert result.status == STATUS_FALSE_POSITIVE
    assert result.found_crowns == ("node-access",)
    assert result.extra_crowns == ("node-access",)
    assert report.fp_rate == 1.0
    assert report.safe_with_findings == 1
    assert report.safe_scenarios == 1
    assert report.precision == 0.0
    assert report.recall == 1.0
    assert report.passed is False
    assert report.exit_code() == 1


def test_missing_crown_is_recall_miss(tmp_path: Path) -> None:
    write_scenario(
        tmp_path,
        "miss",
        READER_RBAC,
        expected_sa(safe=False, crowns=["node-access"]),
    )

    report = evaluate([tmp_path])

    result = report.results[0]
    assert result.status == STATUS_RECALL_MISS
    assert result.missing_crowns == ("node-access",)
    assert result.found_crowns == ()
    assert report.recall == 0.0
    assert report.precision == 1.0
    assert report.passed is False
    assert report.exit_code() == 1


def test_extra_crown_is_precision_miss(tmp_path: Path) -> None:
    write_scenario(
        tmp_path,
        "extra",
        PODS_AND_SECRETS_RBAC,
        expected_sa(safe=False, crowns=["node-access"]),
    )

    report = evaluate([tmp_path])

    result = report.results[0]
    assert result.status == STATUS_PRECISION_MISS
    assert result.found_crowns == ("node-access", "secrets:kube-system")
    assert result.extra_crowns == ("secrets:kube-system",)
    assert result.missing_crowns == ()
    assert report.precision == 0.5
    assert report.recall == 1.0
    assert report.passed is False
    assert report.exit_code() == 1


def test_missing_and_extra_reports_recall_miss_with_details(tmp_path: Path) -> None:
    write_scenario(
        tmp_path,
        "mixed",
        POD_CREATOR_RBAC,
        expected_sa(safe=False, crowns=["cluster-admin"]),
    )

    report = evaluate([tmp_path])

    result = report.results[0]
    assert result.status == STATUS_RECALL_MISS
    assert result.missing_crowns == ("cluster-admin",)
    assert result.extra_crowns == ("node-access",)
    assert report.precision == 0.0
    assert report.recall == 0.0


# --------------------------------------------------------------------- agregado


def test_empty_report_has_neutral_metrics() -> None:
    report = EvaluationReport()

    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.fp_rate == 0.0
    assert report.avg_seconds == 0.0
    assert report.passed is True
    assert report.status_counts() == {
        STATUS_OK: 0,
        STATUS_FALSE_POSITIVE: 0,
        STATUS_RECALL_MISS: 0,
        STATUS_PRECISION_MISS: 0,
    }


def test_tolerant_exit_code_always_zero(tmp_path: Path) -> None:
    write_scenario(tmp_path, "wat", POD_CREATOR_RBAC, expected_sa(safe=True))
    report = evaluate([tmp_path])

    assert report.exit_code() == 1
    assert report.exit_code(tolerant=True) == 0


def test_to_dict_is_json_serializable(tmp_path: Path) -> None:
    write_scenario(
        tmp_path,
        "extra",
        PODS_AND_SECRETS_RBAC,
        expected_sa(safe=False, crowns=["node-access"], notes="detalhe"),
    )

    payload = evaluate([tmp_path]).to_dict()

    encoded = json.dumps(payload)
    assert "extra" in encoded
    aggregate = payload["aggregate"]
    assert isinstance(aggregate, dict)
    assert aggregate["expected_crowns"] == 1
    assert aggregate["reported_crowns"] == 2
    assert aggregate["correct_crowns"] == 1
    scenario = payload["scenarios"][0]
    assert isinstance(scenario, dict)
    assert scenario["notes"] == "detalhe"
    assert scenario["extra_crowns"] == ["secrets:kube-system"]


# ------------------------------------------------------------------------- CLI


def test_cli_eval_json_and_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_scenario(tmp_path, "wat", POD_CREATOR_RBAC, expected_sa(safe=True))

    assert main(["eval", str(tmp_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["aggregate"]["passed"] is False

    assert main(["eval", str(tmp_path), "--json", "--tolerant"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["aggregate"]["fp_rate"] == 1.0
