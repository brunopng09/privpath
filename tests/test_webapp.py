"""Testes da interface web mínima (Fase 3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from privpath.webapp import create_app

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "fixtures" / "lab"
STATIC = ROOT / "privpath" / "static"

EVIL_NAMESPACE = "<script>alert(1)</script>"
EVIL_SUBJECT = "<script>alert(2)</script>"


@pytest.fixture()
def lab_client() -> Iterator[TestClient]:
    client = TestClient(create_app([str(LAB)]))
    try:
        yield client
    finally:
        client.close()


def _write_evil_fixture(tmp_path: Path) -> Path:
    """Role cria pods num namespace com payload de XSS; gera crown node-access."""
    payload = f"""apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: Role
    metadata:
      name: pod-creator
      namespace: "{EVIL_NAMESPACE}"
    rules:
      - apiGroups: [""]
        resources: ["pods"]
        verbs: ["create"]
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: RoleBinding
    metadata:
      name: pod-creator-binding
      namespace: "{EVIL_NAMESPACE}"
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: Role
      name: pod-creator
    subjects:
      - kind: ServiceAccount
        name: "{EVIL_SUBJECT}"
        namespace: "{EVIL_NAMESPACE}"
"""
    path = tmp_path / "evil.yaml"
    path.write_text(payload, encoding="utf-8")
    return path


def test_index_shows_subjects_crowns_and_summary(lab_client: TestClient) -> None:
    response = lab_client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    html = response.text
    assert "ci-runner" in html
    assert "serviceaccount/ci-runner" in html
    assert "node-access" in html
    assert "cluster-admin" in html
    assert "Resumo" in html
    assert "sujeito(s) com caminho" in html
    assert "caminho(s) de escalada" in html


def test_index_uses_only_local_static_assets(lab_client: TestClient) -> None:
    html = lab_client.get("/").text
    assert "/static/cytoscape.min.js" in html
    assert "/static/graph.js" in html
    assert "/static/style.css" in html
    assert "cdnjs" not in html
    assert "https://" not in html
    assert "http://" not in html


def test_cytoscape_is_vendored_and_served(lab_client: TestClient) -> None:
    if not (STATIC / "cytoscape.min.js").is_file():
        pytest.skip("cytoscape.min.js não foi vendorizado")
    response = lab_client.get("/static/cytoscape.min.js")
    assert response.status_code == 200
    assert b"cytoscape" in response.content[:400].lower()


def test_dump_content_is_html_escaped(tmp_path: Path) -> None:
    path = _write_evil_fixture(tmp_path)
    client = TestClient(create_app([str(path)]))
    try:
        response = client.get("/")
        assert response.status_code == 200
        html = response.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html
        assert "<script>alert" not in html
        assert EVIL_NAMESPACE not in html
        assert EVIL_SUBJECT not in html
    finally:
        client.close()


def test_graph_json_shape_and_ids(lab_client: TestClient) -> None:
    response = lab_client.get("/graph.json")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")

    data = json.loads(response.text)
    assert set(data) == {"subjects", "nodes", "edges", "summary"}

    node_ids = [node["id"] for node in data["nodes"]]
    assert len(node_ids) == len(set(node_ids))
    types = {node["type"] for node in data["nodes"]}
    assert {"start", "crown"} <= types
    assert types <= {"start", "identity", "crown"}

    # subject.start usa Subject.key e crown usa crown.key, como no contrato
    assert "ServiceAccount:backend:ci-runner" in node_ids
    crowns = [node for node in data["nodes"] if node["type"] == "crown"]
    assert crowns
    for crown in crowns:
        assert crown["crown"] == crown["id"]
        assert crown["detail"]

    assert data["edges"]
    for edge in data["edges"]:
        assert edge["primitive"]
        assert edge["source"] in node_ids
        assert edge["target"] in node_ids

    assert data["subjects"]
    subject_keys = [subject["key"] for subject in data["subjects"]]
    assert subject_keys == sorted(subject_keys)
    assert len(subject_keys) == data["summary"]["subjects_with_paths"]
    assert data["summary"]["paths"] == sum(
        len(subject["paths"]) for subject in data["subjects"]
    )
    assert data["summary"]["paths"] == sum(data["summary"]["crowns"].values())


def test_graph_json_is_deterministic_and_canonical(lab_client: TestClient) -> None:
    first = lab_client.get("/graph.json")
    second = lab_client.get("/graph.json")
    assert first.status_code == 200
    assert first.text == second.text

    data = json.loads(first.text)
    # Listas ordenadas explicitamente.
    assert data["nodes"] == sorted(
        data["nodes"],
        key=lambda node: ({"start": 0, "identity": 1, "crown": 2}[node["type"]], node["id"]),
    )
    edge_order = [
        (
            edge["source"],
            edge["target"],
            edge["primitive"],
            edge["title"],
            edge["detail"],
            edge["evidence"],
        )
        for edge in data["edges"]
    ]
    assert edge_order == sorted(edge_order)
    assert [edge["id"] for edge in data["edges"]] == [
        f"e{index}" for index in range(len(data["edges"]))
    ]

    # O corpo servido é JSON canônico (chaves ordenadas, sem espaços).
    assert first.text == json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def test_unknown_route_returns_404(lab_client: TestClient) -> None:
    assert lab_client.get("/rota-que-nao-existe").status_code == 404
