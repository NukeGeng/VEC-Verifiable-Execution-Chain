"""Flask API coverage for signed Merkle proofs and checkpoint transitions."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask.testing import FlaskClient

import web.server as server
from scenarios import bootstrap


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[FlaskClient]:
    monkeypatch.setattr(server, "ENV", bootstrap())
    server._AI_CACHE.clear()
    server.app.config.update(TESTING=True)
    with server.app.test_client() as test_client:
        yield test_client


def test_inclusion_api_returns_size_bound_proof_and_signed_checkpoint(
    client: FlaskClient,
) -> None:
    scenario = client.get("/api/scenario/1")
    assert scenario.status_code == 200

    response = client.get("/api/log/proof/0")
    data = response.get_json()

    assert response.status_code == 200
    assert data["valid"] is True
    assert data["proof"]["leaf_index"] == 0
    assert data["proof"]["tree_size"] == data["checkpoint"]["tree_size"] == 1
    assert data["root"] == data["checkpoint"]["root"]
    assert data["checkpoint"]["signature"]


def test_consistency_api_proves_two_published_sizes(client: FlaskClient) -> None:
    assert client.get("/api/scenario/1").status_code == 200
    assert client.get("/api/scenario/1").status_code == 200

    response = client.get("/api/log/consistency/1/2")
    data = response.get_json()

    assert response.status_code == 200
    assert data["valid"] is True
    assert data["proof"]["old_size"] == 1
    assert data["proof"]["new_size"] == 2
    assert data["old_checkpoint"]["tree_size"] == 1
    assert data["new_checkpoint"]["tree_size"] == 2


def test_consistency_api_rejects_reversed_or_unknown_sizes(
    client: FlaskClient,
) -> None:
    client.get("/api/scenario/1")

    assert client.get("/api/log/consistency/2/1").status_code == 400
    assert client.get("/api/log/consistency/0/1").status_code == 404
