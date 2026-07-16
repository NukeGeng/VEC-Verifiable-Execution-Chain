"""Flask API coverage for signed Merkle proofs and checkpoint transitions."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from flask.testing import FlaskClient

import web.server as server
from scenarios import bootstrap


@pytest.fixture
def client() -> Iterator[FlaskClient]:
    application = server.create_app({"TESTING": True}, env=bootstrap())
    with application.test_client() as test_client:
        yield test_client


def test_inclusion_api_returns_size_bound_proof_and_signed_checkpoint(
    client: FlaskClient,
) -> None:
    scenario = client.post("/api/scenario/1")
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
    assert client.post("/api/scenario/1").status_code == 200
    assert client.post("/api/scenario/1").status_code == 200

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
    client.post("/api/scenario/1")

    assert client.get("/api/log/consistency/2/1").status_code == 400
    assert client.get("/api/log/consistency/0/1").status_code == 404


def test_state_changing_routes_require_post(client: FlaskClient) -> None:
    assert client.get("/api/scenario/1").status_code == 405
    assert client.get("/api/reset").status_code == 405
    assert client.post("/api/reset").status_code == 200


def test_reset_is_hidden_outside_demo_or_test_mode() -> None:
    application = server.create_app(env=bootstrap())
    with application.test_client() as test_client:
        assert test_client.post("/api/reset").status_code == 404


def test_two_app_factories_have_isolated_environments() -> None:
    first = server.create_app({"TESTING": True}, env=bootstrap())
    second = server.create_app({"TESTING": True}, env=bootstrap())

    with first.test_client() as first_client, second.test_client() as second_client:
        assert first_client.post("/api/scenario/1").status_code == 200
        assert first_client.get("/api/log").get_json()["size"] == 1
        assert second_client.get("/api/log").get_json()["size"] == 0


def test_persistent_app_factory_reopens_the_same_log(tmp_path: Path) -> None:
    database = str(tmp_path / "web.sqlite3")
    first = server.create_app({"DATABASE": database})
    with first.test_client() as first_client:
        assert first_client.post("/api/scenario/1").status_code == 200

    second = server.create_app({"DATABASE": database})
    with second.test_client() as second_client:
        state = second_client.get("/api/log").get_json()
        assert state["size"] == 1
        assert state["matches_checkpoint"] is True
