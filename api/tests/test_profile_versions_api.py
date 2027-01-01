"""Profile requirement versions: routes, schema validation, and activation."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.schemas import ProfileVersionCreate
from app.services.profiles import ProfileVersionInUseError

SERVICE = "app.api.v1.routers.profiles.profile_service"


def _version(**overrides) -> dict:
    payload = {
        "id": 7,
        "profile_id": 3,
        "number": 2,
        "label": "Base",
        "enabled_count": 2,
        "is_active": True,
        "created_by": "operator",
        "created_at": datetime.now(UTC),
        "requirement_ids": ["RULE1", "RULE2"],
    }
    payload.update(overrides)
    return payload


def test_version_requires_at_least_one_requirement() -> None:
    with pytest.raises(ValidationError):
        ProfileVersionCreate(requirement_ids=[])


def test_version_label_is_trimmed() -> None:
    payload = ProfileVersionCreate(label="  Base  ", requirement_ids=["RULE1"])
    assert payload.label == "Base"


def test_version_endpoint_rejects_empty_selection(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    response = client.post(
        "/api/v1/profiles/3/versions",
        headers=operator_headers,
        json={"requirement_ids": []},
    )
    assert response.status_code == 422


def test_list_versions_returns_counts(
    client: TestClient, engineer_headers: dict[str, str]
) -> None:
    with patch(f"{SERVICE}.list_profile_versions", new=AsyncMock(return_value=[_version()])):
        response = client.get("/api/v1/profiles/3/versions", headers=engineer_headers)

    assert response.status_code == 200
    assert response.json() == [
        {
            "id": 7,
            "profile_id": 3,
            "number": 2,
            "label": "Base",
            "enabled_count": 2,
            "is_active": True,
            "created_by": "operator",
            "created_at": response.json()[0]["created_at"],
        }
    ]


def test_create_version_forwards_selection_and_actor(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    create = AsyncMock(return_value=_version())
    with patch(f"{SERVICE}.create_profile_version", new=create), patch(
        "app.api.v1.routers.profiles.log_audit_event", new=AsyncMock()
    ):
        response = client.post(
            "/api/v1/profiles/3/versions",
            headers=operator_headers,
            json={"label": "Base", "requirement_ids": ["RULE1"], "activate": False},
        )

    assert response.status_code == 201
    assert response.json()["requirement_ids"] == ["RULE1", "RULE2"]
    kwargs = create.await_args.kwargs
    assert kwargs["requirement_ids"] == ["RULE1"]
    assert kwargs["label"] == "Base"
    assert kwargs["activate"] is False
    assert kwargs["actor"] == "operator"


def test_activate_version_route(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    activate = AsyncMock(return_value=_version(is_active=True))
    with patch(f"{SERVICE}.activate_profile_version", new=activate), patch(
        "app.api.v1.routers.profiles.log_audit_event", new=AsyncMock()
    ):
        response = client.post(
            "/api/v1/profiles/3/versions/7/activate", headers=operator_headers
        )

    assert response.status_code == 200
    assert response.json()["is_active"] is True
    activate.assert_awaited_once()


def test_delete_version_route(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    delete = AsyncMock(
        return_value=_version(is_active=False)
        | {"deleted_jobs": 0, "deleted_job_runs": 0, "deleted_check_results": 0}
    )
    with patch(f"{SERVICE}.delete_profile_version", new=delete), patch(
        "app.api.v1.routers.profiles.log_audit_event", new=AsyncMock()
    ):
        response = client.delete("/api/v1/profiles/3/versions/7", headers=operator_headers)

    assert response.status_code == 204
    assert response.content == b""
    delete.assert_awaited_once()
    assert delete.await_args.kwargs["cascade"] is False


def test_delete_version_route_cascades_jobs(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    delete = AsyncMock(
        return_value=_version(is_active=False)
        | {"deleted_jobs": 1, "deleted_job_runs": 2, "deleted_check_results": 5}
    )
    with patch(f"{SERVICE}.delete_profile_version", new=delete), patch(
        "app.api.v1.routers.profiles.log_audit_event", new=AsyncMock()
    ):
        response = client.delete(
            "/api/v1/profiles/3/versions/7?cascade=true", headers=operator_headers
        )

    assert response.status_code == 204
    assert delete.await_args.kwargs["cascade"] is True


def test_version_dependencies_route(
    client: TestClient, engineer_headers: dict[str, str]
) -> None:
    dependencies = {"jobs": 1, "job_runs": 2, "check_results": 5, "active_runs": 0}
    with patch(
        f"{SERVICE}.get_profile_version_dependencies",
        new=AsyncMock(return_value=dependencies),
    ):
        response = client.get(
            "/api/v1/profiles/3/versions/7/dependencies", headers=engineer_headers
        )

    assert response.status_code == 200
    assert response.json() == dependencies


def test_delete_version_conflict(
    client: TestClient, operator_headers: dict[str, str]
) -> None:
    with patch(
        f"{SERVICE}.delete_profile_version",
        new=AsyncMock(side_effect=ProfileVersionInUseError("Active version cannot be deleted")),
    ):
        response = client.delete("/api/v1/profiles/3/versions/7", headers=operator_headers)

    assert response.status_code == 409
    assert "Active version" in response.json()["detail"]
