from pydantic import ValidationError
import pytest

from app.schemas import AuditFlowTemplateCreate
from app.services.audit_flow import (
    snapshot_credentials,
    template_credentials_public,
    validate_credentials,
)


def test_audit_flow_template_requires_cron_when_scheduled():
    with pytest.raises(ValidationError):
        AuditFlowTemplateCreate(
            name="nightly",
            targets=["10.0.0.1"],
            is_scheduled=True,
        )


def test_audit_flow_template_accepts_schedule():
    template = AuditFlowTemplateCreate(
        name="nightly",
        targets=["10.0.0.1"],
        is_scheduled=True,
        cron_expression="0 2 * * *",
        credentials=[],
    )
    assert template.cron_expression == "0 2 * * *"
    assert template.is_scheduled is True


def test_audit_flow_template_accepts_inventory_scope_without_targets():
    template = AuditFlowTemplateCreate(
        name="nightly-site",
        targets=[],
        inventory_scope={"tags": ["prod"], "site": "msk"},
    )
    assert template.inventory_scope is not None
    assert template.inventory_scope.tags == ["prod"]
    assert template.targets == []


def test_audit_flow_template_requires_targets_or_scope():
    with pytest.raises(ValidationError):
        AuditFlowTemplateCreate(name="empty", targets=[])


def test_audit_flow_template_clears_cron_when_not_scheduled():
    template = AuditFlowTemplateCreate(
        name="manual",
        targets=["10.0.0.1"],
        is_scheduled=False,
        cron_expression="0 2 * * *",
    )
    assert template.cron_expression is None


def test_snapshot_credentials_encrypts_and_public_hides_secrets(monkeypatch):
    monkeypatch.setattr(
        "app.services.audit_flow.encrypt_flow_secret",
        lambda value: f"enc:{value}",
    )
    cleaned = validate_credentials(
        [
            {
                "credential_type": "ssh_password",
                "username": "root",
                "secret": "s3cret",
                "label": "lab",
            }
        ]
    )
    snap = snapshot_credentials(cleaned)
    assert snap[0]["encrypted_secret"] == "enc:s3cret"
    assert "secret" not in snap[0]
    public = template_credentials_public(snap)
    assert public[0]["username"] == "root"
    assert public[0]["has_secret"] is True
    assert "encrypted_secret" not in public[0]


def test_audit_flow_templates_router_requires_auth():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        response = client.get("/api/v1/audit-flow/templates")
    assert response.status_code == 401
