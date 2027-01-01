"""Role-aware CIDR size policy for inventory / AuditFlow scans."""

from app.core.auth import AuthUser
from app.models import UserRole
from app.services.scan_limits import resolve_max_cidr_prefix_len


def test_resolve_max_cidr_prefix_len_operator_uses_default(monkeypatch):
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len", 20)
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len_admin", 16)
    user = AuthUser(sub="local:op", username="op", roles=[UserRole.OPERATOR.value])
    assert resolve_max_cidr_prefix_len(user) == 20


def test_resolve_max_cidr_prefix_len_admin_wider(monkeypatch):
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len", 20)
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len_admin", 16)
    user = AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN.value])
    assert resolve_max_cidr_prefix_len(user) == 16


def test_resolve_max_cidr_prefix_len_admin_cannot_exceed_absolute(monkeypatch):
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len", 20)
    monkeypatch.setattr("app.services.scan_limits.settings.inventory_max_cidr_prefix_len_admin", 4)
    user = AuthUser(sub="local:admin", username="admin", roles=[UserRole.ADMIN.value])
    assert resolve_max_cidr_prefix_len(user) == 8
