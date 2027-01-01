"""Tests for service-layer credential env injection."""

from secaudit_core.service_credentials import (
    service_env_from_credential,
    shell_env_file_body,
    shell_export_prefix,
    shell_source_env_prefix,
    powershell_env_prefix,
)


class _FakeCred:
    def __init__(
        self,
        *,
        service_username: str | None = None,
        encrypted_service_secret: str | None = None,
    ) -> None:
        self.service_username = service_username
        self.encrypted_service_secret = encrypted_service_secret


def test_service_env_from_credential_empty():
    assert service_env_from_credential(_FakeCred()) == {}


def test_service_env_from_credential_decrypts(monkeypatch):
    cred = _FakeCred(service_username="dbadmin", encrypted_service_secret="enc")
    monkeypatch.setattr(
        "secaudit_core.service_credentials.decrypt_credential_service_secret",
        lambda c, settings=None: "s3cret",
    )
    env = service_env_from_credential(cred)
    assert env["SECAUDIT_SERVICE_USER"] == "dbadmin"
    assert env["DB_USER"] == "dbadmin"
    assert env["SECAUDIT_SERVICE_PASS"] == "s3cret"
    assert env["DB_PASS"] == "s3cret"


def test_shell_export_prefix_quotes_values():
    prefix = shell_export_prefix({"DB_USER": "admin", "DB_PASS": "p'a$s"})
    assert "export DB_USER=admin" in prefix
    assert "DB_PASS=" in prefix
    assert prefix.endswith("; ")


def test_shell_env_file_body_quotes_and_source_prefix():
    body = shell_env_file_body({"SECAUDIT_VAR_X": "1", "DB_PASS": "p'a$s"})
    assert "export SECAUDIT_VAR_X=1\n" in body or "export SECAUDIT_VAR_X=1" in body
    assert "export DB_PASS=" in body
    assert shell_source_env_prefix("/tmp/env.env").startswith("set -a; . ")
    assert "/tmp/env.env" in shell_source_env_prefix("/tmp/env.env")


def test_powershell_env_prefix_escapes_quotes():
    prefix = powershell_env_prefix({"SERVICE_PASS": "x'y"})
    assert "$env:SERVICE_PASS = 'x''y'" in prefix
