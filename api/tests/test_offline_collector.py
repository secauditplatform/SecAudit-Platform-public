"""Offline collector: deterministic generation, signature, and import (R&D §3.3.2)."""

import base64
import gzip
import hashlib
import io
import tarfile

import pytest

from app.services import offline_collector as collector_service


def _inputs_kwargs():
    return {
        "profile": SimpleNamespace(id=1, profile_name="Debian 12"),
        "version": SimpleNamespace(id=7, number=3, requirement_ids=["R1", "R2"]),
        "os_kind": "linux",
        "execution": None,
        "package_files": {
            "description.json": b"{}",
            "audit.sh": b"echo '{\"tech_name\": \"R1\", \"status\": \"pass\"}'\n",
        },
        "rules_env": {"SECAUDIT_RULES": "R1,R2"},
        "script_files": ["audit.sh"],
    }


from types import SimpleNamespace

kwargs = _inputs_kwargs()
inputs = collector_service.CollectorInputs(
    profile=kwargs["profile"],
    version=kwargs["version"],
    os_kind=kwargs["os_kind"],
    execution=None,
    package_files=kwargs["package_files"],
    rules_env=kwargs["rules_env"],
    script_files=kwargs["script_files"],
)


def test_compose_payload_is_deterministic():
    first = collector_service.compose_payload(inputs)
    second = collector_service.compose_payload(inputs)
    assert first == second
    assert "expect_sha" in first
    assert "run_audit 'audit.sh'" in first
    assert "export SECAUDIT_RULES='R1,R2'" in first
    assert "secaudit-results-1.tar.gz" in first


def test_compose_payload_changes_with_package():
    extra = collector_service.CollectorInputs(
        profile=inputs.profile,
        version=inputs.version,
        os_kind="linux",
        execution=None,
        package_files={**inputs.package_files, "extra.txt": b"new"},
        rules_env=inputs.rules_env,
        script_files=inputs.script_files,
    )
    assert collector_service.compose_payload(extra) == collector_service.compose_payload(inputs)
    changed = collector_service.CollectorInputs(
        profile=inputs.profile,
        version=inputs.version,
        os_kind="linux",
        execution=None,
        package_files={**inputs.package_files, "audit.sh": b"echo other\n"},
        rules_env=inputs.rules_env,
        script_files=inputs.script_files,
    )
    assert collector_service.compose_payload(changed) != collector_service.compose_payload(inputs)


def test_build_collector_content_signs_the_payload(monkeypatch):
    signed: dict = {}

    class FakeKey:
        def sign(self, data: bytes):
            signed["data"] = data
            return b"fakesig"

        def public_key(self):
            return None

    monkeypatch.setattr(
        collector_service, "load_or_create_private_key", lambda _path: FakeKey()
    )
    filename, content, meta = collector_service.build_collector_content(inputs)

    assert filename == "secaudit-collector-1-linux.tar.gz"
    expected_sha = hashlib.sha256(
        collector_service.compose_payload(inputs).encode("utf-8")
    ).hexdigest()
    assert meta["payload_sha256"] == expected_sha
    assert meta["signature"] == base64.b64encode(b"fakesig").decode("ascii")
    assert signed["data"] == expected_sha.encode("utf-8")
    launcher = _tar_member(content, "run.sh").decode("utf-8")
    assert launcher.startswith("#!/bin/sh")
    assert "SECAUDIT_COLLECTOR_META=" in launcher
    assert _tar_member(content, "scripts/audit.sh") == inputs.package_files["audit.sh"]
    with pytest.raises(KeyError):
        _tar_member(content, "scripts/description.json")


def test_windows_payload_uses_zip_and_powershell():
    win_inputs = collector_service.CollectorInputs(
        profile=inputs.profile,
        version=inputs.version,
        os_kind="windows",
        execution=None,
        package_files=inputs.package_files,
        rules_env=inputs.rules_env,
        script_files=["audit.ps1"],
    )
    payload = collector_service.compose_payload(win_inputs)
    assert "Expect-Sha" in payload
    assert "Compress-Archive" in payload
    assert "$env:SECAUDIT_RULES = 'R1,R2'" in payload
    assert "'audit.ps1'" in payload
    assert "secaudit-results-1.zip" in payload


def _tar_member(blob: bytes, name: str) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
        raw = gz.read()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        member = archive.extractfile(name)
        assert member is not None
        return member.read()


# --- import verification logic runs through the API e2e test
# (tests/test_offline_collector_e2e.py) against the real database. ---
