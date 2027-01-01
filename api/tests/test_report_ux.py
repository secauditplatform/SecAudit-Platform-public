"""Unit/integration-ish tests for CSV export and multi-run compare."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.core.auth import create_local_token
from app.main import app
from app.models import CheckStatus, JobStatus, UserRole
from app.schemas import MultiRunCompareReport
from app.services.report_ux import (
    build_multi_run_compare,
    render_check_results_csv,
    render_multi_compare_csv,
)


def _check(
    host_id: int,
    rule: str,
    status: CheckStatus,
    message: str | None = None,
    *,
    check_id: int = 1,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=check_id,
        host_id=host_id,
        rule_tech_name=rule,
        status=status,
        message=message,
        created_at=datetime(2026, 7, 14, 12, 0, tzinfo=UTC),
    )


def _run(run_id: int, job_id: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        id=run_id,
        job_id=job_id,
        status=JobStatus.COMPLETED,
        finished_at=datetime(2026, 7, 14, 13, 0, tzinfo=UTC),
    )


def test_render_check_results_csv_filters_by_severity_and_status():
    checks = [
        _check(1, "R1", CheckStatus.PASS, "ok", check_id=1),
        _check(1, "R2", CheckStatus.FAIL, "bad", check_id=2),
        _check(2, "R3", CheckStatus.SKIP, "skip", check_id=3),
    ]
    hosts = {
        1: SimpleNamespace(name="web-1"),
        2: SimpleNamespace(name="db-1"),
    }
    severity = {"R1": "low", "R2": "high", "R3": "medium"}

    csv_text = render_check_results_csv(
        run_id=42,
        checks=checks,
        hosts=hosts,
        severity_by_rule=severity,
        status_filter="fail",
        severity_filter="high",
    )

    lines = [line for line in csv_text.strip().split("\n") if line]
    assert lines[0].startswith("run_id,host_id,host_name")
    assert len(lines) == 2
    assert "R2" in lines[1]
    assert "high" in lines[1]
    assert "web-1" in lines[1]


def test_build_multi_run_compare_matrix():
    runs = [_run(10), _run(20), _run(30)]
    checks_by_run = {
        10: [_check(1, "R1", CheckStatus.PASS), _check(1, "R2", CheckStatus.FAIL)],
        20: [_check(1, "R1", CheckStatus.PASS), _check(1, "R2", CheckStatus.PASS)],
        30: [_check(1, "R1", CheckStatus.FAIL)],
    }

    report = build_multi_run_compare(
        job_id=1,
        runs=runs,
        checks_by_run=checks_by_run,
        severity_by_rule={"R1": "medium", "R2": "critical"},
    )

    assert report.run_ids == [10, 20, 30]
    assert len(report.runs) == 3
    assert report.runs[1].compliance_percent == 100.0
    assert len(report.rows) == 2

    r1 = next(row for row in report.rows if row.rule_tech_name == "R1")
    assert r1.severity == "medium"
    assert [cell.status for cell in r1.cells] == [
        CheckStatus.PASS,
        CheckStatus.PASS,
        CheckStatus.FAIL,
    ]

    r2 = next(row for row in report.rows if row.rule_tech_name == "R2")
    assert [cell.status for cell in r2.cells] == [CheckStatus.FAIL, CheckStatus.PASS, None]

    csv_text = render_multi_compare_csv(report)
    assert "run_10_status" in csv_text
    assert "run_30_message" in csv_text
    assert "critical" in csv_text


@pytest.mark.asyncio
async def test_fetch_multi_run_compare_rejects_single_run():
    from app.services.report_ux import fetch_multi_run_compare

    with pytest.raises(Exception) as exc:
        await fetch_multi_run_compare(AsyncMock(), [1])
    assert exc.value.status_code == 400


def test_compare_endpoint_requires_auth(client: TestClient):
    response = client.get("/api/v1/reports/compare?run_ids=1,2")
    assert response.status_code in (401, 403)


def test_csv_endpoint_requires_auth(client: TestClient):
    response = client.get("/api/v1/reports/runs/1/report.csv")
    assert response.status_code in (401, 403)


def test_pack_endpoint_requires_auth(client: TestClient):
    response = client.get("/api/v1/reports/runs/1/report.pack.zip")
    assert response.status_code in (401, 403)


def test_build_run_package_zip_contains_reports_and_manifest():
    import json
    import zipfile
    from datetime import UTC, datetime
    from io import BytesIO

    from app.services.report_ux import EVIDENCE_PACK_SCHEMA, RUN_PACK_SCHEMA, build_run_package_zip

    html = "<html><body>report</body></html>"
    pdf = b"%PDF-1.4 fake"
    csv_text = "run_id,host_id\n42,1\n"
    stamped = datetime(2026, 9, 17, 10, 0, tzinfo=UTC)

    pack = build_run_package_zip(
        run_id=42,
        html=html,
        pdf=pdf,
        csv_text=csv_text,
        locale="ru",
        generated_at=stamped,
    )

    with zipfile.ZipFile(BytesIO(pack)) as archive:
        names = set(archive.namelist())
        assert "report-42.html" in names
        assert "report-42.pdf" in names
        assert "report-42.csv" in names
        assert "manifest.json" in names
        assert "evidence/.keep" in names

        assert archive.read("report-42.html") == html.encode("utf-8")
        assert archive.read("report-42.pdf") == pdf
        assert archive.read("report-42.csv") == csv_text.encode("utf-8")

        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["schema"] == RUN_PACK_SCHEMA
        assert manifest["run_id"] == 42
        assert manifest["locale"] == "ru"
        assert manifest["generated_at"] == "2026-09-17T10:00:00Z"
        assert manifest["evidence"]["schema"] == EVIDENCE_PACK_SCHEMA
        assert manifest["evidence"]["included"] is False
        assert {entry["name"] for entry in manifest["files"]} == {
            "report-42.html",
            "report-42.pdf",
            "report-42.csv",
        }
        for entry in manifest["files"]:
            assert len(entry["sha256"]) == 64
            assert entry["size"] > 0


def test_build_run_package_zip_includes_evidence_without_secrets():
    import hashlib
    import json
    import zipfile
    from io import BytesIO

    from app.services.report_ux import EVIDENCE_PACK_SCHEMA, build_run_package_zip

    secret = "SuperSecretBanner"
    run_doc = {
        "schema": EVIDENCE_PACK_SCHEMA,
        "run_id": 7,
        "job_id": 3,
        "mode": "live",
        "initiator": "auditor",
        "hosts": [{"id": 1, "name": "edge-1"}],
        "profile": {
            "profile_id": 9,
            "profile_name": "AlmaLinux 10",
            "encoding": "utf-8",
            "version": "1.4",
        },
        "totals": {"PASS": 2, "FAIL": 1, "ERROR": 0, "SKIP": 0},
    }
    waivers_doc = {
        "schema": EVIDENCE_PACK_SCHEMA,
        "run_id": 7,
        "waivers": [
            {
                "id": 4,
                "status": "approved",
                "expires_at": "2026-12-01T00:00:00Z",
                "reason": f"compensating control password: {secret}",
                "change_ticket": "CHG-10",
                "approved_by": "ciso",
                "rule_tech_name": "RULE0001",
                "host_id": 1,
                "job_id": 3,
            }
        ],
    }
    profile_doc = {
        "schema": EVIDENCE_PACK_SCHEMA,
        "run_id": 7,
        "captured_at_start": True,
        "profile_id": 9,
        "profile_name": "AlmaLinux 10",
        "version": "1.4",
        "encoding": "utf-8",
    }
    pack = build_run_package_zip(
        run_id=7,
        html="<html>22/tcp open ssh</html>",
        pdf=b"pdf",
        csv_text="a,b\n",
        locale="en",
        include_evidence=True,
        evidence_run=run_doc,
        evidence_waivers=waivers_doc,
        evidence_profile=profile_doc,
    )
    with zipfile.ZipFile(BytesIO(pack)) as archive:
        names = set(archive.namelist())
        assert "evidence/run.json" in names
        assert "evidence/waivers.json" in names
        assert "evidence/profile.json" in names
        assert "manifest.sha256" in names
        assert "evidence/.keep" not in names
        assert secret not in archive.read("evidence/waivers.json").decode("utf-8")
        run = json.loads(archive.read("evidence/run.json"))
        assert run["hosts"] == [{"id": 1, "name": "edge-1"}]
        assert run["totals"]["FAIL"] == 1
        assert run["profile"]["version"] == "1.4"
        profile = json.loads(archive.read("evidence/profile.json"))
        assert profile["captured_at_start"] is True
        assert profile["encoding"] == "utf-8"
        manifest_bytes = archive.read("manifest.json")
        assert archive.read("manifest.sha256").decode("ascii").strip() == hashlib.sha256(manifest_bytes).hexdigest()
        manifest = json.loads(manifest_bytes)
        assert manifest["evidence"]["included"] is True
        assert manifest["evidence"]["schema"] == EVIDENCE_PACK_SCHEMA
        listed = {entry["name"] for entry in manifest["files"]}
        assert "evidence/run.json" in listed
        assert "manifest.json" not in listed
        assert "manifest.sha256" not in listed
        by_name = {entry["name"]: entry["sha256"] for entry in manifest["files"]}
        assert by_name["evidence/profile.json"] == hashlib.sha256(archive.read("evidence/profile.json")).hexdigest()


def test_evidence_profile_uses_start_snapshot_not_current_profile():
    import json
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from app.services.report_ux import build_evidence_documents
    from secaudit_core.enums import CheckStatus, WaiverStatus

    finished = datetime(2026, 10, 1, tzinfo=UTC)
    check = SimpleNamespace(status=CheckStatus.FAIL, host_id=1, rule_tech_name="RULE1")
    host = SimpleNamespace(name="edge-1")
    job = SimpleNamespace(profile_id=99, profile=SimpleNamespace(profile_name="Today Name", version="9.9"))
    run = SimpleNamespace(
        id=7,
        job_id=3,
        job=job,
        created_at=finished,
        started_at=finished,
        finished_at=finished,
        check_mode=True,
        profile_snapshot={
            "profile_id": 4,
            "profile_name": "At Start",
            "version": "1.0",
            "encoding": "utf-8",
        },
        check_results=[check],
    )
    waiver = SimpleNamespace(
        id=1,
        status=WaiverStatus.APPROVED,
        approved_at=datetime(2026, 9, 1, tzinfo=UTC),
        created_at=datetime(2026, 9, 1, tzinfo=UTC),
        expires_at=datetime(2026, 12, 1, tzinfo=UTC),
        reason="password: SuperSecretBanner",
        change_ticket="CHG-1",
        approved_by="ciso",
        rule_tech_name="RULE1",
        host_id=1,
        job_id=None,
        profile_id=4,
        is_active=True,
    )
    run_doc, waivers_doc, profile_doc = build_evidence_documents(
        job_run=run,
        hosts={1: host},
        waivers=[waiver],
        initiator="alice",
    )
    assert profile_doc["profile_name"] == "At Start"
    assert profile_doc["captured_at_start"] is True
    assert "Today Name" not in json.dumps(profile_doc)
    assert "Today Name" not in json.dumps(run_doc)
    assert run_doc["mode"] == "check_mode"
    assert run_doc["initiator"] == "alice"
    assert run_doc["hosts"][0]["name"] == "edge-1"
    assert "SuperSecretBanner" not in waivers_doc["waivers"][0]["reason"]
    assert waivers_doc["waivers"][0]["change_ticket"] == "CHG-1"
    assert waivers_doc["waivers"][0]["approved_by"] == "ciso"


def test_multi_compare_schema_roundtrip():
    report = MultiRunCompareReport(
        job_id=1,
        run_ids=[1, 2],
        runs=[],
        rows=[],
    )
    assert report.model_dump()["run_ids"] == [1, 2]
