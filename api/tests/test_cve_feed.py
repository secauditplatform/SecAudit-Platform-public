"""CVE feed is a customer reference beside FAIL, not a second check status."""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.models import CheckStatus
from app.services.cve_feed import CveFeedError, parse_cve_feed, parse_feed_entry, references_for_check
from app.services.report_ux import render_check_results_csv


def _check(host_id: int, rule: str, status: CheckStatus, message: str | None = None, *, check_id: int = 1):
    return SimpleNamespace(
        id=check_id,
        host_id=host_id,
        rule_tech_name=rule,
        status=status,
        message=message,
        created_at=datetime(2026, 10, 12, 12, 0, tzinfo=UTC),
    )


def _sample_feed() -> list:
    return parse_cve_feed(
        {
            "format": "secaudit.cve_feed",
            "version": 1,
            "entries": [
                {
                    "cve_id": "cve-2024-1000",
                    "requirement_id": "RULE0001",
                    "summary": "Rule note",
                },
                {
                    "cve_id": "CVE-2024-2000",
                    "profile_name": "linux_ssh",
                    "summary": "Package note",
                },
                {
                    "cve_id": "CVE-2023-3333",
                    "requirement_id": "RULE0001",
                    "profile_name": "linux_ssh",
                    "summary": "Both",
                },
                {
                    "cve_id": "CVE-2023-3333",
                    "requirement_id": "RULE0001",
                    "summary": "Less specific duplicate id",
                },
            ],
        }
    )


def test_parse_rejects_unknown_format() -> None:
    with pytest.raises(CveFeedError, match="secaudit.cve_feed"):
        parse_cve_feed({"format": "nvd", "version": 1, "entries": []})


def test_parse_requires_rule_or_package() -> None:
    with pytest.raises(CveFeedError, match="requirement_id or profile_name"):
        parse_cve_feed(
            {
                "format": "secaudit.cve_feed",
                "version": 1,
                "entries": [{"cve_id": "CVE-2024-0001"}],
            }
        )


def test_parse_feed_entry_normalizes_one_row() -> None:
    entry = parse_feed_entry(
        {"cve_id": "cve-2024-1099", "requirement_id": " RULE3 ", "summary": "  note  "}
    )
    assert entry.cve_id == "CVE-2024-1099"
    assert entry.requirement_id == "RULE3"
    assert entry.profile_name == ""
    assert entry.summary == "note"


def test_empty_feed_parses_as_clear() -> None:
    assert parse_cve_feed({"format": "secaudit.cve_feed", "version": 1, "entries": []}) == []


def test_references_only_on_fail_and_do_not_touch_status() -> None:
    entries = _sample_feed()
    status = "fail"
    refs = references_for_check(
        entries,
        status=status,
        rule_tech_name="RULE0001",
        profile_name="linux_ssh",
    )
    assert status == "fail"
    by_id = {ref.cve_id: ref for ref in refs}
    assert set(by_id) == {"CVE-2024-1000", "CVE-2024-2000", "CVE-2023-3333"}
    assert by_id["CVE-2023-3333"].matched_by == "rule_and_package"
    assert by_id["CVE-2024-1000"].matched_by == "rule"
    assert by_id["CVE-2024-2000"].matched_by == "package"

    other_profile = references_for_check(
        entries,
        status="FAIL",
        rule_tech_name="RULE0001",
        profile_name="windows_base",
    )
    other_by_id = {ref.cve_id: ref for ref in other_profile}
    assert "CVE-2024-1000" in other_by_id
    assert "CVE-2024-2000" not in other_by_id
    # The package-scoped row does not apply. The rule-only row still does.
    assert other_by_id["CVE-2023-3333"].matched_by == "rule"

    for untouched in ("pass", "error", "skip", "pending"):
        assert (
            references_for_check(
                entries,
                status=untouched,
                rule_tech_name="RULE0001",
                profile_name="linux_ssh",
            )
            == []
        )


def test_no_feed_means_no_references() -> None:
    assert (
        references_for_check(
            [],
            status="fail",
            rule_tech_name="RULE0001",
            profile_name="linux_ssh",
        )
        == []
    )


def test_csv_adds_cve_column_without_changing_status() -> None:
    checks = [
        _check(1, "RULE0001", CheckStatus.FAIL, "bad", check_id=2),
        _check(1, "RULE0002", CheckStatus.PASS, "ok", check_id=1),
    ]
    hosts = {1: type("Host", (), {"name": "web-1"})()}
    plain = render_check_results_csv(
        run_id=7,
        checks=checks,
        hosts=hosts,
        severity_by_rule={},
    )
    assert "cve_ids" not in plain.splitlines()[0]
    assert "fail" in plain
    assert "pass" in plain

    with_feed = render_check_results_csv(
        run_id=7,
        checks=checks,
        hosts=hosts,
        severity_by_rule={},
        cve_ids_by_check_id={2: ["CVE-2024-1000"], 1: ["CVE-2024-1000"]},
    )
    lines = with_feed.splitlines()
    assert lines[0].endswith("cve_ids")
    fail_line = next(line for line in lines if "RULE0001" in line)
    pass_line = next(line for line in lines if "RULE0002" in line)
    assert fail_line.endswith("CVE-2024-1000")
    assert ",fail," in fail_line
    assert pass_line.endswith(",")
    assert ",pass," in pass_line
    assert "CVE-2024-1000" not in pass_line
