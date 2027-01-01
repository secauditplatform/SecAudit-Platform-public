"""Screen helpers for AAG §6.4: citations, figures, filters, and packages."""

from __future__ import annotations

import json
from pathlib import Path

from secaudit_core.aag_client import (
    annotate_paragraphs,
    build_explain_fragment,
    explain_section_confirmed,
    apply_operator_profile,
    generated_package_files,
    package_request_errors,
    parse_explain_sections,
    parse_host_filter,
    write_generated_package,
)


def test_explain_fragment_drops_raw_output_and_secrets() -> None:
    text = build_explain_fragment(
        [
            {
                "rule_tech_name": "RULE0001",
                "host_name": "db1",
                "status": "pass",
                "message": "password=s3cret-value",
                "raw_output": "SECRETDUMP running-config",
                "rule_text": "Root login is disabled",
            }
        ],
        run_id=9,
    )
    assert "s3cret-value" not in text
    assert "SECRETDUMP" not in text
    assert "raw_output" not in text
    assert "RULE0001" in text
    assert "status=pass" in text
    assert "[REDACTED]" in text


def test_explain_sections_split_what_the_check_does() -> None:
    rows = parse_explain_sections(
        '{"checks":[{"rule":"RULE8","host":"db1","status":"FAIL",'
        '"what":"UDF kernel module",'
        '"checked":"The module is not available",'
        '"did":"run_id=422 rule=RULE8 the module is present."}]}'
    )
    assert rows[0]["what"] == "UDF kernel module"
    assert rows[0]["checked"] == "The module is not available"
    assert explain_section_confirmed(rows[0], run_id=422, rules=["RULE8"]) is True
    assert parse_explain_sections("The host is exposed.") == []


def test_uncited_paragraph_is_marked() -> None:
    rows = annotate_paragraphs(
        "The host is exposed.\n\nrun_id=9 rule=RULE0001 the check failed.",
        run_id=9,
        rules=["RULE0001"],
    )
    assert rows[0]["confirmed"] is False
    assert rows[1]["confirmed"] is True


def test_search_filter_drops_host_lists() -> None:
    parsed = parse_host_filter(
        '{"site": "plant", "os_type": "cisco", "hosts": ["db1"], "active_only": true, "url": "http://x"}'
    )
    assert parsed == {"site": "plant", "os_type": "cisco", "active_only": True}
    assert "hosts" not in parsed


def test_partial_reply_still_writes_a_profile_package(tmp_path: Path) -> None:
    files = generated_package_files(
        '{"rules": {"rules": [{"title": "Root login"}]}, "script": ""}',
        profile_name="Lab ssh",
    )
    assert package_request_errors(files) == []
    assert files["description"]["os"]["name"] == "Custom"
    assert files["description"]["profile_name"] == "Lab ssh"
    assert files["rules"]["rules"][0]["check_script"] == "check"
    assert "RULE0001=FAIL" in files["script"]
    assert write_generated_package(files, tmp_path / "filled") == []


def test_operator_profile_fields_replace_model_guesses() -> None:
    files = generated_package_files(
        '{"description": {"os": {"name": "Custom"}}, "rules": {"rules": [{"title": "Root"}]}}',
        profile_name="Lab",
    )
    stamped = apply_operator_profile(
        files,
        {
            "version": "2.1",
            "target_kind": "software",
            "name": "nginx",
            "vendor": "F5",
            "target_version": "1.24",
            "overview": "Edge checks",
            "purpose": "Block weak TLS",
            "script_kind": "py",
        },
    )
    assert "os" not in stamped["description"]
    assert stamped["description"]["software"] == {"name": "nginx", "vendor": "F5", "version": "1.24"}
    assert stamped["description"]["version"] == "2.1"
    assert stamped["description"]["overview"] == "Edge checks"
    assert stamped["description"]["purpose"] == "Block weak TLS"
    assert stamped["script_name"] == "check.py"
    assert stamped["rules"]["rules"][0]["check_script"] == "check"
    assert "print(" in stamped["script"]


def test_empty_operator_fields_keep_the_model_package() -> None:
    files = generated_package_files(
        json.dumps(
            {
                "description": {
                    "version": "3",
                    "os": {"name": "Alpine", "vendor": "Lab", "version": "3.20"},
                    "overview": "Hardening",
                },
                "rules": {"rules": [{"title": "Root"}]},
                "script_name": "check.sh",
                "script": "echo RULE0001=PASS\n",
            }
        ),
        profile_name="Lab",
    )
    stamped = apply_operator_profile(files, {})
    assert stamped["description"]["os"]["name"] == "Alpine"
    assert stamped["description"]["version"] == "3"
    assert stamped["description"]["overview"] == "Hardening"
    assert stamped["script_name"] == "check.sh"
    assert "PASS" in stamped["script"]


def test_script_name_with_dev_marker_is_renamed_before_import(tmp_path: Path) -> None:
    files = generated_package_files(
        json.dumps(
            {
                "description": {"os": {"name": "Ubuntu", "vendor": "Canonical", "version": "24.04"}},
                "rules": {
                    "rules": [
                        {
                            "requirement_id": "RULE0001",
                            "title": "Audit log",
                            "check_script": "ubuntu24_ai_dev1_log_audit",
                        }
                    ]
                },
                "script_name": "ubuntu24_ai_dev1_log_audit.sh",
                "script": "#!/bin/sh\necho RULE0001=PASS\n",
            }
        ),
        profile_name="Ubuntu24",
    )
    assert files["script_name"] == "check.sh"
    assert files["rules"]["rules"][0]["check_script"] == "check"
    assert "PASS" in files["script"]
    assert write_generated_package(files, tmp_path / "dev-name") == []


def test_software_name_is_metadata_not_a_file(tmp_path: Path) -> None:
    files = generated_package_files(
        json.dumps(
            {
                "description": {
                    "os": {"name": "Linux", "vendor": "Custom", "version": "1"},
                    "software": "Ubuntu 24.04",
                },
                "rules": {"rules": [{"title": "Audit log"}]},
                "script_name": "check.sh",
                "script": "echo RULE0001=PASS\n",
            }
        ),
        profile_name="Ubuntu24",
    )
    assert files["description"]["software"] == {"name": "Ubuntu", "vendor": "Custom", "version": "24.04"}
    assert files["description"]["os"]["name"] == "Linux"
    assert write_generated_package(files, tmp_path / "software-name") == []


def test_request_without_checks_is_rejected() -> None:
    files = generated_package_files('{"error": "not a profile"}', profile_name="Lab notes")
    assert package_request_errors(files) == ["This request did not describe any checks"]


def test_invalid_package_is_not_accepted_and_official_name_is_rejected(tmp_path: Path) -> None:
    errors = write_generated_package(
        {"description": {"profile_name": "CIS Linux"}, "rules": {}, "script_name": "check.sh", "script": ""},
        tmp_path / "bad",
    )
    assert any("CIS" in error or "FSTEK" in error for error in errors)
    assert any("required" in error.lower() or "metadata" in error.lower() or "script" in error.lower() for error in errors)

    package = tmp_path / "ok"
    errors = write_generated_package(
        {
            "description": {
                "profile_name": "Lab custom ssh",
                "version": "1.0",
                "os": {"name": "Linux", "vendor": "Lab", "version": "1"},
                "profile_rules": "profile_rules.json",
            },
            "rules": {
                "version": 1,
                "format": "secaudit.profile_rules",
                "rules": [
                    {
                        "requirement_id": "RULE0001",
                        "title": "Root",
                        "explanation": "No root ssh",
                        "criticality": "HIGH",
                        "check_script": "check_root",
                        "match_pattern": "RULE0001=(.*)",
                    }
                ],
            },
            "script_name": "check_root.sh",
            "script": "#!/bin/sh\necho RULE0001=PASS\n",
        },
        package,
    )
    assert errors == []
    stored = json.loads((package / "description.json").read_text(encoding="utf-8"))
    assert stored["profile_family"] == "custom"
    assert stored["benchmark_ref"] == ""
    assert stored["source_format"] == "custom"
