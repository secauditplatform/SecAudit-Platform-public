"""AAG task contract: gates, no URL on the task, queue isolated from runs."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.schemas import AagTaskCreate
from app.services.aag_tasks import (
    AAG_CALLBACK_KIND,
    _rule_index,
    contour_switch,
    fold_aag_usage,
    fold_call_metrics,
    submit_aag_task,
    task_submission_block,
)
from secaudit_core import task_outbox
from secaudit_core.models import AagArtifact

ROOT = Path(__file__).resolve().parents[2]


def test_usage_counts_keep_a_deleted_profile_out_of_the_list() -> None:
    counts = fold_aag_usage(
        [
            ("explain", "completed", 2),
            ("explain", "failed", 1),
            ("explain", "queued", 1),
            ("generate", "completed", 3),
            ("other", "completed", 9),
        ],
        ["Nginx_AI", "Gone_AI", "", "Nginx_AI"],
        {"Nginx_AI"},
        [("ok", 4), ("error", 1)],
        1,
        2,
    )
    assert counts["explain_total"] == 4
    assert counts["explain_completed"] == 2
    assert counts["explain_failed"] == 1
    assert counts["explain_pending"] == 1
    assert counts["generate_total"] == 3
    assert counts["generate_pending"] == 0
    assert counts["profiles_in_list"] == 2
    assert counts["profiles_ready"] == 2
    assert counts["calls_total"] == 5
    assert counts["calls_failed"] == 1
    assert counts["providers"] == 1
    assert counts["explain_runs"] == 2


def test_call_metrics_rank_models_and_keep_token_kind() -> None:
    metrics = fold_call_metrics(
        [
            ("gemma4:12b", "explain", "ok", 100, 4000, 2, 2),
            ("gemma4:12b", "generate", "failed", 50, 0, 0, 1),
            ("", "test", "ok", 3, 1000, 1, 1),
        ]
    )
    assert metrics["tokens_total"] == 153
    assert metrics["tokens_explain"] == 100
    assert metrics["tokens_generate"] == 50
    assert metrics["duration_ms_avg"] == 5000 // 3
    models = metrics["models"]
    assert models[0]["model_name"] == "gemma4:12b"
    assert models[0]["calls"] == 3
    assert models[0]["failed"] == 1
    assert models[0]["tokens"] == 150
    assert models[0]["explain_calls"] == 2
    assert models[0]["generate_calls"] == 1
    assert models[1]["model_name"] == ""
    assert models[1]["calls"] == 1


def test_padded_rule_id_keeps_the_requirement_title(tmp_path: Path) -> None:
    (tmp_path / "description.json").write_text('{"profile_name": "Lab"}', encoding="utf-8")
    (tmp_path / "profile_rules.json").write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "requirement_id": "RULE219",
                        "summary": "Ensure the udf kernel module is not available",
                        "operator": "EQUAL",
                        "target_value": "disabled",
                        "match_pattern": "RULE219=(.*)",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    texts, titles, _scripts = _rule_index(str(tmp_path))
    assert titles["RULE0219"] == "Ensure the udf kernel module is not available"
    assert titles["RULE219"] == titles["RULE0219"]
    assert "operator=EQUAL" in texts["RULE219"]
    assert "target=disabled" in texts["RULE219"]
    assert "match_pattern=RULE219=(.*)" in texts["RULE219"]


def test_contour_switch_follows_the_saved_connection() -> None:
    assert contour_switch(saved=None, env_enabled=False) is False
    assert contour_switch(saved=None, env_enabled=True) is True
    assert contour_switch(saved=True, env_enabled=False) is True
    assert contour_switch(saved=False, env_enabled=True) is False


def test_disabled_and_demo_and_unreachable_block_the_task() -> None:
    with pytest.raises(HTTPException) as disabled:
        task_submission_block(ai_enabled=False, provider="internal", last_test_ok=True, demo_mode=False)
    assert disabled.value.status_code == 403

    with pytest.raises(HTTPException) as none_provider:
        task_submission_block(ai_enabled=True, provider="none", last_test_ok=True, demo_mode=False)
    assert none_provider.value.status_code == 403

    with pytest.raises(HTTPException) as demo:
        task_submission_block(ai_enabled=True, provider="external", last_test_ok=True, demo_mode=True)
    assert demo.value.status_code == 403

    with pytest.raises(HTTPException) as down:
        task_submission_block(ai_enabled=True, provider="internal", last_test_ok=False, demo_mode=False)
    assert down.value.status_code == 503

    task_submission_block(ai_enabled=True, provider="internal", last_test_ok=None, demo_mode=False)


def test_task_body_rejects_a_url() -> None:
    with pytest.raises(ValidationError):
        AagTaskCreate(kind="explain", prompt="why did this fail", base_url="https://evil.example")
    with pytest.raises(ValidationError):
        AagTaskCreate(kind="explain", prompt="why did this fail", url="http://169.254.169.254")


def test_artifact_columns_have_no_key() -> None:
    names = " ".join(AagArtifact.__table__.columns.keys())
    assert "key" not in names
    assert "secret" not in names
    assert "prompt_redacted" in names
    assert "check_result" not in names


def test_queue_callback_does_not_fail_runs() -> None:
    assert AAG_CALLBACK_KIND == "aag_artifact"
    source = inspect.getsource(task_outbox)
    assert AAG_CALLBACK_KIND not in source
    queued = inspect.getsource(submit_aag_task)
    assert "args=[artifact.id]" in queued
    assert "encrypted_external_key" not in queued
    assert "api_key" not in queued


def test_repeat_lookup_and_accept_do_not_start_work() -> None:
    import app.services.aag_tasks as tasks
    from app.services.aag_tasks import accept_generated_profile, submit_aag_task

    submit = inspect.getsource(submit_aag_task)
    assert submit.index('status == "completed"') < submit.index("enqueue_run_dispatch")
    accept = inspect.getsource(accept_generated_profile)
    assert "replace_existing=False" in accept
    assert "Job(" not in accept
    module = inspect.getsource(tasks)
    assert "RemediationJob" not in module
    assert "run_remediation" not in module


def test_worker_does_not_import_check_results() -> None:
    runner_path = ROOT / "workers" / "app" / "aag_runner.py"
    task_path = ROOT / "workers" / "app" / "tasks" / "aag.py"
    if not runner_path.exists() or not task_path.exists():
        pytest.skip("worker sources are not mounted in this environment")
    runner = runner_path.read_text(encoding="utf-8")
    task = task_path.read_text(encoding="utf-8")
    combined = (runner + task).lower()
    assert "check_result" not in combined
    assert "jobrun" not in combined
    assert "def run_aag_task(artifact_id: int" in task
    assert "decrypt_secret" in runner
    assert "row.enabled" in runner
    assert "settings.ai_enabled" not in runner
