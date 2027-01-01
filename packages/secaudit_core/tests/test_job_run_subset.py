from types import SimpleNamespace

import pytest

from secaudit_core.enums import CheckStatus
from secaudit_core.job_run_subset import classify_host_outcomes, resolve_subset_host_ids


def _check(host_id: int, status: CheckStatus) -> SimpleNamespace:
    return SimpleNamespace(host_id=host_id, status=status)


def test_classify_failed_skipped_and_all():
    checks = [
        _check(1, CheckStatus.PASS),
        _check(1, CheckStatus.FAIL),
        _check(2, CheckStatus.ERROR),
        _check(3, CheckStatus.SKIP),
        _check(3, CheckStatus.PASS),
        _check(4, CheckStatus.PASS),
    ]
    classified = classify_host_outcomes(checks)
    assert classified["failed"] == [1, 2]
    assert classified["skipped"] == [3]
    assert classified["all"] == [1, 2, 3, 4]


def test_resolve_failed_subset():
    classified = {"failed": [2, 9], "skipped": [3], "all": [1, 2, 3, 9]}
    assert resolve_subset_host_ids(subset="failed", classified=classified) == [2, 9]


def test_resolve_selected_rejects_unknown_hosts():
    classified = {"failed": [1], "skipped": [], "all": [1, 2]}
    with pytest.raises(ValueError, match="not in source run"):
        resolve_subset_host_ids(
            subset="selected",
            classified=classified,
            selected_host_ids=[1, 99],
        )


def test_resolve_all_falls_back_to_allowed_when_no_checks():
    classified = {"failed": [], "skipped": [], "all": []}
    assert resolve_subset_host_ids(
        subset="all",
        classified=classified,
        allowed_host_ids=[5, 7],
    ) == [5, 7]


def test_resolve_empty_failed_raises():
    classified = {"failed": [], "skipped": [1], "all": [1]}
    with pytest.raises(ValueError, match="No hosts match"):
        resolve_subset_host_ids(subset="failed", classified=classified)
