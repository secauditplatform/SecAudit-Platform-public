"""Inventory scan failures must reach Celery, not stop at a FAILED status row."""

from contextlib import contextmanager

import pytest
from sqlalchemy.exc import OperationalError

from app.inventory_scan_runner import InventoryScanFailed, _surface_inventory_scan_failure


class _Db:
    pass


@contextmanager
def _session():
    yield _Db()


def test_permanent_failure_is_recorded_and_raised(monkeypatch):
    calls = {}

    def transition(db, model, scan_id, status, *, error_message=None):
        calls["status"] = status
        calls["error"] = error_message
        calls["scan_id"] = scan_id
        return True

    monkeypatch.setattr("app.inventory_scan_runner.transition_running_run", transition)

    with pytest.raises(InventoryScanFailed, match="nmap produced no output"):
        _surface_inventory_scan_failure(
            _session,
            7,
            RuntimeError("nmap produced no output"),
            error_message="nmap produced no output",
        )

    assert calls["scan_id"] == 7
    assert calls["status"].value == "failed"
    assert calls["error"] == "nmap produced no output"


def test_permanent_failure_does_not_raise_when_scan_already_left_running(monkeypatch):
    monkeypatch.setattr(
        "app.inventory_scan_runner.transition_running_run",
        lambda *args, **kwargs: False,
    )

    _surface_inventory_scan_failure(
        _session,
        7,
        RuntimeError("too late"),
        error_message="too late",
    )


def test_transient_failure_is_released_and_reraised(monkeypatch):
    released = {}

    def release(db, model, scan_id):
        released["scan_id"] = scan_id
        return True

    monkeypatch.setattr("app.inventory_scan_runner.release_running_run_for_retry", release)
    monkeypatch.setattr(
        "app.inventory_scan_runner.transition_running_run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("transient must not be FAILED")),
    )

    with pytest.raises(OperationalError):
        _surface_inventory_scan_failure(
            _session,
            9,
            OperationalError("select 1", {}, Exception("db down")),
            error_message="db down",
        )

    assert released["scan_id"] == 9


def test_transient_timeout_is_reraised_for_autoretry(monkeypatch):
    monkeypatch.setattr(
        "app.inventory_scan_runner.release_running_run_for_retry",
        lambda *args, **kwargs: True,
    )

    with pytest.raises(TimeoutError):
        _surface_inventory_scan_failure(
            _session,
            3,
            TimeoutError("timed out"),
            error_message="timed out",
        )


def test_cancelled_scan_is_not_retried(monkeypatch):
    monkeypatch.setattr(
        "app.inventory_scan_runner.release_running_run_for_retry",
        lambda *args, **kwargs: False,
    )

    _surface_inventory_scan_failure(
        _session,
        4,
        ConnectionError("lost"),
        error_message="lost",
    )
