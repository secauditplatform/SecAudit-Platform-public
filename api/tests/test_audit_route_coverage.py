"""Audit journal coverage (former R&D 3.2.1).

Every HTTP route that changes state must leave a trail: either its handler (or
the service it delegates to, via the module) writes ``log_audit_event``, or the
route is explicitly allowed here with a reason. A new router with mutations and
no journaling fails this test.
"""

import inspect
import sys

from fastapi.routing import APIRoute

from app.main import app

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# UI-state mutations that never cross a trust boundary: marking platform
# notifications as read is a per-user preference, not an auditable action.
ALLOWED_PATHS: set[str] = {
    "/api/v1/inbox/read-all",
    "/api/v1/inbox/clear",
    "/api/v1/inbox/{notification_id}/read",
}


def _module_of(route: APIRoute):
    module_name = route.endpoint.__module__
    return sys.modules.get(module_name)


def test_state_changing_routes_have_audit_journaling():
    uncovered: list[str] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not (route.methods & WRITE_METHODS):
            continue
        if route.path in ALLOWED_PATHS:
            continue
        if "log_audit_event" in inspect.getsource(route.endpoint):
            continue
        module = _module_of(route)
        if module is not None and "log_audit_event" in inspect.getsource(module):
            # The endpoint delegates to a module helper / service that journals.
            continue
        uncovered.append(f"{sorted(route.methods)} {route.path}")
    assert not uncovered, (
        "State-changing routes without audit journaling "
        "(add log_audit_event or an explicit allowlist entry with a reason): "
        + "; ".join(uncovered)
    )
