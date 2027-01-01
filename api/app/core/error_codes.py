"""Map common HTTPException details to stable codes for UI translation."""

from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# Exact English detail -> code. Unknown details keep the original text.
DETAIL_CODES: dict[str, str] = {
    "Job not found": "job_not_found",
    "Job run not found": "job_run_not_found",
    "Job already has an active run": "job_run_active",
    "Profile not found": "profile_not_found",
    "Host not found": "host_not_found",
    "Credential not found": "credential_not_found",
    "Playbook not found": "playbook_not_found",
    "Waiver not found": "waiver_not_found",
    "Campaign not found": "campaign_not_found",
    "Not authenticated": "not_authenticated",
    "Not enough permissions": "forbidden",
    "Invalid credentials": "invalid_credentials",
    "profile_id or playbook_id is required": "job_target_required",
    "profile_version_id requires profile_id": "profile_version_requires_profile",
    "Profile version does not belong to the profile": "profile_version_mismatch",
    "Unknown check status": "unknown_check_status",
    "Category not found": "category_not_found",
    "User not found": "user_not_found",
    "Remediation job not found": "remediation_not_found",
    "Remediation run not found": "remediation_run_not_found",
}


def structured_detail(detail: object, status_code: int) -> dict:
    if isinstance(detail, dict) and "code" in detail:
        return {
            "code": str(detail.get("code")),
            "message": str(detail.get("message") or detail.get("code")),
            "params": detail.get("params") or {},
        }
    if isinstance(detail, str):
        code = DETAIL_CODES.get(detail)
        if code is None and status_code == 401:
            code = "not_authenticated"
        elif code is None and status_code == 403:
            code = "forbidden"
        elif code is None and status_code == 404:
            code = "not_found"
        elif code is None and status_code == 409:
            code = "conflict"
        elif code is None and status_code == 422:
            code = "validation_error"
        return {"code": code or "http_error", "message": detail, "params": {}}
    return {"code": "http_error", "message": str(detail), "params": {}}


async def coded_http_exception_handler(request: Request, exc: HTTPException):
    if isinstance(exc.detail, (str, dict)):
        payload = structured_detail(exc.detail, exc.status_code)
        # Keep structured details intact: some routes already return {code, ...}.
        detail = exc.detail if isinstance(exc.detail, dict) else payload["message"]
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": detail, "code": payload["code"], "params": payload["params"]},
            headers=exc.headers,
        )
    return await http_exception_handler(request, exc)


async def coded_validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "detail": jsonable_encoder(exc.errors()),
            "code": "validation_error",
            "params": {"errors": jsonable_encoder(exc.errors())},
        },
    )
