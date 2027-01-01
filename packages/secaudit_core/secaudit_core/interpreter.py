"""Parse check-script output into per-rule statuses.

Supports two contracts in parallel:

1. **JSONL** (preferred) — one JSON object per line::

       {"rule":"RULE1","status":"FAIL","actual":"...","expected":"...","message":"..."}

   Aliases: ``tech_name`` for ``rule``. Status is case-insensitive
   ``PASS`` / ``FAIL`` / ``SKIP`` / ``ERROR``.

2. **Legacy regex** — ``InterpreterRule.regex`` captures that contain a
   ``PASS|FAIL|SKIP|ERROR`` token (word-boundary; avoids banner ``error`` noise
   only when the token is absent).

Callers must invoke this on the **full** script stdout/stderr **before**
truncating for ``raw_output`` storage (``RAW_OUTPUT_MAX_CHARS``).
"""

from __future__ import annotations

import json
import re
import time
from functools import lru_cache
from typing import Any

from secaudit_core.enums import CheckStatus

_STATUS_TOKEN = re.compile(r"\b(PASS|FAIL|SKIP|ERROR)\b", re.IGNORECASE)
_JSONL_STATUSES = frozenset({"pass", "fail", "skip", "error"})
_REMEDIATION_JSONL_STATUSES = frozenset({"changed", "unchanged", "skip", "error"})
_REMEDIATION_STATUS_ALIASES = {
    "pass": "unchanged",
    "ok": "unchanged",
    "fail": "error",
    "would_change": "changed",
    "would-change": "changed",
}


def parse_jsonl_check_lines(output: str) -> list[dict[str, Any]]:
    """Stream JSONL check lines from output (ignores non-JSON lines)."""
    results: list[dict[str, Any]] = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        rule = payload.get("rule") if payload.get("rule") is not None else payload.get("tech_name")
        status_raw = payload.get("status")
        if rule is None or status_raw is None:
            continue
        tech_name = str(rule).strip()
        status_key = str(status_raw).strip().lower()
        if not tech_name or status_key not in _JSONL_STATUSES:
            continue

        message_parts: list[str] = []
        message = payload.get("message")
        if message is not None and str(message).strip():
            message_parts.append(str(message).strip())
        has_actual = "actual" in payload
        has_expected = "expected" in payload
        if has_actual or has_expected:
            message_parts.append(
                f"actual={payload.get('actual')!s}; expected={payload.get('expected')!s}"
            )
        results.append(
            {
                "tech_name": tech_name,
                "status": CheckStatus(status_key),
                "message": " | ".join(message_parts) if message_parts else tech_name,
                "raw": line,
                "source": "jsonl",
            }
        )
    return results


class InterpreterTimeoutError(RuntimeError):
    """Raised when regex matching exceeds the per-script time budget."""


# Nested quantifiers like (a+)+ or (a*)*a can backtrack catastrophically.
# (group-with-quantifier) followed by a quantifier, e.g. (a+)+ or (a*)*,
# or doubled quantifiers like ** or *+ — classic catastrophic backtracking.
_CATASTROPHIC_PATTERN = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]|[+*][+*]")
_MAX_PATTERN_LENGTH = 2000


def validate_rule_regex(pattern_text: str) -> None:
    """Reject regexes that fail to compile or risk catastrophic backtracking.

    Called when an interpreter rule is saved, so a bad pattern never reaches
    the hot parsing path on the worker.
    """
    pattern = (pattern_text or "").strip()
    if not pattern:
        raise ValueError("Regex is empty")
    if len(pattern) > _MAX_PATTERN_LENGTH:
        raise ValueError(f"Regex is longer than {_MAX_PATTERN_LENGTH} characters")
    try:
        re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise ValueError(f"Invalid regex: {exc}") from exc
    if _CATASTROPHIC_PATTERN.search(pattern):
        raise ValueError(
            "Regex uses nested or doubled quantifiers that can backtrack "
            "catastrophically; simplify the pattern"
        )


@lru_cache(maxsize=1024)
def _compiled_pattern(pattern_text: str) -> "re.Pattern[str]":
    # Patterns are validated on save; compile once and reuse across hosts/runs.
    return re.compile(pattern_text, re.MULTILINE)

def _apply_regex_rules(output: str, rules: list[dict]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    deadline = _DEADLINE[0]
    for rule in rules:
        pattern_text = rule.get("regex")
        if not pattern_text:
            continue
        if deadline is not None and time.monotonic() > deadline:
            raise InterpreterTimeoutError("Regex matching exceeded the time budget")
        pattern = _compiled_pattern(str(pattern_text))
        for match in pattern.finditer(output or ""):
            captured = match.group(1) if match.lastindex else match.group(0)
            status = CheckStatus.PENDING
            message = captured.strip()
            status_match = _STATUS_TOKEN.search(captured)
            if status_match:
                status = CheckStatus(status_match.group(1).lower())
                detail = re.sub(
                    r".*?\b(?:PASS|FAIL|SKIP|ERROR)\b\s*:?\s*",
                    "",
                    captured,
                    count=1,
                    flags=re.IGNORECASE,
                ).strip()
                if detail:
                    message = detail
            tech_name = rule.get("tech_name") or rule.get("techName")
            if not tech_name:
                continue
            results.append(
                {
                    "tech_name": str(tech_name),
                    "status": status,
                    "message": message,
                    "raw": captured,
                    "source": "regex",
                }
            )
    return results


_DEADLINE: list[float | None] = [None]

def apply_interpreter_rules(
    output: str,
    rules: list[dict],
    *, deadline_seconds: float | None = None,
) -> list[dict]:
    """Apply JSONL (preferred) then legacy regex rules to script output.

    JSONL hits for a ``tech_name`` win over regex for the same name. Regex still
    covers rules with no JSONL line. When ``rules`` is empty, all JSONL lines
    are returned.
    """
    if deadline_seconds is not None:
        _DEADLINE[0] = time.monotonic() + max(0.5, float(deadline_seconds))
    try:
        return _apply_rules_with_deadline(output, rules)
    finally:
        if deadline_seconds is not None:
            _DEADLINE[0] = None


def _apply_rules_with_deadline(output: str, rules: list[dict]) -> list[dict]:
    allowed = {
        str(rule.get("tech_name") or rule.get("techName") or "").strip()
        for rule in rules
        if (rule.get("tech_name") or rule.get("techName"))
    }
    allowed.discard("")

    by_tech: dict[str, dict[str, Any]] = {}
    ordered: list[dict[str, Any]] = []

    for item in parse_jsonl_check_lines(output):
        tech = item["tech_name"]
        if allowed and tech not in allowed:
            # Still accept JSONL for known aliases when rules list is scoped —
            # keep if no allow-list, else only listed tech names.
            continue
        if tech in by_tech:
            idx = next(i for i, row in enumerate(ordered) if row["tech_name"] == tech)
            ordered[idx] = item
            by_tech[tech] = item
        else:
            by_tech[tech] = item
            ordered.append(item)

    for item in _apply_regex_rules(output, rules):
        tech = item["tech_name"]
        if tech in by_tech:
            continue
        by_tech[tech] = item
        ordered.append(item)

    return ordered


def parse_jsonl_remediation_lines(output: str) -> list[dict[str, Any]]:
    """Parse remediation JSONL lines into per-rule CHANGED/UNCHANGED/SKIP/ERROR rows.

    Contract (one JSON object per line)::

        {"rule":"RULE1","status":"CHANGED","message":"..."}

    Aliases: ``tech_name`` for ``rule``; ``pass``/``ok`` → ``unchanged``,
    ``fail`` → ``error``, ``would_change`` → ``changed``.
    """
    results: list[dict[str, Any]] = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        rule = payload.get("rule") if payload.get("rule") is not None else payload.get("tech_name")
        status_raw = payload.get("status")
        if rule is None or status_raw is None:
            continue
        tech_name = str(rule).strip()
        status_key = str(status_raw).strip().lower().replace(" ", "_")
        status_key = _REMEDIATION_STATUS_ALIASES.get(status_key, status_key)
        if not tech_name or status_key not in _REMEDIATION_JSONL_STATUSES:
            continue
        message = payload.get("message")
        results.append(
            {
                "tech_name": tech_name,
                "status": CheckStatus(status_key),
                "message": str(message).strip() if message is not None and str(message).strip() else tech_name,
                "raw": line,
                "source": "jsonl",
            }
        )
    return results
