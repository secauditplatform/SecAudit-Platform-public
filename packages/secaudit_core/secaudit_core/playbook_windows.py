"""Rewrite Windows collection modules onto ansible-core so builds do not need Galaxy."""

from __future__ import annotations

import re

_WIN_SHELL_RE = re.compile(r"^(\s*)(?:ansible\.windows\.)?win_shell\s*:", re.MULTILINE)
_WIN_PING_RE = re.compile(r"^(\s*)(?:ansible\.windows\.)?win_ping\s*:\s*$", re.MULTILINE)
_WINDOWS_MODULE_RE = re.compile(r"(?:ansible\.windows\.)?win_(?:shell|ping)\s*:")


def uses_windows_collection_modules(content: str) -> bool:
    return bool(_WINDOWS_MODULE_RE.search(content or ""))


def rewrite_windows_collection_playbook(content: str) -> str:
    """Map win_shell/win_ping to ansible.builtin.raw and skip Windows fact gathering."""
    text = (content or "").replace("\r\n", "\n")
    if not uses_windows_collection_modules(text):
        return text
    text = _WIN_SHELL_RE.sub(r"\1ansible.builtin.raw:", text)
    text = _WIN_PING_RE.sub(r"\1ansible.builtin.raw: Write-Output pong", text)
    text = text.replace("gather_facts: true", "gather_facts: false")
    text = text.replace("{{ ansible_hostname }}", "{{ inventory_hostname }}")
    return text
