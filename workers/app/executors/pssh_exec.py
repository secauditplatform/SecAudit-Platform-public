"""Run a Windows PowerShell script over SSH on port 22."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path

import asyncssh
from secaudit_core.service_credentials import powershell_env_prefix
from secaudit_core.settings import SecAuditSettings
from secaudit_core.ssh_connect import build_ssh_connect_kwargs

from app.cancel_context import raise_if_cancelled

_settings = SecAuditSettings()


def powershell_encoded_command(script: str) -> str:
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}"


async def _run(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    command: str,
    known_hosts_entry: str | None,
    key_passphrase: str | None,
    timeout: int,
) -> str:
    kwargs = build_ssh_connect_kwargs(
        host=hostname,
        port=port,
        username=username,
        password=password,
        private_key=private_key,
        settings=_settings,
        known_hosts_entry=known_hosts_entry,
        key_passphrase=key_passphrase,
    )
    async with asyncssh.connect(**kwargs) as conn:
        result = await conn.run(command, timeout=timeout, stdin=asyncssh.DEVNULL)
    stdout = result.stdout or ""
    stderr = result.stderr or ""
    if result.exit_status not in (0, None) and not stdout.strip():
        raise RuntimeError(stderr.strip() or f"PowerShell over SSH exited with {result.exit_status}")
    return stdout if stdout.strip() else stderr


def run_powershell_over_ssh(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    script_path: Path,
    *,
    known_hosts_entry: str | None = None,
    key_passphrase: str | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: int = 900,
) -> str:
    raise_if_cancelled()
    content = script_path.read_text(encoding="utf-8-sig", errors="replace").replace("\ufeff", "")
    prefix = powershell_env_prefix(extra_env)
    command = powershell_encoded_command((prefix or "") + content)
    return asyncio.run(
        _run(
            hostname,
            port or 22,
            username,
            password,
            private_key,
            command,
            known_hosts_entry,
            key_passphrase,
            timeout,
        )
    )
