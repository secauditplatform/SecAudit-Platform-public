import asyncio
import time
import contextvars
import secrets
import shlex
import tarfile
import tempfile
import threading
import uuid
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import asyncssh
from secaudit_core.package_paths import resolve_script_under_package
from secaudit_core.service_credentials import (
    shell_env_file_body,
    shell_source_env_prefix,
)
from secaudit_core.settings import SecAuditSettings
from secaudit_core.ssh_connect import build_ssh_connect_kwargs
from secaudit_core.tracing import start_span

from app.cancel_context import get_cancel_event, raise_if_cancelled

_settings = SecAuditSettings()
_thread_local = threading.local()
_ssh_live_log: contextvars.ContextVar = contextvars.ContextVar("secaudit_ssh_live_log", default=None)
_LIVE_LOG_INTERVAL = 0.5


def bind_ssh_live_log(callback):
    return _ssh_live_log.set(callback)


def reset_ssh_live_log(token) -> None:
    _ssh_live_log.reset(token)
_package_archive_cache: dict[tuple[str, str], Path] = {}
_package_archive_lock = threading.Lock()


async def _sftp_write_env_file(sftp, remote_env: str, extra_env: dict[str, str]) -> None:
    """Drop secrets in a 0600 env file so they never appear on remote argv / ps."""
    body = shell_env_file_body(extra_env)
    async with sftp.open(remote_env, "w") as remote_file:
        await remote_file.write(body)
    await sftp.chmod(remote_env, 0o600)


def _checked_output(
    result, *, operation: str = "Remote command", success_codes: tuple[int, ...] = (0,)
) -> str:
    """Return diagnostic output only for explicitly successful remote exit codes."""
    stdout = result.stdout or ""
    stderr = result.stderr or ""
    if result.exit_status not in success_codes:
        detail = (
            f"{operation} exited with code {result.exit_status}"
            f"\nstdout:\n{stdout or '<empty>'}"
            f"\nstderr:\n{stderr or '<empty>'}"
        )
        raise RuntimeError(detail)
    return stdout if stdout.strip() else stderr


def _get_event_loop() -> asyncio.AbstractEventLoop:
    loop = getattr(_thread_local, "loop", None)
    if loop is None or loop.is_closed():
        loop = asyncio.new_event_loop()
        _thread_local.loop = loop
    return loop


def _run_async(coro):
    return _get_event_loop().run_until_complete(coro)


# Per-host connection reuse (R&D 3.3.2): one connection per host+credential on the
# thread-local loop, kept open across the host's script loop and closed afterwards
# by release_host_connections(). Dropped automatically on connection loss.
_HOST_CONNECTION_IDLE_SECONDS = 300
_host_connections: dict[tuple, tuple["asyncssh.SSHClientConnection", float]] = {}


async def _acquire_host_connection(cache_key: tuple, connect_kwargs: dict):
    entry = _host_connections.get(cache_key)
    if entry is not None:
        conn, _ts = entry
        _host_connections[cache_key] = (conn, time.monotonic())
        return conn
    conn = await asyncssh.connect(**connect_kwargs, keepalive_interval=30)
    _host_connections[cache_key] = (conn, time.monotonic())
    return conn


class _reusable_host_connection:
    """Async context manager over the per-host connection cache."""

    def __init__(self, cache_key: tuple, connect_kwargs: dict) -> None:
        self._key = cache_key
        self._kwargs = connect_kwargs

    async def __aenter__(self):
        return await _acquire_host_connection(self._key, self._kwargs)

    async def __aexit__(self, exc_type, exc, tb):
        if exc_type is not None and issubclass(
            exc_type, (asyncssh.ConnectionLost, asyncssh.DisconnectError)
        ):
            entry = _host_connections.pop(self._key, None)
            if entry is not None:
                entry[0].close()
        return False


def release_host_connections() -> None:
    """Close cached per-host connections owned by this thread's loop."""
    loop = _get_event_loop()
    keys = [key for key in _host_connections if key[0] == id(loop)]

    async def _close_all():
        for key in keys:
            entry = _host_connections.pop(key, None)
            if entry is not None:
                entry[0].close()

    if keys:
        _run_async(_close_all())


def unique_remote_script_path(stem: str, suffix: str = ".sh") -> str:
    """Build a per-run remote temp path so concurrent jobs cannot collide."""
    token = secrets.token_hex(8)
    safe_stem = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in stem)[:64] or "script"
    return f"/tmp/secaudit_{safe_stem}_{token}{suffix}"


_BECOME_METHODS = frozenset({"sudo", "doas", "su", "dzdo"})


def wrap_command_with_become(
    command: str,
    *,
    become_method: str | None = None,
    become_username: str | None = None,
    become_password: str | None = None,
) -> tuple[str, str | None]:
    """Wrap a remote shell command with privilege escalation.

    Returns ``(remote_command, stdin_payload_or_None)``. Password is only sent via stdin.
    """
    method = (become_method or "").strip().lower()
    if not method:
        return command, None
    if method not in _BECOME_METHODS:
        raise ValueError(f"Unsupported become_method: {become_method}")

    target = (become_username or "root").strip() or "root"
    q_target = shlex.quote(target)
    q_cmd = shlex.quote(command)
    has_password = bool(become_password)

    if method == "sudo":
        if has_password:
            return f"sudo -S -p '' -u {q_target} -- /bin/sh -c {q_cmd}", f"{become_password}\n"
        return f"sudo -n -u {q_target} -- /bin/sh -c {q_cmd}", None
    if method == "dzdo":
        if has_password:
            return f"dzdo -S -p '' -u {q_target} -- /bin/sh -c {q_cmd}", f"{become_password}\n"
        return f"dzdo -n -u {q_target} -- /bin/sh -c {q_cmd}", None
    if method == "doas":
        if has_password:
            # doas reads password from tty; -n is non-interactive. With password, use -S if present.
            return f"doas -u {q_target} /bin/sh -c {q_cmd}", f"{become_password}\n"
        return f"doas -n -u {q_target} /bin/sh -c {q_cmd}", None
    # su
    if has_password:
        return f"su - {q_target} -c {q_cmd}", f"{become_password}\n"
    return f"su - {q_target} -c {q_cmd}", None


def _ssh_connect_kwargs(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    known_hosts_entry: str | None = None,
    key_passphrase: str | None = None,
) -> dict:
    return build_ssh_connect_kwargs(
        host=hostname,
        port=port,
        username=username,
        password=password,
        private_key=private_key,
        settings=_settings,
        known_hosts_entry=known_hosts_entry,
        key_passphrase=key_passphrase,
    )


async def _watch_cancel(
    conn: asyncssh.SSHClientConnection,
    cancel_event: threading.Event | None,
    process_box: dict | None = None,
) -> None:
    if cancel_event is None:
        return
    while not cancel_event.is_set():
        await asyncio.sleep(0.25)
    process = (process_box or {}).get("process")
    if process is not None:
        try:
            process.terminate()
        except Exception:
            pass
    try:
        conn.close()
    except Exception:
        pass


class _LiveLog:
    """Coalesce remote lines so a chatty script does not publish on every read."""

    def __init__(self) -> None:
        self._buf: list[str] = []
        self._last = 0.0
        self._task: asyncio.Task | None = None

    def push(self, line: str) -> None:
        text = line.rstrip("\r")
        if not text.strip():
            return
        self._buf.append(text[:2000])
        if self._task is None or self._task.done():
            delay = max(0.0, _LIVE_LOG_INTERVAL - (asyncio.get_running_loop().time() - self._last))
            self._task = asyncio.create_task(self._later(delay))

    async def _later(self, delay: float) -> None:
        if delay:
            await asyncio.sleep(delay)
        self._flush()

    def _flush(self) -> None:
        if not self._buf:
            return
        text = "\n".join(self._buf)[:4000]
        self._buf.clear()
        self._last = asyncio.get_running_loop().time()
        emit = _ssh_live_log.get()
        if emit is None:
            return
        try:
            emit(text)
        except Exception:
            pass

    async def aclose(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._flush()


async def _pump_stream(reader, parts: list[str], live: _LiveLog) -> None:
    buf = ""
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            break
        parts.append(chunk)
        buf += chunk
        if "\n" not in buf:
            continue
        lines = buf.split("\n")
        buf = lines.pop()
        for line in lines:
            live.push(line)
    if buf:
        live.push(buf)


async def _stream_remote_command(
    conn: asyncssh.SSHClientConnection,
    command: str,
    *,
    timeout: int,
    stdin_data: str | None,
    process_box: dict,
    encoding: str = "utf-8",
) -> SimpleNamespace:
    # The shell that sshd starts owns the group, so SIGTERM kills children too.
    process_kwargs = {"encoding": encoding, "errors": "replace"}
    if stdin_data is not None:
        process_kwargs["input"] = stdin_data
    process = await conn.create_process(
        f"trap 'kill 0' TERM INT; {command}",
        **process_kwargs,
    )
    process_box["process"] = process
    if stdin_data is None:
        try:
            process.stdin.write_eof()
        except Exception:
            pass
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    live = _LiveLog()
    try:
        await asyncio.wait_for(
            asyncio.gather(
                _pump_stream(process.stdout, stdout_parts, live),
                _pump_stream(process.stderr, stderr_parts, live),
            ),
            timeout,
        )
    except TimeoutError:
        try:
            process.terminate()
        except Exception:
            pass
        raise
    finally:
        await live.aclose()
    await process.wait()
    code = process.exit_status
    if code is None:
        code = process.returncode if process.returncode is not None else -1
    return SimpleNamespace(
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
        exit_status=code,
    )


async def _run_script_async(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    script_content: str,
    remote_path: str,
    timeout: int = 900,
    encoding: str = "utf-8",
    known_hosts_entry: str | None = None,
    cancel_event: threading.Event | None = None,
    key_passphrase: str | None = None,
    extra_env: dict[str, str] | None = None,
    become_method: str | None = None,
    become_username: str | None = None,
    become_password: str | None = None,
) -> str:
    raise_if_cancelled()
    connect_kwargs = _ssh_connect_kwargs(
        hostname, port, username, password, private_key, known_hosts_entry=known_hosts_entry,
        key_passphrase=key_passphrase,
    )
    remote_env = unique_remote_script_path("env", ".env") if extra_env else None
    env_prefix = shell_source_env_prefix(remote_env) if remote_env else ""
    cleanup = f"{remote_path} {remote_env}" if remote_env else remote_path
    inner_cmd = (
        f"trap 'rm -f {cleanup}' EXIT; "
        f"{env_prefix}"
        f"chmod +x {remote_path} && bash {remote_path}; EXIT_CODE=$?; exit $EXIT_CODE"
    )
    remote_cmd, stdin_data = wrap_command_with_become(
        inner_cmd,
        become_method=become_method,
        become_username=become_username,
        become_password=become_password,
    )

    cache_key = (
        id(_get_event_loop()), hostname, port, username, password,
        private_key, key_passphrase,
    )
    async with _reusable_host_connection(cache_key, connect_kwargs) as conn:
        process_box: dict = {}
        watcher = asyncio.create_task(_watch_cancel(conn, cancel_event, process_box))
        try:
            raise_if_cancelled()
            async with conn.start_sftp_client() as sftp:
                async with sftp.open(remote_path, "w") as remote_file:
                    await remote_file.write(script_content)
                if remote_env and extra_env:
                    await _sftp_write_env_file(sftp, remote_env, extra_env)

            raise_if_cancelled()
            result = await _stream_remote_command(
                conn,
                remote_cmd,
                timeout=timeout,
                stdin_data=stdin_data,
                process_box=process_box,
                encoding=encoding,
            )
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("Job run cancelled")
            raise_if_cancelled()
            return _checked_output(result, operation="Remote script")
        except (asyncio.CancelledError, asyncssh.ConnectionLost, asyncssh.DisconnectError) as exc:
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("Job run cancelled") from exc
            raise
            _host_connections.pop(cache_key, None)
        finally:
            watcher.cancel()
            try:
                await watcher
            except asyncio.CancelledError:
                pass


def run_script_over_ssh(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    script_path: Path,
    timeout: int = 900,
    known_hosts_entry: str | None = None,
    cancel_event: threading.Event | None = None,
    key_passphrase: str | None = None,
    extra_env: dict[str, str] | None = None,
    become_method: str | None = None,
    become_username: str | None = None,
    become_password: str | None = None,
    encoding: str = "utf-8",
) -> str:
    if not script_path.exists():
        raise FileNotFoundError(f"Script not found: {script_path}")

    cancel_event = cancel_event if cancel_event is not None else get_cancel_event()
    raise_if_cancelled()

    script_content = script_path.read_text(encoding=encoding, errors="replace")
    remote_path = unique_remote_script_path(script_path.stem, suffix=".sh")

    span_attrs = {
        "secaudit.executor": "ssh",
        "secaudit.script": script_path.name,
        "net.peer.name": hostname,
        "net.peer.port": port,
        "enduser.id": username,
    }
    with start_span(f"executor.ssh {script_path.name}", attributes=span_attrs, kind="client"):
        return _run_async(
            _run_script_async(
                hostname=hostname,
                port=port,
                username=username,
                password=password,
                private_key=private_key,
                script_content=script_content,
                remote_path=remote_path,
                encoding=encoding,
                timeout=timeout,
                known_hosts_entry=known_hosts_entry,
                cancel_event=cancel_event,
                key_passphrase=key_passphrase,
                extra_env=extra_env,
                become_method=become_method,
                become_username=become_username,
                become_password=become_password,
            )
        )


def _package_tree_fingerprint(package_dir: Path) -> str:
    """Cheap tree fingerprint (relative path / mtime_ns / size) for archive cache keys."""
    parts: list[str] = []
    for path in sorted(package_dir.rglob("*")):
        if not path.is_file():
            continue
        try:
            st = path.stat()
        except OSError:
            continue
        rel = path.relative_to(package_dir).as_posix()
        parts.append(f"{rel}:{st.st_mtime_ns}:{st.st_size}")
    return "|".join(parts)


def _build_package_archive(package_dir: Path) -> Path:
    from secaudit_core.package_paths import (
        SHELL_SCRIPT_SUFFIXES,
        normalize_shell_script_bytes,
    )

    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
    temp_file.close()
    archive_path = Path(temp_file.name)
    with tarfile.open(archive_path, "w:gz") as archive:
        for path in sorted(package_dir.rglob("*")):
            if not path.is_file():
                continue
            arcname = path.relative_to(package_dir).as_posix()
            if path.suffix.lower() in SHELL_SCRIPT_SUFFIXES:
                data = normalize_shell_script_bytes(path.read_bytes())
                info = tarfile.TarInfo(name=arcname)
                info.size = len(data)
                info.mtime = path.stat().st_mtime
                info.mode = path.stat().st_mode & 0o777
                archive.addfile(info, fileobj=BytesIO(data))
            else:
                archive.add(path, arcname=arcname)
    return archive_path


def _get_cached_package_archive(package_dir: Path) -> Path:
    """Build package .tar.gz once per (dir, tree fingerprint); reuse across host threads."""
    resolved = package_dir.resolve()
    key = (str(resolved), _package_tree_fingerprint(resolved))
    with _package_archive_lock:
        cached = _package_archive_cache.get(key)
        if cached is not None and cached.is_file():
            return cached
        archive_path = _build_package_archive(resolved)
        _package_archive_cache[key] = archive_path
        # Drop stale fingerprints for the same package dir.
        for old_key in [k for k in _package_archive_cache if k[0] == key[0] and k != key]:
            old_path = _package_archive_cache.pop(old_key, None)
            if old_path is not None and old_path != archive_path:
                old_path.unlink(missing_ok=True)
        return archive_path


async def _run_package_script_async(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    package_dir: Path,
    script_file: str,
    timeout: int = 1800,
    known_hosts_entry: str | None = None,
    cancel_event: threading.Event | None = None,
    key_passphrase: str | None = None,
    extra_env: dict[str, str] | None = None,
    become_method: str | None = None,
    become_username: str | None = None,
    become_password: str | None = None,
    script_content_override: str | None = None,
    encoding: str = "utf-8",
) -> str:
    raise_if_cancelled()
    resolved_script = resolve_script_under_package(package_dir, script_file)
    script_path = resolved_script.relative_to(package_dir.resolve()).as_posix()
    archive_path = _get_cached_package_archive(package_dir)
    remote_archive = f"/tmp/secaudit_pkg_{uuid.uuid4().hex}.tar.gz"
    remote_dir = f"/tmp/secaudit_pkg_{uuid.uuid4().hex}"
    remote_override = f"/tmp/secaudit_script_{uuid.uuid4().hex}"
    remote_env = unique_remote_script_path("env", ".env") if extra_env else None
    q_remote_dir = shlex.quote(remote_dir)
    q_remote_archive = shlex.quote(remote_archive)
    q_script_path = shlex.quote(script_path)
    q_bash_script = shlex.quote(f"./{script_path}")
    q_remote_override = shlex.quote(remote_override)
    env_prefix = shell_source_env_prefix(remote_env) if remote_env else ""
    trap_targets = f"{q_remote_dir} {q_remote_archive} {q_remote_override}"
    if remote_env:
        trap_targets = f"{trap_targets} {shlex.quote(remote_env)}"
    override_step = ""
    if script_content_override is not None:
        override_step = (
            f"cp {q_remote_override} {q_remote_dir}/{q_script_path} && "
            f"rm -f {q_remote_override} && "
        )
    inner_cmd = (
        f"trap 'rm -rf {trap_targets}' EXIT; "
        f"mkdir -p {q_remote_dir} && "
        f"tar -xzf {q_remote_archive} -C {q_remote_dir} && "
        f"{override_step}"
        f"chmod +x {q_remote_dir}/{q_script_path} && "
        f"cd {q_remote_dir} && {env_prefix}bash {q_bash_script}; "
        f"EXIT_CODE=$?; exit $EXIT_CODE"
    )
    remote_cmd, stdin_data = wrap_command_with_become(
        inner_cmd,
        become_method=become_method,
        become_username=become_username,
        become_password=become_password,
    )

    connect_kwargs = _ssh_connect_kwargs(
        hostname, port, username, password, private_key, known_hosts_entry=known_hosts_entry,
        key_passphrase=key_passphrase,
    )

    cache_key = (
        id(_get_event_loop()), hostname, port, username, password,
        private_key, key_passphrase,
    )
    async with _reusable_host_connection(cache_key, connect_kwargs) as conn:
        process_box: dict = {}
        watcher = asyncio.create_task(_watch_cancel(conn, cancel_event, process_box))
        try:
            raise_if_cancelled()
            override_local: Path | None = None
            try:
                async with conn.start_sftp_client() as sftp:
                    await sftp.put(str(archive_path), remote_archive)
                    if script_content_override is not None:
                        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sh")
                        tmp.write(script_content_override.encode("utf-8"))
                        tmp.close()
                        override_local = Path(tmp.name)
                        await sftp.put(str(override_local), remote_override)
                    if remote_env and extra_env:
                        await _sftp_write_env_file(sftp, remote_env, extra_env)
            finally:
                if override_local is not None:
                    override_local.unlink(missing_ok=True)

            raise_if_cancelled()
            result = await _stream_remote_command(
                conn,
                remote_cmd,
                timeout=timeout,
                stdin_data=stdin_data,
                process_box=process_box,
                encoding=encoding,
            )
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("Job run cancelled")
            raise_if_cancelled()
            return _checked_output(result, operation="Remediation script")
        except (asyncio.CancelledError, asyncssh.ConnectionLost, asyncssh.DisconnectError) as exc:
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("Job run cancelled") from exc
            raise
            _host_connections.pop(cache_key, None)
        finally:
            watcher.cancel()
            try:
                await watcher
            except asyncio.CancelledError:
                pass


def run_package_script_over_ssh(
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    package_dir: Path,
    script_file: str,
    timeout: int = 1800,
    encoding: str = "utf-8",
    known_hosts_entry: str | None = None,
    cancel_event: threading.Event | None = None,
    key_passphrase: str | None = None,
    extra_env: dict[str, str] | None = None,
    become_method: str | None = None,
    become_username: str | None = None,
    become_password: str | None = None,
    script_content_override: str | None = None,
) -> str:
    if not package_dir.is_dir():
        raise FileNotFoundError(f"Package directory not found: {package_dir}")

    cancel_event = cancel_event if cancel_event is not None else get_cancel_event()
    raise_if_cancelled()

    span_attrs = {
        "secaudit.executor": "ssh.package",
        "secaudit.package": package_dir.name,
        "secaudit.script": script_file,
        "net.peer.name": hostname,
        "net.peer.port": port,
        "enduser.id": username,
    }
    with start_span(
        f"executor.ssh.package {script_file}", attributes=span_attrs, kind="client"
    ):
        return _run_async(
            _run_package_script_async(
                hostname=hostname,
                port=port,
                username=username,
                password=password,
                private_key=private_key,
                package_dir=package_dir,
                script_file=script_file,
                timeout=timeout,
                known_hosts_entry=known_hosts_entry,
                cancel_event=cancel_event,
                key_passphrase=key_passphrase,
                extra_env=extra_env,
                become_method=become_method,
                become_username=become_username,
                become_password=become_password,
                script_content_override=script_content_override,
                encoding=encoding,
            )
        )
