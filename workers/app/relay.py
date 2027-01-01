"""Execution-zone relay worker (R&D §3.3.1).

Runs THE SAME worker codebase inside the network segment. No PostgreSQL, no
Redis: the process periodically opens an OUTBOUND HTTPS (mTLS) connection to
the API, pulls one pending zone run, executes it with the same executors as
the central worker (SSH, WinRM, OpenSCAP, Ansible), and pushes JSONL results
back through ``/relay/results``.

Configuration (environment):
- SECAUDIT_RELAY_API_URL     e.g. https://secaudit.example.com (required)
- SECAUDIT_RELAY_ZONE        zone label to serve (required)
- SECAUDIT_RELAY_TOKEN       per-agent token issued at enrollment (required)
- SECAUDIT_RELAY_SIGNING_KEY per-agent HMAC key issued at enrollment (required)
- SECAUDIT_RELAY_CA_BUNDLE   CA chain that signed the API certificate
- SECAUDIT_RELAY_CLIENT_CERT / SECAUDIT_RELAY_CLIENT_KEY
                             client certificate for mTLS
- SECAUDIT_RELAY_POLL_SECONDS  pull cadence (default 5)
- SECAUDIT_RELAY_CONCURRENT_HOSTS  per-run host parallelism (default 4)

WinRM hosts need port 5986/5985 reachable FROM this machine inside the segment.
OpenSCAP runs `oscap` on the target host; the worker-side fallback needs the
`openscap` package installed here. Ansible playbooks need `ansible-playbook`
(and `sshpass` for password auth) installed here.

Run it with: ``python -m app.relay`` (same image as the central worker).
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import ssl
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from secaudit_core.enums import ExecutionType
from secaudit_core.interpreter import apply_interpreter_rules
from secaudit_core.relay_crypto import sign_relay_body, unwrap_relay_host_secrets
from secaudit_core.service_credentials import shell_source_env_prefix
from secaudit_core.ssh_connect import build_ssh_connect_kwargs

logger = logging.getLogger("secaudit.relay")


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


API_URL = _env("SECAUDIT_RELAY_API_URL").rstrip("/")
ZONE = _env("SECAUDIT_RELAY_ZONE")
TOKEN = _env("SECAUDIT_RELAY_TOKEN")
SIGNING_KEY = _env("SECAUDIT_RELAY_SIGNING_KEY")
POLL_SECONDS = float(_env("SECAUDIT_RELAY_POLL_SECONDS", "5") or 5)
CONCURRENT_HOSTS = max(1, int(_env("SECAUDIT_RELAY_CONCURRENT_HOSTS", "4") or 4))

RAW_OUTPUT_LIMIT = 16000


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=_env("SECAUDIT_RELAY_CA_BUNDLE") or None)
    client_cert = _env("SECAUDIT_RELAY_CLIENT_CERT")
    client_key = _env("SECAUDIT_RELAY_CLIENT_KEY")
    if client_cert:
        context.load_cert_chain(client_cert, client_key or None)
    return context


def _api_request(path: str, payload: dict | None) -> dict | None:
    body = json.dumps(payload or {}).encode("utf-8")
    request = urllib.request.Request(
        f"{API_URL}/api/v1/relay/{path}",
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Relay-Token": TOKEN,
            "X-Relay-Signature": sign_relay_body(SIGNING_KEY, body),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, context=_tls_context(), timeout=120) as response:
            body = response.read()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        if exc.code in (409,):
            # Another relay of the same zone claimed the run — normal race.
            logger.info("Relay race on %s: %s", path, detail)
            return None
        logger.error("API %s failed: %s %s", path, exc.code, detail)
        raise


def _script_env(env: dict[str, str] | None, check_mode: bool) -> dict[str, str]:
    script_env = dict(env or {})
    if check_mode:
        script_env["SECAUDIT_CHECK_MODE"] = "1"
    return script_env


async def _run_host_ssh(
    host: dict,
    scripts: list[dict],
    interpreter_rules: dict[str, list[dict]],
    package_dir: Path,
    env: dict[str, str] | None,
    check_mode: bool,
) -> tuple[list[dict], str | None]:
    """Run SSH audit scripts on one Linux/UNIX host; returns (results, error)."""
    import asyncssh
    from app.executors.ssh import _sftp_write_env_file

    results: list[dict] = []
    if not host.get("secret"):
        return results, f"{host['name']}: no credential assigned"
    known_hosts_entry = (host.get("ssh_known_hosts_entry") or "").strip()
    if not known_hosts_entry:
        return results, f"{host['name']}: SSH host key is not pinned"

    try:
        connect_kwargs = build_ssh_connect_kwargs(
            host=host["hostname"],
            port=int(host.get("port") or 22),
            username=host.get("username") or "root",
            password=None if host.get("credential_type") == "ssh_key" else host["secret"],
            private_key=host["secret"] if host.get("credential_type") == "ssh_key" else None,
            known_hosts_entry=known_hosts_entry,
            key_passphrase=host.get("key_passphrase"),
        )
        async with asyncssh.connect(**connect_kwargs) as connection:
            script_env = _script_env(env, check_mode)
            for script in scripts:
                if script["execution_type"] != ExecutionType.SSH.value:
                    continue
                script_path = package_dir / script["script_file"]
                if not script_path.is_file():
                    results.append(
                        {
                            "host_id": host["id"],
                            "rule_tech_name": "EXEC_ERROR",
                            "status": "error",
                            "message": f"Script file missing in package: {script['script_file']}",
                        }
                    )
                    continue
                remote_script = f"/tmp/.secaudit_relay_{host['id']}_{script_path.name}"
                remote_env = f"/tmp/.secaudit_relay_{host['id']}_env"
                async with connection.async_sftp() as sftp:
                    await sftp.put(str(script_path), remote_script)
                    await _sftp_write_env_file(sftp, remote_env, script_env)
                command = (
                    f"{shell_source_env_prefix(remote_env)}"
                    f"bash '{remote_script}' 2>&1; rm -f '{remote_script}' '{remote_env}'"
                )
                output = await connection.run(command, check=False)
                text = output.stdout or ""
                results.extend(
                    _parse_script_results(text, host["id"], interpreter_rules.get(script["script_file"], []))
                )
        return results, None
    except Exception as exc:  # noqa: BLE001 — one host failing must not sink the run
        return results, f"{host['name']}: {exc}"



def _status_value(status: object) -> str:
    """CheckStatus enum members become their plain value ('pass', 'fail', ...)."""
    return str(getattr(status, "value", status)).lower()


def _parse_script_results(
    text: str, host_id: int, rules: list[dict]
) -> list[dict]:
    parsed = apply_interpreter_rules(text, rules)
    if not parsed:
        return [
            {
                "host_id": host_id,
                "rule_tech_name": "PARSE_ERROR",
                "status": "error",
                "message": "No check results parsed from script output",
                "raw_output": text[:RAW_OUTPUT_LIMIT],
            }
        ]
    return [
        {
            "host_id": host_id,
            "rule_tech_name": str(item["tech_name"]),
            "status": _status_value(item["status"]),
            "message": item.get("message"),
            "raw_output": text[:RAW_OUTPUT_LIMIT],
        }
        for item in parsed
    ]


async def _run_host_winrm(
    host: dict,
    scripts: list[dict],
    interpreter_rules: dict[str, list[dict]],
    package_dir: Path,
    env: dict[str, str] | None,
    check_mode: bool,
    transport: dict,
) -> tuple[list[dict], str | None]:
    """Run PowerShell audit scripts on one Windows host over WinRM."""
    from app.executors.winrm_exec import run_script_over_winrm

    results: list[dict] = []
    if host.get("credential_type") != "winrm":
        return results, f"{host['name']}: WinRM host needs a 'winrm' credential"
    script_env = _script_env(env, check_mode)
    validation = transport.get("winrm_cert_validation")
    try:
        for script in scripts:
            if script["execution_type"] != ExecutionType.WINRM.value:
                continue
            script_path = package_dir / script["script_file"]
            if not script_path.is_file():
                results.append(
                    {
                        "host_id": host["id"],
                        "rule_tech_name": "EXEC_ERROR",
                        "status": "error",
                        "message": f"Script file missing in package: {script['script_file']}",
                    }
                )
                continue
            output = await asyncio.to_thread(
                run_script_over_winrm,
                host["hostname"],
                int(host.get("port") or 5986),
                host.get("username") or "",
                host["secret"],
                script_path,
                extra_env=script_env,
                server_cert_validation=str(validation) if validation else None,
                winrm_auth=host.get("winrm_auth"),
            )
            results.extend(
                _parse_script_results(output, host["id"], interpreter_rules.get(script["script_file"], []))
            )
        return results, None
    except Exception as exc:  # noqa: BLE001
        return results, f"{host['name']}: {exc}"


async def _run_host_scap(
    host: dict,
    scap: dict,
    package_dir: Path,
) -> tuple[list[dict], str | None]:
    """Evaluate OpenSCAP content on one host (oscap runs on the target)."""
    from secaudit_core.oscap import merge_scap_and_script_results
    from app.executors.oscap_exec import run_oval_eval_over_ssh, run_oscap_eval_over_ssh

    results: list[dict] = []
    if not host.get("secret"):
        return results, f"{host['name']}: no credential assigned"
    benchmark_path = package_dir / scap["benchmark_file"]
    content_files = [
        package_dir / name for name in scap.get("content_files", []) if (package_dir / name).is_file()
    ]
    become_password = host.get("become_password")
    try:
        if scap["mode"] == "oval":
            # Blocking executors (their own event loop / subprocess) run off the loop.
            outcomes, _raw = await asyncio.to_thread(
                lambda: run_oval_eval_over_ssh(
                    hostname=host["hostname"],
                    port=int(host.get("port") or 22),
                    username=host.get("username") or "root",
                    password=host["secret"],
                    private_key=host["secret"] if host.get("credential_type") == "ssh_key" else None,
                    oval_path=benchmark_path,
                    key_passphrase=host.get("key_passphrase"),
                    known_hosts_entry=host.get("ssh_known_hosts_entry"),
                    rule_ids=None,
                    become_method=host.get("become_method"),
                    become_username=host.get("become_username"),
                    become_password=become_password,
                )
            )
        else:
            outcomes, _raw = await asyncio.to_thread(
                lambda: run_oscap_eval_over_ssh(
                    hostname=host["hostname"],
                    port=int(host.get("port") or 22),
                    username=host.get("username") or "root",
                    password=host["secret"] if host.get("credential_type") == "ssh_password" else None,
                    private_key=host["secret"] if host.get("credential_type") == "ssh_key" else None,
                    benchmark_path=benchmark_path,
                    content_files=content_files,
                    profile_id=scap.get("scap_profile_id"),
                    key_passphrase=host.get("key_passphrase"),
                    known_hosts_entry=host.get("ssh_known_hosts_entry"),
                    become_method=host.get("become_method"),
                    become_username=host.get("become_username"),
                    become_password=become_password,
                )
            )
        merged = merge_scap_and_script_results(
            db_rules=scap.get("rules_payload", []),
            scap_outcomes=outcomes,
            script_results=[],
            result_kind=scap["mode"],
        )
        for item in merged:
            results.append(
                {
                    "host_id": host["id"],
                    "rule_tech_name": str(item["tech_name"]),
                    "status": _status_value(item["status"]),
                    "message": item.get("message"),
                }
            )
        return results, None
    except Exception as exc:  # noqa: BLE001
        return results, f"{host['name']}: {exc}"


async def _run_host_ansible(
    host: dict,
    playbook: dict,
    package_dir: Path | None,
    env: dict[str, str] | None,
    check_mode: bool,
) -> tuple[list[dict], str | None]:
    """Run the playbook against one host via the central ansible executor."""
    from secaudit_core.playbook_compliance import parse_playbook_compliance_checks
    from app.executors.ansible_exec import run_playbook

    results: list[dict] = []
    if not host.get("secret"):
        return results, f"{host['name']}: no credential assigned"

    credentials: dict[str, str] = {}
    key_path: Path | None = None
    if host.get("username"):
        credentials["username"] = host["username"]
    if host.get("credential_type") == "ssh_key":
        key_path = package_dir.parent / f".relay_key_{host['id']}" if package_dir else None
        if key_path is None:
            key_path = Path(tempfile.mkstemp(prefix="relay-key-")[1])
        key_path.write_text(host["secret"], encoding="utf-8")
        key_path.chmod(0o600)
        credentials["private_key"] = str(key_path)
        if host.get("key_passphrase"):
            credentials["key_passphrase"] = host["key_passphrase"]
    else:
        credentials["password"] = host["secret"]
    if not host.get("skip_become") and host.get("become_method"):
        credentials["become_method"] = host["become_method"]
        credentials["become_username"] = host.get("become_username") or "root"
        if host.get("become_password"):
            credentials["become_password"] = host["become_password"]

    inventory = [
        {
            "name": host["name"],
            "hostname": host["hostname"],
            "port": int(host.get("port") or 22),
            "ansible_vars": {},
            "ssh_known_hosts_entry": host.get("ssh_known_hosts_entry"),
        }
    ]
    try:
        output = await asyncio.to_thread(
            lambda: run_playbook(
                playbook["content"],
                inventory,
                extravars=env,
                credentials=credentials,
                connection_mode="auto",
                sidecar_files=dict(playbook.get("sidecars") or {}),
                check_mode=check_mode,
            )
        )
        checks = parse_playbook_compliance_checks(output)
        for item in checks:
            results.append(
                {
                    "host_id": host["id"],
                    "rule_tech_name": str(item["tech_name"]),
                    "status": _status_value(item["status"]),
                    "message": item.get("message"),
                }
            )
        failed = sum(1 for item in checks if item["status"] in ("fail", "error"))
        results.append(
            {
                "host_id": host["id"],
                "rule_tech_name": "PLAYBOOK_OK" if not failed else "PLAYBOOK_ERROR",
                "status": "pass" if not failed else "fail",
                "message": f"{len(checks) - failed} passed · {failed} failed",
            }
        )
        return results, None
    except Exception as exc:  # noqa: BLE001
        return results, f"{host['name']}: {exc}"
    finally:
        if key_path is not None:
            key_path.unlink(missing_ok=True)


async def execute_job(payload: dict) -> None:
    run_id = payload["run_id"]
    package_b64 = payload.get("package_zip_b64")
    playbook = payload.get("playbook")
    scap = payload.get("scap")
    scripts = payload.get("scripts") or []

    if playbook is None and scap is None and (not package_b64 or not scripts):
        await _api_request(
            "results",
            {
                "run_id": run_id,
                "zone": payload["zone"],
                "finished": True,
                "error": "Payload contained no package, playbook or SCAP content",
            },
        )
        return

    with tempfile.TemporaryDirectory(prefix="secaudit-relay-") as workdir:
        package_dir: Path | None = None
        if package_b64:
            package_dir = Path(workdir) / "package"
            package_dir.mkdir()
            zipfile_extract(base64.b64decode(package_b64), package_dir)

        raw_hosts = payload.get("hosts") or []
        hosts = (
            [unwrap_relay_host_secrets(SIGNING_KEY, host) for host in raw_hosts]
            if SIGNING_KEY
            else raw_hosts
        )
        semaphore = asyncio.Semaphore(CONCURRENT_HOSTS)
        results: list[dict] = []
        host_errors: list[dict] = []

        async def run_one(host_id: int, factory) -> None:
            async with semaphore:
                host_results, error = await factory()
                results.extend(host_results)
                if error:
                    host_errors.append({"host_id": host_id, "message": error[:2000]})

        if playbook is not None:
            if not playbook.get("sidecars") and package_dir is not None:
                # Script-module files referenced by the playbook come from the package.
                from app.executors.ansible_exec import load_playbook_sidecar_files

                playbook = dict(playbook)
                playbook["sidecars"] = load_playbook_sidecar_files(
                    playbook["content"], package_dir
                )
            tasks = [
                run_one(
                    host["id"],
                    lambda host=host: _run_host_ansible(
                        host,
                        playbook,
                        package_dir,
                        payload.get("env"),
                        bool(payload.get("check_mode")),
                    ),
                )
                for host in hosts
            ]
        elif scap is not None:
            tasks = [
                run_one(host["id"], lambda host=host: _run_host_scap(host, scap, package_dir))
                for host in hosts
            ]
        else:

            def branch_for(host: dict):
                os_type = (host.get("os_type") or "").lower()
                if os_type == "windows":
                    return lambda: _run_host_winrm(
                        host,
                        scripts,
                        payload.get("interpreter_rules") or {},
                        package_dir,
                        payload.get("env"),
                        bool(payload.get("check_mode")),
                        payload.get("transport") or {},
                    )
                return lambda: _run_host_ssh(
                    host,
                    scripts,
                    payload.get("interpreter_rules") or {},
                    package_dir,
                    payload.get("env"),
                    bool(payload.get("check_mode")),
                )

            tasks = [run_one(host["id"], branch_for(host)) for host in hosts]

        await asyncio.gather(*tasks)

        await _api_request(
            "results",
            {
                "run_id": run_id,
                "zone": payload["zone"],
                "results": results,
                "host_errors": host_errors,
                "finished": True,
            },
        )


def zipfile_extract(data: bytes, target: Path) -> None:
    import zipfile

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for member in archive.namelist():
            destination = (target / member).resolve()
            if not destination.is_relative_to(target.resolve()):
                # Zip-slip guard: relay unpacks only inside its own workdir.
                continue
            if member.endswith("/"):
                destination.mkdir(parents=True, exist_ok=True)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive.read(member))


def _ready() -> bool:
    missing = [name for name, value in (
        ("SECAUDIT_RELAY_API_URL", API_URL),
        ("SECAUDIT_RELAY_ZONE", ZONE),
        ("SECAUDIT_RELAY_TOKEN", TOKEN),
        ("SECAUDIT_RELAY_SIGNING_KEY", SIGNING_KEY),
    ) if not value]
    if missing:
        logger.error("Relay is not configured; set %s", ", ".join(missing))
        return False
    return True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if not _ready():
        raise SystemExit(1)
    logger.info("Relay for zone '%s' polling %s every %ss", ZONE, API_URL, POLL_SECONDS)
    while True:
        try:
            payload = _api_request("pull", {"zone": ZONE})
            if payload:
                logger.info("Pulled run #%s (%s hosts)", payload["run_id"], len(payload.get("hosts") or []))
                started = time.monotonic()
                asyncio.run(execute_job(payload))
                logger.info("Run #%s finished in %.1fs", payload["run_id"], time.monotonic() - started)
        except Exception as exc:  # noqa: BLE001 — the pull loop must survive anything
            logger.error("Relay loop error: %s", exc)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
