"""Remote network device CLI access via Netmiko (fallback: Paramiko)."""

from __future__ import annotations

import logging
import tempfile
from dataclasses import dataclass
from pathlib import Path

from secaudit_core.enums import NetworkVendor
from secaudit_core.network_vendor_registry import vendor_profile

logger = logging.getLogger(__name__)


@dataclass
class NetworkCommandResult:
    command: str
    output: str
    ok: bool
    error: str | None = None


def run_network_commands(
    *,
    hostname: str,
    port: int,
    username: str,
    password: str | None = None,
    vendor: NetworkVendor,
    commands: list[str],
    enable_password: str | None = None,
    private_key: str | None = None,
    key_passphrase: str | None = None,
    known_hosts_entry: str | None = None,
    timeout: int = 30,
) -> list[NetworkCommandResult]:
    profile = vendor_profile(vendor)
    try:
        from app.probe_transport import open_netmiko
    except ImportError as exc:
        raise RuntimeError("netmiko is required for remote network checks") from exc

    connect_params: dict = {
        "device_type": profile.netmiko_device_type,
        "host": hostname,
        "port": port,
        "username": username,
        "timeout": timeout,
        "conn_timeout": timeout,
    }
    if password:
        connect_params["password"] = password
    if enable_password and profile.uses_enable:
        connect_params["secret"] = enable_password

    key_path: Path | None = None
    known_hosts_path: Path | None = None
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if private_key or known_hosts_entry:
            tmp_dir = tempfile.TemporaryDirectory(prefix="secaudit-netmiko-")
            base = Path(tmp_dir.name)
            if private_key:
                key_path = base / "id_key"
                text = private_key if private_key.endswith("\n") else private_key + "\n"
                key_path.write_text(text, encoding="utf-8")
                key_path.chmod(0o600)
                connect_params["use_keys"] = True
                connect_params["key_file"] = str(key_path)
                if key_passphrase:
                    connect_params["passphrase"] = key_passphrase
                if not password:
                    connect_params.pop("password", None)
            if known_hosts_entry:
                known_hosts_path = base / "known_hosts"
                known_hosts_path.write_text(
                    known_hosts_entry if known_hosts_entry.endswith("\n") else known_hosts_entry + "\n",
                    encoding="utf-8",
                )
                known_hosts_path.chmod(0o600)
                connect_params["ssh_config_file"] = None
                connect_params["system_hostkeys"] = False
                connect_params["alt_host_keys"] = True
                connect_params["alt_key_file"] = str(known_hosts_path)

        results: list[NetworkCommandResult] = []
        try:
            connection_cm = open_netmiko(**connect_params)
        except ImportError as exc:
            raise RuntimeError("netmiko is required for remote network checks") from exc
        with connection_cm as connection:
            if enable_password and profile.uses_enable:
                connection.enable()
            for command in commands:
                try:
                    output = connection.send_command(command, read_timeout=timeout)
                    results.append(NetworkCommandResult(command=command, output=output, ok=True))
                except Exception as exc:
                    logger.warning("Network command failed on %s: %s", hostname, exc)
                    results.append(
                        NetworkCommandResult(
                            command=command,
                            output="",
                            ok=False,
                            error=str(exc),
                        )
                    )
        return results
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def fetch_running_config(
    *,
    hostname: str,
    port: int,
    username: str,
    password: str | None = None,
    vendor: NetworkVendor,
    enable_password: str | None = None,
    private_key: str | None = None,
    key_passphrase: str | None = None,
    known_hosts_entry: str | None = None,
    transport: str | None = None,
) -> str:
    from secaudit_core.transports import normalize_network_transport

    method = normalize_network_transport(transport)
    if method != "cli":
        return _fetch_config_via_api(
            hostname=hostname,
            port=port,
            username=username,
            password=password,
            private_key=private_key,
            key_passphrase=key_passphrase,
            known_hosts_entry=known_hosts_entry,
            transport=method,
        )
    commands = list(vendor_profile(vendor).show_config_commands)
    results = run_network_commands(
        hostname=hostname,
        port=port,
        username=username,
        password=password,
        vendor=vendor,
        enable_password=enable_password,
        private_key=private_key,
        key_passphrase=key_passphrase,
        known_hosts_entry=known_hosts_entry,
        commands=commands,
    )
    if not results or not results[0].ok:
        raise RuntimeError(results[0].error if results else "No command output")
    return results[0].output


def _fetch_config_via_api(
    *,
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    key_passphrase: str | None,
    known_hosts_entry: str | None,
    transport: str,
) -> str:
    if transport == "netconf":
        return _fetch_netconf(
            hostname=hostname,
            port=port if port not in (22, 0) else 830,
            username=username,
            password=password,
            private_key=private_key,
            key_passphrase=key_passphrase,
            known_hosts_entry=known_hosts_entry,
        )
    return _fetch_http_config(
        hostname=hostname,
        port=port if port not in (22, 0) else 443,
        username=username,
        password=password or "",
        transport=transport,
    )


def _fetch_http_config(*, hostname: str, port: int, username: str, password: str, transport: str) -> str:
    import httpx

    path = "/restconf/data" if transport == "restconf" else "/"
    url = f"https://{hostname}:{port}{path}"
    headers = {"Accept": "application/yang-data+json, application/json, text/plain"}
    with httpx.Client(verify=False, timeout=30.0, auth=(username, password)) as client:
        response = client.get(url, headers=headers)
    if response.status_code >= 400:
        raise RuntimeError(f"{transport} fetch failed ({response.status_code})")
    text = response.text.strip()
    if not text:
        raise RuntimeError(f"{transport} returned an empty configuration")
    return text


def _fetch_netconf(
    *,
    hostname: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    key_passphrase: str | None,
    known_hosts_entry: str | None,
) -> str:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect: dict = {"hostname": hostname, "port": port, "username": username, "timeout": 20}
    if private_key:
        from io import StringIO

        connect["pkey"] = paramiko.RSAKey.from_private_key(StringIO(private_key), password=key_passphrase)
    elif password is not None:
        connect["password"] = password
    client.connect(**connect)
    try:
        channel = client.get_transport().open_session()
        channel.invoke_subsystem("netconf")
        hello = (
            '<?xml version="1.0"?>'
            '<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            "<capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities>"
            "</hello>]]>]]>"
        )
        channel.send(hello)
        channel.send(
            '<?xml version="1.0"?>'
            '<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            "<get-config><source><running/></source></get-config></rpc>]]>]]>"
        )
        chunks: list[bytes] = []
        channel.settimeout(30)
        while True:
            data = channel.recv(65535)
            if not data:
                break
            chunks.append(data)
            if b"]]>]]>" in b"".join(chunks) and b"<rpc-reply" in b"".join(chunks):
                break
        text = b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        client.close()
    if "<rpc-error" in text or not text.strip():
        raise RuntimeError("NETCONF get-config failed")
    return text
