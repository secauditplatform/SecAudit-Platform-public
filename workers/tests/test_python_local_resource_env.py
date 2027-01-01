import os
from pathlib import Path

import pytest

from app.executors.python_exec import run_script_locally_with_resource_env


def test_run_script_locally_injects_resource_env(tmp_path: Path):
    script = tmp_path / "check.py"
    script.write_text(
        "import os\n"
        "print(f\"ip={os.environ.get('resource_ip')}\")\n"
        "print(f\"user={os.environ.get('resource_user')}\")\n"
        "print(f\"port={os.environ.get('resource_port')}\")\n"
        "print(f\"pass={os.environ.get('resource_pass')}\")\n",
        encoding="utf-8",
    )

    output = run_script_locally_with_resource_env(
        hostname="10.1.2.3",
        port=2222,
        username="netadmin",
        password="s3cret",
        private_key=None,
        script_path=script,
        timeout=30,
    )
    assert "ip=10.1.2.3" in output
    assert "user=netadmin" in output
    assert "port=2222" in output
    assert "pass=s3cret" in output


def test_run_script_locally_writes_key_file(tmp_path: Path):
    script = tmp_path / "check.py"
    script.write_text(
        "import os\n"
        "path = os.environ.get('ssh_private_key_path')\n"
        "print(f'key_path={path}')\n"
        "print(open(path, encoding='utf-8').read().strip())\n",
        encoding="utf-8",
    )

    output = run_script_locally_with_resource_env(
        hostname="device.example",
        port=22,
        username="admin",
        password=None,
        private_key="-----BEGIN KEY-----\nabc\n-----END KEY-----",
        script_path=script,
        timeout=30,
    )
    assert "key_path=" in output
    assert "-----BEGIN KEY-----" in output
    # Temp key must be cleaned up after the run.
    key_line = next(line for line in output.splitlines() if line.startswith("key_path="))
    key_path = Path(key_line.split("=", 1)[1])
    assert not key_path.exists()


def test_run_script_locally_nonzero_exit_raises(tmp_path: Path):
    script = tmp_path / "boom.py"
    script.write_text("import sys\nprint('partial')\nsys.exit(7)\n", encoding="utf-8")
    with pytest.raises(RuntimeError) as exc:
        run_script_locally_with_resource_env(
            hostname="h",
            port=22,
            username="u",
            password="p",
            private_key=None,
            script_path=script,
            timeout=30,
        )
    assert "code 7" in str(exc.value)
    assert "partial" in str(exc.value)


def test_run_script_locally_does_not_write_bytecode(tmp_path: Path):
    helper = tmp_path / "helper.py"
    helper.write_text("VALUE = 1\n", encoding="utf-8")
    script = tmp_path / "check.py"
    script.write_text("import helper\nprint(helper.VALUE)\n", encoding="utf-8")

    output = run_script_locally_with_resource_env(
        hostname="h",
        port=22,
        username="u",
        password="p",
        private_key=None,
        script_path=script,
        timeout=30,
    )
    assert "1" in output
    assert not (tmp_path / "__pycache__").exists()


def test_run_script_locally_does_not_inherit_worker_secrets(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "worker-secret-should-not-leak")
    monkeypatch.setenv("DATABASE_URL", "postgresql://worker:pw@db/secaudit")
    monkeypatch.setenv("VAULT_TOKEN", "vault-token")
    script = tmp_path / "check.py"
    script.write_text(
        "import os\n"
        "print('secret=' + os.environ.get('SECRET_KEY', ''))\n"
        "print('db=' + os.environ.get('DATABASE_URL', ''))\n"
        "print('vault=' + os.environ.get('VAULT_TOKEN', ''))\n"
        "print('ip=' + os.environ.get('resource_ip', ''))\n",
        encoding="utf-8",
    )
    output = run_script_locally_with_resource_env(
        hostname="10.0.0.1",
        port=22,
        username="u",
        password="p",
        private_key=None,
        script_path=script,
        timeout=30,
    )
    assert "secret=" in output
    assert "worker-secret-should-not-leak" not in output
    assert "postgresql://worker" not in output
    assert "vault-token" not in output
    assert "ip=10.0.0.1" in output


def test_run_script_locally_offline_omits_resource_credentials(tmp_path: Path):
    script = tmp_path / "check.py"
    script.write_text(
        "import os\n"
        "print('ip=' + os.environ.get('resource_ip', ''))\n"
        "print('user=' + os.environ.get('resource_user', ''))\n"
        "print('pass=' + os.environ.get('resource_pass', ''))\n"
        "print('offline=' + os.environ.get('SECAUDIT_OFFLINE_MODE', ''))\n"
        "print('cfg=' + os.environ.get('SECAUDIT_CONFIG_FILE', ''))\n",
        encoding="utf-8",
    )
    cfg = tmp_path / "device.cfg"
    cfg.write_text("hostname lab\n", encoding="utf-8")
    output = run_script_locally_with_resource_env(
        hostname="10.9.9.9",
        port=22,
        username="netadmin",
        password="should-not-leak",
        private_key=None,
        script_path=script,
        timeout=30,
        extra_env={
            "SECAUDIT_OFFLINE_MODE": "1",
            "SECAUDIT_CONFIG_FILE": str(cfg),
            "SECAUDIT_PREFER_CONFIG_FILE": "1",
        },
    )
    assert "offline=1" in output
    assert f"cfg={cfg}" in output
    assert "ip=" in output and "ip=10.9.9.9" not in output
    assert "user=netadmin" not in output
    assert "should-not-leak" not in output
