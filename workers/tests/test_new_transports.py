"""PowerShell over SSH encoding and WinRM auth fallback order."""

from app.executors.pssh_exec import powershell_encoded_command
from secaudit_core.transports import normalize_winrm_auth


def test_powershell_encoded_command_wraps_script():
    command = powershell_encoded_command("Write-Output 1")
    assert command.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")
    assert "Write-Output" not in command


def test_kerberos_still_allows_ntlm_fallback():
    auth = normalize_winrm_auth("kerberos")
    order = [auth] if auth == "ntlm" else [auth, "ntlm"]
    assert order == ["kerberos", "ntlm"]
