"""Rule-scope proof and helper placement in ``script_subset``."""

from __future__ import annotations

from pathlib import Path

from secaudit_core import script_subset as ss

GATED_BASH = """if secaudit_rule_enabled 5; then
    chmod 644 /etc/crontab
    sec_audit_remediate_done 5 "crontab mode"
fi
"""

QUEUED_PS1 = (
    'Queue-SecAuditSysAccess -Name "PasswordHistorySize" '
    '-Value "$(Get-SecAuditApplyValue -Id \'RULE001\' -Fallback \'24\')"\n'
)


def test_a_reported_rule_needs_its_own_gate_or_the_selection(tmp_path: Path):
    path = tmp_path / "x_remediation.sh"
    ungated = GATED_BASH.replace("if secaudit_rule_enabled 5; then\n    ", "").replace("fi\n", "")

    assert not ss.script_isolates_rules(ungated, ["RULE5"], path=path)
    assert ss.script_isolates_rules(GATED_BASH, ["RULE5"], path=path)
    # The rule is behind its own gate, so another selection cannot reach it.
    assert ss.script_isolates_rules(GATED_BASH, ["RULE6"], path=path)


def test_powershell_counts_a_queued_value_as_an_applied_rule():
    path = Path("x.ps1")
    gated = f"if (Test-SecAuditRuleEnabled -Id 'RULE001') {{\n{QUEUED_PS1}}}\n"

    assert not ss.script_isolates_rules(QUEUED_PS1, ["RULE001"], path=path)
    assert ss.script_isolates_rules(gated, ["RULE002"], path=path)


def test_powershell_helper_goes_after_the_parameter_block():
    original = "param(\n    [switch]$DryRun\n)\nWrite-Output 'applied'\n"

    assembled = ss.subset_script(original, ["RULE002"], path=Path("x.ps1"))

    # Above param(), the helper turns the parameter block into an unknown command: -DryRun is dropped.
    assert assembled.index("param(") < assembled.index("function Test-SecAuditRuleEnabled") < assembled.index(
        "Write-Output"
    )


def test_python_counts_literal_rule_numbers_only():
    path = Path("x.py")
    ungated = "def secaudit_rule_enabled(rule_id):\n    return True\nsecaudit_remediate_done(5, 'x')\n"
    gated = ungated.replace("secaudit_remediate_done(5", "if secaudit_rule_enabled(5):\n    secaudit_remediate_done(5")
    # A report for a variable number is gated where its function is called, not where it prints.
    by_variable = "def secaudit_remediate_done(num, detail):\n    print(num, detail)\n" + gated

    assert not ss.script_isolates_rules(ungated, ["RULE6"], path=path)
    assert ss.script_isolates_rules(gated, ["RULE6"], path=path)
    assert ss.script_isolates_rules(by_variable, ["RULE6"], path=path)


def test_python_without_a_gate_is_left_to_the_script(tmp_path: Path):
    path = tmp_path / "x_remediation.py"
    original = "def secaudit_rule_enabled(rule_id):\n    return True\nsecaudit_remediate_done(5, 'x')\n"
    path.write_text(original, encoding="utf-8")

    # Runtime gates decide: the platform ships the script as it is.
    assert ss.materialize_subset_script(path, ["RULE5"], kind="remediation") == path
