from secaudit_core.aag_script_lint import lint_generated_script


def test_python_syntax_is_checked() -> None:
    assert lint_generated_script("check.py", "print('ok')\n") == []
    errors = lint_generated_script("check.py", "def broken(\n")
    assert errors and "Python syntax" in errors[0]


def test_empty_script_is_rejected() -> None:
    assert lint_generated_script("check.sh", "  \n") == ["Check script is empty"]


def test_shell_unmatched_quotes_when_no_shellcheck() -> None:
    # Heuristic path still catches obvious damage if tools are absent.
    script = "echo 'RULE0001=PASS\n"
    errors = lint_generated_script("check.sh", script)
    assert any("quote" in item.lower() or "bash" in item.lower() or "shellcheck" in item.lower() for item in errors)
