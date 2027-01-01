"""CSV formula injection hardening for report packs."""

from types import SimpleNamespace

from secaudit_core.report_pack import _checks_csv, _csv_cell


def test_csv_cell_prefixes_formula_markers():
    assert _csv_cell("=cmd|'/c calc'!A0") == "'=cmd|'/c calc'!A0"
    assert _csv_cell("+1+1") == "'+1+1"
    assert _csv_cell("-2+3") == "'-2+3"
    assert _csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert _csv_cell("\t=1+1") == "'\t=1+1"
    assert _csv_cell("plain") == "plain"


def test_checks_csv_escapes_message_from_host():
    check = SimpleNamespace(
        host_id=1,
        rule_tech_name="R1",
        status="fail",
        message="=HYPERLINK(\"http://evil\")",
    )
    job_run = SimpleNamespace(check_results=[check])
    hosts = {1: SimpleNamespace(name="web1")}
    csv_text = _checks_csv(job_run, hosts)
    assert "'=HYPERLINK" in csv_text
    assert ",=HYPERLINK" not in csv_text
