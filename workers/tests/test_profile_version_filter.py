from types import SimpleNamespace

from app.tasks.compliance import _allowed_rule_names, _filter_rule_results


def test_profile_without_version_allows_every_rule() -> None:
    assert _allowed_rule_names(None) is None
    items = [{"tech_name": "RULE1"}, {"tech_name": "RULE2"}]
    assert _filter_rule_results(items, None) == items


def test_version_limits_results_without_dropping_long_scap_names() -> None:
    long_rule = "x" * 70
    version = SimpleNamespace(requirement_ids=["RULE1", long_rule])
    allowed = _allowed_rule_names(version)

    # Full id plus legacy 64-char truncation; RULE1 also expands to RULE0001 alias.
    assert allowed == {"RULE1", "RULE0001", long_rule, long_rule[:64]}
    items = [
        {"tech_name": "RULE1"},
        {"tech_name": "RULE2"},
        {"tech_name": long_rule},
        {"tech_name": long_rule[:64]},
    ]
    assert [item["tech_name"] for item in _filter_rule_results(items, allowed)] == [
        "RULE1",
        long_rule,
        long_rule[:64],
    ]


def test_version_without_requirements_filters_everything() -> None:
    version = SimpleNamespace(requirement_ids=[])
    allowed = _allowed_rule_names(version)
    assert allowed == set()
    assert _filter_rule_results([{"tech_name": "RULE1"}], allowed) == []
