"""Execution zone planning and script allowlist env (R&D §3.3.1)."""

from secaudit_core.zones import split_plan, zone_rules_env


def test_split_plan_groups_hosts_by_zone():
    host_zones = {
        1: None,
        2: "dmz-1",
        3: None,
        4: "dmz-1",
        5: "ot",
        6: "  ",  # blank behaves as central
    }
    central, zones = split_plan(host_zones)
    assert central == [1, 3, 6]
    assert zones == {"dmz-1": [2, 4], "ot": [5]}


def test_split_plan_empty_zones_means_fully_central():
    central, zones = split_plan({7: None})
    assert central == [7]
    assert zones == {}


def test_zone_rules_env_tokens_and_none():
    assert zone_rules_env(None) is None
    assert zone_rules_env(set()) == {"SECAUDIT_RULES": "__NONE__"}
    env = zone_rules_env({"R10", "sshd_cfg"})
    assert env is not None
    tokens = env["SECAUDIT_RULES"].split(",")
    assert "R10" in tokens  # canonical RULE<n> token preferred
