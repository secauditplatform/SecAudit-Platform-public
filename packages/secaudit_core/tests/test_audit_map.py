"""Audit Map stays a picture of inventory and checks, not a second inventory."""

from datetime import UTC, datetime

import pytest

from secaudit_core.audit_map import (
    NODE_STATUSES,
    UNASSIGNED_SITE,
    aggregate_status,
    assemble_map,
    audit_flow_targets,
    build_edge,
    choose_site,
    coverage_items,
    group_nodes,
    host_addresses,
    ipv4_subnet,
    job_hosts_param,
    parse_open_ports,
    rollup_checks,
)


def _host(host_id, name, hostname, site, port=22):
    return {
        "id": host_id,
        "name": name,
        "hostname": hostname,
        "port": port,
        "os_type": "linux",
        "site": site,
        "environment": "prod",
        "criticality": "high",
        "tags": [],
    }


def test_node_color_is_pass_when_the_latest_run_has_results():
    early = datetime(2026, 1, 1, tzinfo=UTC)
    late = datetime(2026, 2, 1, tzinfo=UTC)
    rollup = rollup_checks(
        [
            {"host_id": 1, "status": "fail", "job_run_id": 10, "finished_at": early, "execution_type": "ssh", "run_status": "completed"},
            {"host_id": 1, "status": "pass", "job_run_id": 11, "finished_at": late, "execution_type": "ssh", "run_status": "completed"},
            {"host_id": 1, "status": "fail", "job_run_id": 11, "finished_at": late, "execution_type": "ssh", "run_status": "completed"},
        ]
    )
    assert rollup[1]["status"] == "pass"
    assert rollup[1]["job_run_id"] == 11
    assert rollup[1]["checks"] == {"pass": 1, "fail": 1, "error": 0}
    assert rollup[1]["status"] in NODE_STATUSES


def test_card_is_fail_only_when_the_check_ended_in_error():
    finished = datetime(2026, 3, 1, tzinfo=UTC)
    errored = rollup_checks(
        [
            {"host_id": 1, "status": "error", "job_run_id": 3, "finished_at": finished, "execution_type": "ssh", "run_status": "failed"},
            {"host_id": 1, "status": "fail", "job_run_id": 3, "finished_at": finished, "execution_type": "ssh", "run_status": "failed"},
        ]
    )
    assert errored[1]["status"] == "fail"
    completed = rollup_checks(
        [
            {"host_id": 2, "status": "pass", "job_run_id": 4, "finished_at": finished, "execution_type": "ssh", "run_status": "completed"},
            {"host_id": 2, "status": "fail", "job_run_id": 4, "finished_at": finished, "execution_type": "ssh", "run_status": "completed"},
        ]
    )
    assert completed[2]["status"] == "pass"


def test_fail_and_unchecked_are_different():
    assert aggregate_status(["fail"]) == "fail"
    assert aggregate_status([]) == "unchecked"
    assert aggregate_status(["skip"]) == "unchecked"


def test_default_map_opens_unassigned_site_and_groups_by_subnet():
    payload = assemble_map(
        [
            _host(1, "a", "10.0.0.5", None),
            _host(2, "b", "10.0.0.9", "msk"),
            _host(3, "c", "10.1.0.4", "spb"),
        ],
        requested_site=None,
        positions={1: (10.0, 20.0)},
        scan_ports={1: [22, 443]},
        manual_services=[],
        check_rows=[],
        catalog_executors={"ssh"},
        edges=[],
    )
    assert payload["site"] is None
    assert payload["sites"] == ["msk", "spb"]
    assert {node["host_id"] for group in payload["groups"] for node in group["nodes"]} == {1}
    assert ipv4_subnet("10.0.0.5") == "10.0.0.0/24"
    node = next(node for group in payload["groups"] for node in group["nodes"] if node["host_id"] == 1)
    assert node["status"] == "unchecked"
    assert node["x"] == 10.0
    assert [item["port"] for item in node["services"]] == [22, 443]
    ssh = next(item for item in node["services"] if item["port"] == 22)
    https = next(item for item in node["services"] if item["port"] == 443)
    assert ssh["coverage_reason"] == "unchecked"
    assert https["coverage_reason"] == "no_profile"
    assert https["source"] == "scan"
    assert https["confirmed"] is False


def test_explicit_unassigned_site_does_not_mix_named_sites():
    payload = assemble_map(
        [_host(1, "a", "10.0.0.5", "msk"), _host(2, "b", "10.0.0.8", None)],
        requested_site=UNASSIGNED_SITE,
        positions={},
        scan_ports={},
        manual_services=[],
        check_rows=[],
        catalog_executors=set(),
        edges=[],
    )
    assert choose_site(None, ["msk"]) is None
    assert payload["site"] is None
    assert [node["host_id"] for group in payload["groups"] for node in group["nodes"]] == [2]


def test_layout_positions_are_only_the_ones_passed_for_this_user():
    payload = assemble_map(
        [_host(1, "a", "10.0.0.5", "msk")],
        requested_site="msk",
        positions={},
        scan_ports={},
        manual_services=[],
        check_rows=[],
        catalog_executors={"ssh"},
        edges=[],
    )
    node = payload["groups"][0]["nodes"][0]
    assert node["x"] is None
    assert node["y"] is None


def test_confirmed_service_without_a_scan_is_kept():
    payload = assemble_map(
        [_host(1, "a", "host.example", "msk", port=22)],
        requested_site="msk",
        positions={},
        scan_ports={},
        manual_services=[{"id": 7, "host_id": 1, "port": 443}],
        check_rows=[],
        catalog_executors=set(),
        edges=[],
    )
    node = payload["groups"][0]["nodes"][0]
    manual = next(item for item in node["services"] if item["port"] == 443)
    assert manual["source"] == "manual"
    assert manual["confirmed"] is True
    assert manual["id"] == 7
    assert ipv4_subnet("host.example") is None


def test_coverage_lists_ports_without_a_matching_check():
    payload = assemble_map(
        [_host(1, "a", "10.0.0.5", "msk")],
        requested_site="msk",
        positions={},
        scan_ports={1: [443]},
        manual_services=[],
        check_rows=[
            {
                "host_id": 1,
                "status": "pass",
                "job_run_id": 3,
                "finished_at": datetime(2026, 3, 1, tzinfo=UTC),
                "execution_type": "ssh",
            }
        ],
        catalog_executors={"ssh"},
        edges=[],
    )
    node = payload["groups"][0]["nodes"][0]
    assert node["status"] == "pass"
    ssh = next(item for item in node["services"] if item["port"] == 22)
    assert ssh["status"] == "pass"
    assert ssh["coverage_reason"] is None
    gaps = coverage_items(payload)
    assert [item["port"] for item in gaps] == [443]
    assert gaps[0]["reason"] == "no_profile"


def test_edge_links_services_and_does_not_invent_a_host():
    edge = build_edge(4, 443, 2, 22)
    assert edge == {
        "source_host_id": 2,
        "source_port": 22,
        "target_host_id": 4,
        "target_port": 443,
    }
    assert set(edge) == {"source_host_id", "source_port", "target_host_id", "target_port"}
    with pytest.raises(ValueError):
        build_edge(2, 22, 2, 22)
    payload = assemble_map(
        [_host(2, "a", "10.0.0.2", "msk"), _host(4, "b", "10.0.0.4", "msk")],
        requested_site="msk",
        positions={},
        scan_ports={},
        manual_services=[],
        check_rows=[],
        catalog_executors={"ssh"},
        edges=[{"id": 9, **edge}],
    )
    assert payload["edges"] == [{"id": 9, **edge}]
    assert len(payload["groups"][0]["nodes"]) == 2


def test_launch_targets_reuse_existing_job_and_audit_flow():
    assert job_hosts_param([3, 3, 1]) == "3,1"
    assert audit_flow_targets([" 10.0.0.3 ", "10.0.0.3", "10.0.0.1"]) == "10.0.0.3,10.0.0.1"


def test_addresses_prefer_scan_ip_and_resolved_name():
    assert host_addresses("10.0.0.5", "10.1.1.8", "db.example") == {"ip": "10.1.1.8", "dns": "db.example"}
    assert host_addresses("db.example") == {"ip": None, "dns": "db.example"}
    assert host_addresses("10.0.0.5") == {"ip": "10.0.0.5", "dns": None}


def test_views_regroup_the_same_hosts():
    payload = assemble_map(
        [
            _host(1, "a", "10.0.0.5", "msk"),
            {**_host(2, "win", "10.0.0.8", "msk"), "os_type": "windows"},
        ],
        requested_site="msk",
        positions={},
        scan_ports={1: [443]},
        manual_services=[],
        check_rows=[
            {
                "host_id": 1,
                "status": "fail",
                "job_run_id": 4,
                "finished_at": datetime(2026, 4, 1, tzinfo=UTC),
                "execution_type": "ssh",
            }
        ],
        catalog_executors={"ssh"},
        edges=[],
    )
    flat = [node for group in payload["groups"] for node in group["nodes"]]
    network = group_nodes(flat, "network")
    assert network[0]["key"] == "10.0.0.0/24"
    assert network[0]["status"] == "pass"
    service = {group["key"]: [node["host_id"] for node in group["nodes"]] for group in payload["views"]["service"]}
    assert 1 in service["22/ssh"]
    assert service["443/https"] == [1]
    assert 2 not in service["443/https"]
    platforms = {group["key"] for group in payload["views"]["platform"]}
    assert platforms == {"linux", "windows"}
    node = next(item for item in flat if item["host_id"] == 1)
    assert node["ip"] == "10.0.0.5"
    assert node["dns"] is None


def test_profile_view_groups_a_host_under_each_profile():
    payload = assemble_map(
        [
            _host(1, "a", "10.0.0.5", "msk"),
            _host(2, "b", "10.0.0.8", "msk"),
            _host(3, "c", "10.0.0.9", "msk"),
        ],
        requested_site="msk",
        positions={},
        scan_ports={},
        manual_services=[],
        check_rows=[
            {
                "host_id": 1,
                "status": "pass",
                "job_run_id": 4,
                "finished_at": datetime(2026, 4, 1, tzinfo=UTC),
                "execution_type": "ssh",
                "profile_id": 7,
                "profile_name": "CIS Linux",
            },
            {
                "host_id": 1,
                "status": "error",
                "job_run_id": 5,
                "finished_at": datetime(2026, 5, 1, tzinfo=UTC),
                "run_status": "failed",
                "execution_type": "ssh",
                "profile_id": 8,
                "profile_name": "SSH hardening",
            },
            {
                "host_id": 2,
                "status": "pass",
                "job_run_id": 6,
                "finished_at": datetime(2026, 5, 2, tzinfo=UTC),
                "execution_type": "ssh",
                "profile_id": 7,
                "profile_name": "CIS Linux",
            },
        ],
        catalog_executors={"ssh"},
        edges=[],
    )
    grouped = {group["key"]: group for group in payload["views"]["profile"]}
    assert list(grouped) == ["CIS Linux", "SSH hardening", None]
    assert [node["host_id"] for node in grouped["CIS Linux"]["nodes"]] == [1, 2]
    assert grouped["CIS Linux"]["nodes"][0]["status"] == "pass"
    hardening = grouped["SSH hardening"]["nodes"][0]
    assert hardening["host_id"] == 1
    assert hardening["status"] == "fail"
    assert hardening["checks"] == {"pass": 0, "fail": 0, "error": 1}
    assert hardening["profile_id"] == 8
    assert hardening["profile_name"] == "SSH hardening"
    cis = grouped["CIS Linux"]["nodes"][0]
    assert cis["profile_id"] == 7
    assert cis["profile_name"] == "CIS Linux"
    latest = next(item for group in payload["groups"] for item in group["nodes"] if item["host_id"] == 1)
    assert latest["profile_id"] == 8
    assert latest["profile_name"] == "SSH hardening"
    assert [node["host_id"] for node in grouped[None]["nodes"]] == [3]


def test_open_ports_json_and_snmp_empty_list():
    assert parse_open_ports("[22, 443]") == [22, 443]
    assert parse_open_ports("[]") == []
    assert parse_open_ports(None) == []
