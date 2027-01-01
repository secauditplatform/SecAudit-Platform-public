"""CSV inventory import matches nmap hosts and isolates bad rows."""

import pytest

from secaudit_core.host_csv_import import CsvHostRecord, CsvImportError, plan_host_csv


def _nmap_host() -> CsvHostRecord:
    return CsvHostRecord(id=4, name="web-1", hostname="10.0.0.5", port=22, tags=("linux",))


def test_csv_updates_nmap_host_without_a_duplicate():
    csv = "hostname,ip,tags,site,environment,criticality,os_type,port\nweb-1,10.0.0.5,prod,dc1,production,high,linux,22\n"
    plan = plan_host_csv(csv, [_nmap_host()])

    assert plan.creates == []
    assert len(plan.updates) == 1
    update = plan.updates[0]
    assert update.host_id == 4
    assert update.site == "dc1"
    assert update.environment == "production"
    assert update.criticality == "high"
    assert update.tags == ("linux", "prod")
    assert update.hostname is None
    assert update.name is None
    assert not hasattr(update, "credential_id")


def test_csv_matches_nmap_alias_and_keeps_the_address():
    known = CsvHostRecord(id=8, name="10.0.0.8", hostname="10.0.0.8", port=22)
    plan = plan_host_csv(
        "hostname,ip,site\nweb-1.lab,10.0.0.8,lab\n",
        [known],
        aliases={"web-1.lab": 8},
    )

    assert plan.creates == []
    assert plan.updates[0].host_id == 8
    assert plan.updates[0].name == "web-1.lab"
    assert plan.updates[0].hostname is None
    assert plan.updates[0].site == "lab"


def test_bad_row_does_not_reject_the_rest_of_the_file():
    csv = (
        "hostname,ip,criticality\n"
        "good,10.0.0.2,low\n"
        "broken,not-an-ip,high\n"
        ",,urgent\n"
        "other,10.0.0.3,nope\n"
        "kept,10.0.0.4,critical\n"
    )
    plan = plan_host_csv(csv, [])

    assert [item.hostname for item in plan.creates] == ["10.0.0.2", "10.0.0.4"]
    assert [item.reason for item in plan.rejected] == ["invalid_ip", "missing_identity", "invalid_criticality"]


def test_second_row_for_the_same_address_does_not_create_another_host():
    csv = "hostname,ip,site\nweb-1,10.0.0.5,dc1\nweb-1,10.0.0.5,dc1\n"
    plan = plan_host_csv(csv, [])

    assert len(plan.creates) == 1
    assert plan.creates[0].name == "web-1"
    assert plan.creates[0].hostname == "10.0.0.5"
    assert plan.creates[0].site == "dc1"
    assert plan.updates == []
    assert plan.unchanged == 1


def test_password_column_rejects_the_file():
    with pytest.raises(CsvImportError, match="passwords or keys"):
        plan_host_csv("hostname,ip,password\nweb-1,10.0.0.5,secret\n", [])


def test_private_key_cell_rejects_only_that_row():
    csv = (
        "hostname,ip,site\n"
        "web-1,10.0.0.5,-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "db-1,10.0.0.6,dc1\n"
    )
    plan = plan_host_csv(csv, [])

    assert [item.reason for item in plan.rejected] == ["secret_material"]
    assert [item.name for item in plan.creates] == ["db-1"]


def test_empty_cells_do_not_clear_existing_values():
    known = CsvHostRecord(
        id=3,
        name="db-1",
        hostname="10.0.0.3",
        port=22,
        site="dc1",
        environment="prod",
        criticality="high",
        os_type="linux",
    )
    plan = plan_host_csv("hostname,ip,site,environment,criticality,os_type,port\ndb-1,10.0.0.3,,,,,\n", [known])

    assert plan.updates == []
    assert plan.unchanged == 1


def test_semicolon_file_and_ipv6_create_a_host():
    csv = "hostname;ip;tags;port\nedge;2001:db8::10;core|edge;2222\n"
    plan = plan_host_csv(csv, [])

    assert len(plan.creates) == 1
    created = plan.creates[0]
    assert created.name == "edge"
    assert created.hostname == "2001:db8::10"
    assert created.port == 2222
    assert created.tags == ("core", "edge")


def test_conflicting_address_is_rejected_instead_of_retargeting():
    known = _nmap_host()
    plan = plan_host_csv("hostname,ip\nweb-1,10.9.9.9\n", [known])

    assert plan.creates == []
    assert plan.updates == []
    assert plan.rejected[0].reason == "ambiguous"
