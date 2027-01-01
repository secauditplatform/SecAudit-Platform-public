"""New transports keep NTLM and Netmiko, and accept a tight IPv6 prefix."""

from secaudit_core.inventory_scan import nmap_calls_for_target, validate_scan_target
from secaudit_core.transports import normalize_network_transport, normalize_winrm_auth


def test_winrm_auth_defaults_to_ntlm():
    assert normalize_winrm_auth(None) == "ntlm"
    assert normalize_winrm_auth("Kerberos") == "kerberos"
    assert normalize_winrm_auth("credssp") == "credssp"


def test_network_transport_keeps_cli_default():
    assert normalize_network_transport(None) == "cli"
    assert normalize_network_transport("netconf") == "netconf"
    assert normalize_network_transport("restconf") == "restconf"
    assert normalize_network_transport("rest") == "rest"


def test_ipv6_prefix_is_a_discovery_target():
    assert validate_scan_target("2001:db8::/120") == "2001:db8::/120"
    assert nmap_calls_for_target("2001:db8::/120") == [(["-6"], ["2001:db8::/120"])]


def test_credential_stores_winrm_auth(client, auth_headers):
    created = client.post(
        "/api/v1/credentials",
        headers=auth_headers,
        json={
            "name": "domain-winrm",
            "credential_type": "winrm",
            "username": "CORP\\svc",
            "secret": "secret-value",
            "winrm_auth": "kerberos",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["winrm_auth"] == "kerberos"
    assert "secret-value" not in created.text
    client.delete(f"/api/v1/credentials/{body['id']}", headers=auth_headers)


def test_host_stores_network_transport(client, auth_headers):
    created = client.post(
        "/api/v1/hosts",
        headers=auth_headers,
        json={
            "name": "edge-fw",
            "hostname": "192.0.2.8",
            "os_type": "network",
            "network_vendor": "palo_alto",
            "network_transport": "restconf",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["network_transport"] == "restconf"
    client.delete(f"/api/v1/hosts/{created.json()['id']}", headers=auth_headers)
