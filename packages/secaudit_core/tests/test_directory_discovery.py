"""AD/LDAP computer discovery: matching, DN parsing, and safe errors."""

from secaudit_core.directory_discovery import (
    DirectoryBind,
    DirectoryComputer,
    KnownHost,
    computer_from_attributes,
    normalize_directory_endpoint,
    plan_directory_import,
    public_error,
    site_from_dn,
)


def _computer(**overrides) -> DirectoryComputer:
    data = {
        "cn": "WS01",
        "dns_hostname": "ws01.corp.local",
        "operating_system": "Windows Server 2022",
        "distinguished_name": "CN=WS01,OU=Servers,OU=Moscow,DC=corp,DC=local",
        "disabled": False,
    }
    data.update(overrides)
    return DirectoryComputer(**data)


def test_site_skips_default_container_and_unescapes_comma():
    assert site_from_dn("CN=WS01,OU=Computers,OU=Moscow,DC=corp,DC=local") == "Moscow"
    assert site_from_dn(r"CN=WS01,OU=Servers\, Lab,DC=corp,DC=local") == "Servers, Lab"
    assert site_from_dn("CN=WS01,CN=Computers,DC=corp,DC=local") is None


def test_computer_attributes_mark_disabled_accounts():
    computer = computer_from_attributes(
        {
            "cn": ["WS01"],
            "dNSHostName": ["ws01.corp.local"],
            "operatingSystem": ["Windows 11"],
            "userAccountControl": [514],
        },
        dn="CN=WS01,OU=Moscow,DC=corp,DC=local",
    )
    assert computer is not None
    assert computer.disabled is True
    assert computer.dns_hostname == "ws01.corp.local"


def test_plan_creates_windows_host_on_winrm_port():
    plan = plan_directory_import([_computer()], [], map_ou_to_site=True)
    assert len(plan.creates) == 1
    created = plan.creates[0]
    assert created.hostname == "ws01.corp.local"
    assert created.port == 5985
    assert created.os_type == "windows"
    assert created.site == "Servers"


def test_plan_reuses_nmap_host_by_dns_name_and_alias():
    known = [
        KnownHost(id=7, name="discovered-10-0-0-5", hostname="10.0.0.5", os_type="windows", site="msk"),
    ]
    plan = plan_directory_import(
        [_computer()],
        known,
        aliases={"ws01.corp.local": 7},
        map_ou_to_site=True,
    )
    assert plan.creates == []
    assert plan.updates[0].host_id == 7
    assert plan.updates[0].name == "WS01"
    assert plan.updates[0].site is None


def test_plan_fills_empty_site_and_does_not_replace_hostname_fields_via_second_card():
    known = [KnownHost(id=3, name="ws01.corp.local", hostname="10.1.1.8", os_type=None, site=None)]
    plan = plan_directory_import([_computer()], known, map_ou_to_site=True)
    assert plan.creates == []
    assert plan.updates[0].os_type == "windows"
    assert plan.updates[0].site == "Servers"
    assert plan.updates[0].name is None


def test_plan_imports_disabled_computer_as_inactive_and_skips_duplicate():
    plan = plan_directory_import(
        [
            _computer(),
            _computer(cn="WS01-disabled", dns_hostname="off.corp.local", disabled=True),
            _computer(),
        ],
        [],
        map_ou_to_site=False,
    )
    assert len(plan.creates) == 1
    assert plan.creates[0].hostname == "ws01.corp.local"
    assert plan.creates[0].is_active is True
    assert plan.creates[0].site is None


def test_linux_computer_uses_ssh_port():
    plan = plan_directory_import(
        [_computer(operating_system="Ubuntu 22.04")],
        [],
        map_ou_to_site=False,
    )
    assert plan.creates[0].os_type == "linux"
    assert plan.creates[0].port == 22


def test_endpoint_validation_rejects_url_and_mixed_tls():
    try:
        normalize_directory_endpoint(
            server="ldap://dc.corp.local",
            port=389,
            use_ssl=False,
            start_tls=True,
            base_dn="DC=corp,DC=local",
            bind_dn="CN=svc,DC=corp,DC=local",
        )
        raise AssertionError("url server should be rejected")
    except ValueError as exc:
        assert "hostname" in str(exc).lower() or "ipv" in str(exc).lower()

    host, *_ = normalize_directory_endpoint(
        server="2001:db8::10",
        port=636,
        use_ssl=True,
        start_tls=False,
        base_dn="DC=corp,DC=local",
        bind_dn="CN=svc,DC=corp,DC=local",
    )
    assert host == "2001:db8::10"

    host, *_ = normalize_directory_endpoint(
        server="[2001:db8::11]",
        port=389,
        use_ssl=False,
        start_tls=True,
        base_dn="DC=corp,DC=local",
        bind_dn="CN=svc,DC=corp,DC=local",
    )
    assert host == "2001:db8::11"

    try:
        normalize_directory_endpoint(
            server="dc.corp.local",
            port=636,
            use_ssl=True,
            start_tls=True,
            base_dn="DC=corp,DC=local",
            bind_dn="CN=svc,DC=corp,DC=local",
        )
        raise AssertionError("ldaps+starttls should be rejected")
    except ValueError as exc:
        assert "StartTLS" in str(exc)


def test_bind_repr_and_errors_hide_password():
    bind = DirectoryBind(
        server="dc.corp.local",
        port=389,
        use_ssl=False,
        start_tls=True,
        verify_tls=False,
        base_dn="DC=corp,DC=local",
        bind_dn="CN=svc,DC=corp,DC=local",
        password="s3cret-token",
    )
    assert "s3cret-token" not in repr(bind)
    assert public_error("bind failed for s3cret-token", bind.password) == "bind failed for ***"
