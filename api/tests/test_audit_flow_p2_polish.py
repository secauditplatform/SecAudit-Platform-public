from types import SimpleNamespace

from app.services.audit_flow_inventory_drift import compare_audit_flow_hosts
from secaudit_core.audit_flow_match import build_match_hints, decide_profile, fingerprint_from_facts


PROFILES = [
    {
        "id": 1,
        "profile_name": "Ubuntu 24",
        "os_name": "Ubuntu Linux",
        "os_version": "24.04",
        "os_vendor": "Canonical Ltd.",
        "platform": "linux",
        "category_slug": "linux-platform",
    },
    {
        "id": 10,
        "profile_name": "Debian 12",
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "os_vendor": "Debian",
        "platform": "linux",
        "category_slug": "linux-platform",
    },
    {
        "id": 2,
        "profile_name": "AlmaLinux 9",
        "os_name": "AlmaLinux",
        "os_version": "9",
        "os_vendor": "AlmaLinux",
        "platform": "linux",
        "category_slug": "linux-platform",
    },
]


def test_match_hints_explain_ubuntu_not_debian():
    fp = fingerprint_from_facts(
        platform="linux",
        os_release="NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
    )
    decision = decide_profile(fp, PROFILES, authenticated=True)
    assert decision["profile_name"] == "Ubuntu 24"
    codes = {hint["code"] for hint in decision["hints"]}
    assert "detected_family" in codes
    assert "family_rejected" in codes
    rejected = [h["detail"] for h in decision["hints"] if h["code"] == "family_rejected"]
    assert "debian" in rejected


def test_build_match_hints_selected():
    fp = fingerprint_from_facts(
        platform="linux",
        os_release="NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n",
    )
    hints = build_match_hints(
        fp,
        PROFILES,
        profile_id=1,
        profile_name="Ubuntu 24",
        confidence=85,
        alternatives=[],
    )
    assert any(h["code"] == "selected" and h["detail"] == "Ubuntu 24" for h in hints)


def _host(**kwargs):
    defaults = {
        "ip_address": "10.0.0.1",
        "hostname": None,
        "ssh_host_key_fingerprint": None,
        "os_guess": "Ubuntu 24.04",
        "profile_id": 1,
        "profile_name": "Ubuntu 24",
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


def test_inventory_drift_appeared_disappeared():
    left = SimpleNamespace(
        id=1,
        hosts=[
            _host(ip_address="10.0.0.1"),
            _host(ip_address="10.0.0.2", hostname="gone"),
        ],
    )
    right = SimpleNamespace(
        id=2,
        hosts=[
            _host(ip_address="10.0.0.1"),
            _host(ip_address="10.0.0.3", hostname="new"),
        ],
    )
    report = compare_audit_flow_hosts(left, right)
    assert report.summary.appeared == 1
    assert report.summary.disappeared == 1
    assert report.summary.unchanged == 1
    changes = {item.ip_address: item.change for item in report.items}
    assert changes["10.0.0.2"] == "disappeared"
    assert changes["10.0.0.3"] == "appeared"
    assert changes["10.0.0.1"] == "unchanged"


def test_inventory_drift_prefers_fingerprint():
    left = SimpleNamespace(
        id=1,
        hosts=[_host(ip_address="10.0.0.1", ssh_host_key_fingerprint="AA:BB")],
    )
    right = SimpleNamespace(
        id=2,
        hosts=[_host(ip_address="10.0.0.9", ssh_host_key_fingerprint="AA:BB", os_guess="Ubuntu 22.04")],
    )
    report = compare_audit_flow_hosts(left, right)
    assert report.summary.changed == 1
    assert report.summary.appeared == 0
    assert report.summary.disappeared == 0
