import pytest

from secaudit_core.audit_flow_scope import (
    compose_template_targets,
    merge_inventory_scope_targets,
    normalize_inventory_scope,
)


def test_scope_requires_tag_or_site():
    assert normalize_inventory_scope({"tags": [], "site": "  "}) is None
    assert normalize_inventory_scope({"tags": [" Prod "], "site": "msk"}) == {
        "tags": ["Prod"],
        "site": "msk",
    }


def test_inventory_host_inside_cidr_is_not_added_again():
    targets = merge_inventory_scope_targets(
        ["10.0.0.0/24"],
        [
            {"hostname": "10.0.0.5", "ssh_host_key_fingerprint": "SHA256:aaaa"},
            {"hostname": "10.1.0.8", "ssh_host_key_fingerprint": "SHA256:bbbb"},
        ],
    )
    assert targets == ["10.0.0.0/24", "10.1.0.8"]


def test_same_fingerprint_is_not_added_twice():
    targets = merge_inventory_scope_targets(
        ["10.0.0.0/24"],
        [
            {"hostname": "10.0.0.5", "ssh_host_key_fingerprint": "SHA256:same="},
            {"hostname": "10.9.0.5", "ssh_host_key_fingerprint": "SHA256:same"},
        ],
    )
    assert targets == ["10.0.0.0/24"]


def test_empty_scope_match_keeps_written_cidr():
    assert compose_template_targets(["10.0.0.0/24"], [], scope_active=True) == ["10.0.0.0/24"]


def test_scope_without_hosts_or_targets_fails():
    with pytest.raises(ValueError, match="matched no hosts"):
        compose_template_targets([], [], scope_active=True)


def test_without_scope_the_saved_list_is_unchanged():
    assert compose_template_targets(["10.0.0.5"], [], scope_active=False) == ["10.0.0.5"]
