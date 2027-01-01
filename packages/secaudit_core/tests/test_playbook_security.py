"""Tests for Ansible local-execution security policy."""

from __future__ import annotations

import pytest

from secaudit_core.playbook_security import (
    PlaybookSecurityError,
    assert_playbook_local_execution_policy,
)


def test_allows_remote_playbook():
    assert_playbook_local_execution_policy(
        """
- name: Remote
  hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.shell: id
"""
    )


def test_rejects_connection_local_on_all_hosts():
    with pytest.raises(PlaybookSecurityError, match="hosts: localhost"):
        assert_playbook_local_execution_policy(
            """
- name: Evil
  hosts: all
  connection: local
  tasks:
    - ansible.builtin.debug:
        msg: hi
"""
        )


def test_rejects_shell_on_localhost_connection():
    with pytest.raises(PlaybookSecurityError, match="shell"):
        assert_playbook_local_execution_policy(
            """
- name: Evil local
  hosts: localhost
  connection: local
  tasks:
    - ansible.builtin.shell: cat /etc/passwd
"""
        )


def test_allows_network_compliance_local_script_pattern():
    assert_playbook_local_execution_policy(
        """
- name: Network audit
  hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Run collector
      ansible.builtin.script: check_online.py
      args:
        executable: python3
      register: audit_raw
      changed_when: false
    - name: Parse
      ansible.builtin.set_fact:
        rows: []
    - name: Emit
      ansible.builtin.debug:
        msg: "{{ rows }}"
"""
        )


def test_rejects_absolute_script_on_local():
    with pytest.raises(PlaybookSecurityError, match="relative basename"):
        assert_playbook_local_execution_policy(
            """
- hosts: localhost
  connection: local
  tasks:
    - ansible.builtin.script: /tmp/evil.py
"""
        )


def test_allows_delegate_to_localhost_ping():
    assert_playbook_local_execution_policy(
        """
- name: Network connectivity
  hosts: all
  gather_facts: false
  tasks:
    - name: ICMP ping
      ansible.builtin.command: ping -c 1 -W 2 {{ ansible_host }}
      delegate_to: localhost
      changed_when: false
"""
        )


def test_rejects_delegate_to_localhost_shell():
    with pytest.raises(PlaybookSecurityError, match="shell"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - ansible.builtin.shell: id
      delegate_to: localhost
"""
        )


def test_rejects_local_action():
    with pytest.raises(PlaybookSecurityError, match="local_action"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - local_action: shell id
"""
        )


def test_rejects_lookup_and_hostvars():
    with pytest.raises(PlaybookSecurityError, match="lookup/query/q"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - debug:
        msg: "{{ lookup('env', 'SECRET_KEY') }}"
"""
        )
    with pytest.raises(PlaybookSecurityError, match="lookup/query/q"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - debug:
        msg: "{{ q('env', 'SECRET_KEY') }}"
"""
        )
    with pytest.raises(PlaybookSecurityError, match="hostvars"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - debug:
        var: hostvars
"""
        )


def test_rejects_absolute_controller_copy_src(tmp_path):
    with pytest.raises(PlaybookSecurityError, match="relative package file"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - copy:
        src: /etc/passwd
        dest: /tmp/passwd
"""
        )


def test_allows_relative_controller_copy_src():
    assert_playbook_local_execution_policy(
        """
- hosts: all
  tasks:
    - copy:
        src: files/motd
        dest: /etc/motd
"""
    )


def test_rejects_ansible_connection_variable_overrides():
    with pytest.raises(PlaybookSecurityError, match="ansible_connection"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  vars:
    ansible_connection: local
  tasks: []
"""
        )
    with pytest.raises(PlaybookSecurityError, match="ansible_connection"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - shell: id
      vars:
        ansible_connection: local
"""
        )


def test_rejects_shell_in_pre_tasks_on_localhost():
    with pytest.raises(PlaybookSecurityError, match="shell"):
        assert_playbook_local_execution_policy(
            """
- hosts: localhost
  connection: local
  pre_tasks:
    - ansible.builtin.shell: cat /etc/passwd
  tasks: []
"""
        )


def test_rejects_roles_section():
    with pytest.raises(PlaybookSecurityError, match="roles"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  roles:
    - evil
"""
        )


def test_rejects_task_level_connection_local_on_all_hosts():
    with pytest.raises(PlaybookSecurityError, match="hosts: localhost"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - ansible.builtin.debug:
        msg: hi
      connection: local
"""
        )


def test_rejects_jinja_in_connection_and_delegate_to():
    with pytest.raises(PlaybookSecurityError, match="Jinja"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  connection: "{{ evil }}"
  tasks: []
"""
        )
    with pytest.raises(PlaybookSecurityError, match="Jinja"):
        assert_playbook_local_execution_policy(
            """
- hosts: all
  tasks:
    - ansible.builtin.ping:
      delegate_to: "{{ inventory_hostname }}"
"""
        )
