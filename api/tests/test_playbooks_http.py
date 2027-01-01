"""HTTP playbook CRUD, templates, validate, changelog, and run list."""

import uuid

PLAYBOOK = """---
- name: HTTP noop
  hosts: all
  gather_facts: false
  tasks:
    - name: Ping placeholder
      ansible.builtin.debug:
        msg: ok
"""


def test_playbook_http_crud_validate_and_lists(client, admin_headers):
    name = f"pb-http-{uuid.uuid4().hex[:8]}"
    created = client.post(
        "/api/v1/playbooks",
        headers=admin_headers,
        json={"name": name, "content": PLAYBOOK, "platform": "linux"},
    )
    assert created.status_code == 201, created.text
    playbook_id = created.json()["id"]
    try:
        listed = client.get("/api/v1/playbooks", headers=admin_headers)
        assert listed.status_code == 200
        assert any(item["id"] == playbook_id for item in listed.json())

        fetched = client.get(f"/api/v1/playbooks/{playbook_id}", headers=admin_headers)
        assert fetched.status_code == 200, fetched.text

        templates = client.get("/api/v1/playbooks/templates", headers=admin_headers)
        assert templates.status_code == 200, templates.text

        validated = client.post(
            "/api/v1/playbooks/validate",
            headers=admin_headers,
            json={"name": name, "content": PLAYBOOK},
        )
        assert validated.status_code == 200, validated.text
        assert "valid" in validated.json()

        changelog = client.get(f"/api/v1/playbooks/{playbook_id}/changelog", headers=admin_headers)
        assert changelog.status_code == 200, changelog.text
        assert changelog.json() == []

        updated = client.put(
            f"/api/v1/playbooks/{playbook_id}",
            headers=admin_headers,
            json={"description": "lab playbook"},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["description"] == "lab playbook"

        content = client.patch(
            f"/api/v1/playbooks/{playbook_id}/content",
            headers=admin_headers,
            json={"content": PLAYBOOK.replace("ok", "edited")},
        )
        assert content.status_code == 200, content.text

        runs = client.get("/api/v1/playbooks/runs", headers=admin_headers)
        assert runs.status_code == 200, runs.text
    finally:
        deleted = client.delete(f"/api/v1/playbooks/{playbook_id}", headers=admin_headers)
        assert deleted.status_code == 204
