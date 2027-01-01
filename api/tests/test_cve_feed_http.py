"""HTTP lifecycle of the customer CVE feed."""

FEED = {
    "format": "secaudit.cve_feed",
    "version": 1,
    "entries": [
        {
            "cve_id": "CVE-2024-1000",
            "requirement_id": "RULE0001",
            "summary": "Rule note",
        }
    ],
}


def test_cve_feed_replace_entry_crud_and_clear(client, admin_headers, operator_headers):
    denied = client.put("/api/v1/cve-feed", headers=operator_headers, json=FEED)
    assert denied.status_code == 403

    replaced = client.put("/api/v1/cve-feed", headers=admin_headers, json=FEED)
    assert replaced.status_code == 200, replaced.text
    body = replaced.json()
    assert body["loaded"] is True
    assert body["entry_count"] == 1
    entry_id = body["entries"][0]["id"]

    listed = client.get("/api/v1/cve-feed", headers=operator_headers)
    assert listed.status_code == 200
    assert listed.json()["entries"][0]["cve_id"] == "CVE-2024-1000"

    added = client.post(
        "/api/v1/cve-feed/entries",
        headers=admin_headers,
        json={"cve_id": "CVE-2024-2000", "profile_name": "linux_ssh", "summary": "Package note"},
    )
    assert added.status_code == 200, added.text
    assert added.json()["entry_count"] == 2

    patched = client.patch(
        f"/api/v1/cve-feed/entries/{entry_id}",
        headers=admin_headers,
        json={"cve_id": "CVE-2024-1000", "requirement_id": "RULE0001", "summary": "Updated"},
    )
    assert patched.status_code == 200, patched.text
    summaries = {item["cve_id"]: item["summary"] for item in patched.json()["entries"]}
    assert summaries["CVE-2024-1000"] == "Updated"

    deleted = client.delete(f"/api/v1/cve-feed/entries/{entry_id}", headers=admin_headers)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["entry_count"] == 1

    cleared = client.delete("/api/v1/cve-feed", headers=admin_headers)
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["loaded"] is False
    assert cleared.json()["entry_count"] == 0
