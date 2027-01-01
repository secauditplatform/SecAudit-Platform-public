"""HTTP MFA verify, demo gates, logout, and audit log list/export/overview."""


def test_mfa_verify_rejects_bad_token(client):
    response = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_token": "not-a-token", "code": "000000"},
    )
    assert response.status_code == 401, response.text


def test_demo_login_disabled_and_logout(client, admin_headers):
    demo = client.post("/api/v1/auth/demo")
    assert demo.status_code == 403, demo.text

    demo_logout = client.post("/api/v1/auth/demo/logout", headers=admin_headers)
    assert demo_logout.status_code == 204, demo_logout.text

    logout = client.post("/api/v1/auth/logout", headers=admin_headers)
    assert logout.status_code == 204, logout.text


def test_audit_logs_list_export_and_overview(client, admin_headers):
    listed = client.get("/api/v1/audit-logs", headers=admin_headers)
    assert listed.status_code == 200, listed.text
    assert "items" in listed.json()

    csv_export = client.get("/api/v1/audit-logs/export", headers=admin_headers)
    assert csv_export.status_code == 200, csv_export.text
    assert "text/csv" in csv_export.headers.get("content-type", "")

    json_export = client.get(
        "/api/v1/audit-logs/export",
        headers=admin_headers,
        params={"format": "json"},
    )
    assert json_export.status_code == 200, json_export.text

    overview = client.get("/api/v1/audit-logs/overview", headers=admin_headers)
    assert overview.status_code == 200, overview.text
