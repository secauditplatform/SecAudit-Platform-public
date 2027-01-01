"""HTTP Audit Map read, layout, confirmed service, and edge."""

import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Host


def _seed():
    suffix = uuid.uuid4().hex[:8]
    engine = create_engine(settings.database_url_sync)
    with Session(engine) as db:
        left = Host(name=f"map-a-{suffix}", hostname=f"10.8.0.{int(suffix[:2], 16) % 200 + 1}", is_active=True)
        right = Host(name=f"map-b-{suffix}", hostname=f"10.8.1.{int(suffix[2:4], 16) % 200 + 1}", is_active=True)
        db.add_all([left, right])
        db.commit()
        ids = {"engine": engine, "left": left.id, "right": right.id}
    return ids


def _cleanup(ids):
    engine = ids["engine"]
    with Session(engine) as db:
        for host_id in (ids["left"], ids["right"]):
            host = db.get(Host, host_id)
            if host is not None:
                db.delete(host)
        db.commit()
    engine.dispose()


def test_audit_map_layout_service_and_edge(client, admin_headers):
    ids = _seed()
    try:
        mapped = client.get("/api/v1/audit-map", headers=admin_headers)
        assert mapped.status_code == 200, mapped.text
        assert "groups" in mapped.json()

        layout = client.put(
            "/api/v1/audit-map/layout",
            headers=admin_headers,
            json={"view": "network", "positions": [{"host_id": ids["left"], "x": 10, "y": 20}]},
        )
        assert layout.status_code == 200, layout.text

        service = client.post(
            "/api/v1/audit-map/services",
            headers=admin_headers,
            json={"host_id": ids["left"], "port": 22},
        )
        assert service.status_code == 200, service.text
        service_id = service.json()["id"]
        assert service.json()["port"] == 22

        edge = client.post(
            "/api/v1/audit-map/edges",
            headers=admin_headers,
            json={
                "source_host_id": ids["left"],
                "source_port": 22,
                "target_host_id": ids["right"],
                "target_port": 22,
            },
        )
        assert edge.status_code == 200, edge.text
        edge_id = edge.json()["id"]

        gone_edge = client.delete(f"/api/v1/audit-map/edges/{edge_id}", headers=admin_headers)
        assert gone_edge.status_code == 204
        gone_service = client.delete(f"/api/v1/audit-map/services/{service_id}", headers=admin_headers)
        assert gone_service.status_code == 204
    finally:
        _cleanup(ids)
