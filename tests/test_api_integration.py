from pathlib import Path

from fastapi.testclient import TestClient
from sqlmodel import create_engine

import aegis.api as api
import aegis.db as db
from aegis.config import settings


def test_api_auth_identity_lifecycle_and_scan_queue(tmp_path: Path):
    old_engine = db.engine
    old_values = {name: getattr(settings, name) for name in ("database_url", "api_key", "require_api_key", "auto_migrate_dev", "api_rate_limit_per_minute")}
    db.engine = create_engine(f"sqlite:///{tmp_path / 'integration.db'}", connect_args={"check_same_thread": False})
    settings.database_url = f"sqlite:///{tmp_path / 'integration.db'}"
    settings.api_key = "bootstrap-secret"
    settings.require_api_key = True
    settings.auto_migrate_dev = True
    settings.api_rate_limit_per_minute = 1000
    try:
        with TestClient(api.app) as client:
            bootstrap = {"X-API-Key": "bootstrap-secret"}
            created = client.post("/users", headers=bootstrap, json={"owner_id": "tenant-a"})
            assert created.status_code == 201
            tenant_key = created.json()["api_key"]
            headers = {"X-API-Key": tenant_key, "X-Owner-ID": "tenant-a"}
            target = client.post("/targets", headers=headers,
                                json={"name": "lab", "base_url": "http://localhost:8001", "authorization_confirmed": True})
            assert target.status_code == 201, target.text
            assert "id" in target.json(), target.json()
            scan = client.post("/scans", headers=headers, params={"target_id": target.json()["id"]})
            assert scan.status_code == 201
            started = client.post(f"/scans/{scan.json()['id']}/start", headers=headers)
            assert started.status_code == 202
            cancelled = client.post(f"/scans/{scan.json()['id']}/cancel", headers=headers)
            assert cancelled.status_code == 202
            disabled = client.post("/users/tenant-a/disable", headers=bootstrap)
            assert disabled.status_code == 200
            assert client.get("/targets", headers=headers).status_code == 401
    finally:
        db.engine = old_engine
        for name, value in old_values.items():
            setattr(settings, name, value)
