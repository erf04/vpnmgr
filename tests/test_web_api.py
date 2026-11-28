"""Integration tests for FastAPI Web Admin Panel endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from vpnmgr.core.db import get_session, init_db, reset_engine
from vpnmgr.core.models import Admin
from vpnmgr.core.security import hash_password
from vpnmgr.web.app import app


@pytest.fixture
async def api_client(tmp_path):
    reset_engine()
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test_api.db'}"
    await init_db(db_url)
    async with get_session(db_url) as session:
        session.add(Admin(username="admin", password_hash=hash_password("secret123")))
        await session.commit()

    with TestClient(app) as client:
        yield client
    reset_engine()


def test_web_panel_crud_flow(api_client: TestClient):
    # Login page renders
    r = api_client.get("/")
    assert r.status_code == 200
    assert "vpnmgr" in r.text

    # Unauthenticated metrics rejected
    assert api_client.get("/api/v1/metrics").status_code == 401

    # Login
    login_res = api_client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "secret123"}
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create multi-user
    create_res = api_client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "username": "bob",
            "account_type": "multi",
            "max_connections": 3,
            "traffic_limit_gb": 25,
            "days": 30,
        },
    )
    assert create_res.status_code == 201
    created = create_res.json()
    assert created["username"] == "bob"
    assert created["max_connections"] == 3
    assert created["ss_uri"].startswith("ss://")
    sub_token = created["sub_token"]

    # Subscription endpoint works publicly
    sub_res = api_client.get(f"/sub/{sub_token}")
    assert sub_res.status_code == 200
    assert len(sub_res.text) > 5

    # Download .ovpn & QR
    ovpn_res = api_client.get("/api/v1/users/bob/ovpn", headers=headers)
    assert ovpn_res.status_code == 200
    assert "auth-user-pass" in ovpn_res.text

    qr_res = api_client.get("/api/v1/users/bob/qr", headers=headers)
    assert qr_res.status_code == 200
    assert qr_res.content.startswith(b"\x89PNG")

    # Metrics & history
    assert api_client.get("/api/v1/metrics", headers=headers).status_code == 200
    assert api_client.get("/api/v1/online", headers=headers).status_code == 200
    assert api_client.get("/api/v1/history", headers=headers).status_code == 200

    # Delete user
    del_res = api_client.delete("/api/v1/users/bob", headers=headers)
    assert del_res.status_code == 200
