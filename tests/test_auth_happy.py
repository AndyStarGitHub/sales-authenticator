import os
import uuid
import pytest
import httpx

BASE = os.getenv("APP_URL", "http://app:8000")


@pytest.mark.asyncio
async def test_register_login_me():
    email = f"u_{uuid.uuid4().hex[:8]}@example.com"
    password = "Str0ngP@ss!"
    name = "Demo"

    async with httpx.AsyncClient(base_url=BASE, timeout=10) as client:
        r = await client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "name": name},
        )
        assert r.status_code in (200, 201), r.text
        reg = r.json()
        assert "access_token" in reg and "refresh_token" in reg

        r = await client.post(
            "/api/v1/auth/login", json={"email": email, "password": password}
        )
        assert r.status_code == 200, r.text
        acc = r.json()["access_token"]

        r = await client.get(
            "/api/v1/users/me", headers={"Authorization": f"Bearer {acc}"}
        )
        assert r.status_code == 200, r.text
        me = r.json()
        assert me["email"] == email
