import os
import uuid
import pytest
import httpx

BASE = os.getenv("APP_URL", "http://app:8000")


@pytest.mark.asyncio
async def test_refresh_cookie_flow():
    email = f"u_{uuid.uuid4().hex[:8]}@example.com"
    password = "Str0ngP@ss!"
    name = "Demo"

    async with httpx.AsyncClient(base_url=BASE, timeout=10) as client:
        r = await client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "name": name},
        )
        assert r.status_code in (200, 201), r.text

        csrf = client.cookies.get("csrf_token")
        assert csrf, "csrf_token cookie is missing after register"

        r2 = await client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf}
        )
        assert r2.status_code == 200, r2.text
        pair = r2.json()
        assert "access_token" in pair and "refresh_token" in pair
