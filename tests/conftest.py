import asyncio
import os
import httpx
import pytest

BASE = os.getenv("APP_URL", "http://app:8000")


async def _wait_ready(url: str, timeout: float = 60.0):
    deadline = asyncio.get_event_loop().time() + timeout
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            try:
                r = await client.get(f"{url}/openapi.json")
                if r.status_code == 200:
                    return
            except Exception:
                pass
            if asyncio.get_event_loop().time() > deadline:
                raise RuntimeError("app is not ready")
            await asyncio.sleep(1)


@pytest.fixture(scope="session", autouse=True)
async def wait_app():
    await _wait_ready(BASE, timeout=60)
