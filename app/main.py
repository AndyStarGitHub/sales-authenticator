from fastapi import FastAPI

from app.core.config import settings
from app.db.session import engine
from app.db.models import Base
from app.api.routers import (
    auth as auth_router, users as users_router,
    oauth as oauth_router
)
from fastapi.middleware.cors import CORSMiddleware


app = FastAPI(title="Sales Platform Auth Service")
origins = [o.strip() for o in settings.__dict__.get("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]
if not origins:
    # 3000 - LOCAL FRONT FOR DEV ONLY, TO DELETE IN PROD!
    origins = ["http://localhost:3000", "http://127.0.0.1:3000", "http://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,   # потрібно, якщо будуть cookie
    allow_methods=["*"],
    allow_headers=["*"],
)


# Instrumentator().instrument(app).expose(app, include_in_schema=False)

app.include_router(auth_router.router)
app.include_router(users_router.router)
app.include_router(oauth_router.router)


@app.on_event("startup")
async def _startup():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}
