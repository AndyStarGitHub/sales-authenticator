import logging
import uuid

import httpx
import jwt as pyjwt
from fastapi import (
    APIRouter,
    Response,
    Request,
    HTTPException,
    Query
)
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.api.schemas.auth import TokenPair
from app.core.config import settings
import secrets
import urllib.parse as up
import datetime as dt

from app.core.security import encode_jwt, decode_jwt
from app.db.session import async_session_maker
from ...db.models import User, Session as SessionModel

from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_requests

logger = logging.getLogger("oauth")

router = APIRouter(prefix="/api/v1/oauth", tags=["oauth"])

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"

def _client_ip(req: Request) -> str | None:
    xf = req.headers.get("x-forwarded-for")
    if xf:
        return xf.split(",")[0].strip()
    return req.client.host if req and req.client else None

def _set_temp_cookie(resp: Response, name: str, value: str, max_age: int = 300):
    resp.set_cookie(
        key=name,
        value=value,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

@router.get("/google/login")
async def google_login(request: Request):
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_REDIRECT_URI:
        raise HTTPException(status_code=500, detail="Google OAuth is not configured")

    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": settings.GOOGLE_SCOPE,
        "state": state,
        "nonce": nonce,
        # корисні опції для dev, щоб отримати refresh від Google:
        "access_type": "offline",
        "prompt": "consent",
    }
    url = GOOGLE_AUTH_URL + "?" + up.urlencode(params)

    resp = RedirectResponse(url=url, status_code=302)
    _set_temp_cookie(resp, "oidc_state", state)
    _set_temp_cookie(resp, "oidc_nonce", nonce)
    return resp

@router.get("/google/callback", response_model=TokenPair)
async def google_callback(
    request: Request,
    code: str = Query(...),
    state: str = Query(...),
):
    state_cookie = request.cookies.get("oidc_state")
    nonce_cookie = request.cookies.get("oidc_nonce")
    if not state_cookie or state_cookie != state:
        raise HTTPException(status_code=400, detail="invalid state")

    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise HTTPException(status_code=500, detail="Google OAuth is not configured")

    data = {
        "code": code,
        "client_id": settings.GOOGLE_CLIENT_ID,
        "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "grant_type": "authorization_code",
    }

    async with httpx.AsyncClient(timeout=10) as client:
        token_res = await client.post(GOOGLE_TOKEN_URL, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    if token_res.status_code != 200:
        raise HTTPException(status_code=400, detail="token exchange failed")

    tok = token_res.json()
    id_token = tok.get("id_token")
    if not id_token:
        raise HTTPException(status_code=400, detail="no id_token")

    try:
        raw_claims = pyjwt.decode(id_token,
                                  options={"verify_signature": False, "verify_aud": False, "verify_iss": False})
        logger.warning("OIDC id_token raw claims: %s", {k: raw_claims.get(k) for k in (
        "iss", "aud", "azp", "sub", "email", "email_verified", "iat", "exp", "nonce")})
    except Exception as e_raw:
        logger.error(
            "Cannot decode id_token even without signature: %s",
            e_raw
        )

    try:
        req = google_requests.Request()
        claims = google_id_token.verify_oauth2_token(
            id_token,
            req,
            settings.GOOGLE_CLIENT_ID,
            clock_skew_in_seconds=60,
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"invalid id_token: {e}")

    if not nonce_cookie or claims.get("nonce") != nonce_cookie:
        raise HTTPException(status_code=400, detail="invalid nonce")

    if claims.get("iss") not in ("https://accounts.google.com", "accounts.google.com"):
        raise HTTPException(status_code=400, detail="iss mismatch")
    if claims.get("aud") != settings.GOOGLE_CLIENT_ID:
        raise HTTPException(status_code=400, detail="aud mismatch")

    email = claims.get("email")
    email_verified = claims.get("email_verified", False)
    name = claims.get("name")
    sub = claims.get("sub")
    if not email or not email_verified:
        raise HTTPException(status_code=400, detail="email not verified")

    async with async_session_maker() as db:  # type: AsyncSession
        user = await db.scalar(select(User).where(User.email == email))

        if not user:
            user = User(
                email=email,
                name=name,
                password_hash=None,
                is_active=True
            )
            db.add(user)
            await db.flush()

        family_id = uuid.uuid4()
        access = encode_jwt(
            str(user.id),
            ttl=dt.timedelta(minutes=15),
            extra={"scope": "user:read"}
        )
        refresh = encode_jwt(
            str(user.id),
            ttl=dt.timedelta(days=30),
            extra={"typ": "refresh", "family": str(family_id)}
        )

        payload_refresh = decode_jwt(refresh)
        sess = SessionModel(
            user_id=user.id,
            family_id=family_id,
            refresh_jti=payload_refresh["jti"],
            ip=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            device=request.headers.get("x-device"),
        )
        db.add(sess)
        await db.commit()

    resp = Response(
        content=TokenPair(
            access_token=access,
            refresh_token=refresh).model_dump_json(),
        media_type="application/json",
        status_code=200,
    )

    resp.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh,
        max_age=30 * 24 * 60 * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    resp.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=secrets.token_urlsafe(32),
        max_age=30 * 24 * 60 * 60,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    resp.delete_cookie("oidc_state", path=settings.COOKIE_PATH)
    resp.delete_cookie("oidc_nonce", path=settings.COOKIE_PATH)
    return resp
