from fastapi import (
    APIRouter,
    HTTPException,
    status,
    Depends,
    Header,
    Response,
    Path
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.api.deps import get_db, get_current_user
from app.core.config import settings
from app.db.models import User, Session as SessionModel
from app.core.security import (
    hash_password,
    verify_password,
    encode_jwt,
    decode_jwt
)
from app.api.schemas.auth import (
    RegisterIn,
    LoginIn,
    TokenPair,
    RefreshIn,
    LogoutIn,
    SessionOut
)
import datetime as dt
import uuid
import secrets

from typing import Optional
from fastapi import Request

def client_ip(req: Request) -> Optional[str]:
    xf = req.headers.get("x-forwarded-for")
    if xf:
        return xf.split(",")[0].strip()
    return req.client.host if req.client else None


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

@router.post("/register", response_model=TokenPair, status_code=201)
async def register(
        payload: RegisterIn,
        request: Request,
        response: Response,
        db: AsyncSession = Depends(get_db)
):
    exists = await db.scalar(select(User).where(User.email == payload.email))
    if exists:
        raise HTTPException(status_code=409, detail="email already registered")

    user = User(email=payload.email, password_hash=hash_password(payload.password), name=payload.name)
    db.add(user)
    await db.flush()

    family_id = uuid.uuid4()
    access = encode_jwt(str(user.id), ttl=dt.timedelta(minutes=15), extra={"scope": "user:read"})
    refresh = encode_jwt(str(user.id), ttl=dt.timedelta(days=30), extra={"typ": "refresh", "family": str(family_id)})

    payload_refresh = decode_jwt(refresh)

    sess = SessionModel(
        user_id=user.id,
        family_id=family_id,
        refresh_jti=payload_refresh["jti"],
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        device=request.headers.get("x-device"),
    )

    db.add(sess)
    await db.commit()

    max_age = 30 * 24 * 60 * 60
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=secrets.token_urlsafe(32),
        max_age=30 * 24 * 60 * 60,
        httponly=False,  # важливо: JS має читати
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    return TokenPair(access_token=access, refresh_token=refresh)

@router.post("/login", response_model=TokenPair)
async def login(
        payload: LoginIn,
        request: Request,
        response: Response,
        db: AsyncSession = Depends(get_db)
):
    user = await db.scalar(select(User).where(User.email == payload.email))
    if not user or not user.password_hash or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")

    access = encode_jwt(str(user.id), ttl=dt.timedelta(minutes=15), extra={"scope": "user:read"})
    family_id = uuid.uuid4()
    refresh = encode_jwt(str(user.id), ttl=dt.timedelta(days=30), extra={"typ": "refresh", "family": str(family_id)})

    payload_refresh = decode_jwt(refresh)
    sess = SessionModel(
        user_id=user.id,
        family_id=family_id,
        refresh_jti=payload_refresh["jti"],
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        device=request.headers.get("x-device"),
    )

    db.add(sess)
    await db.commit()

    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh,
        max_age=30 * 24 * 60 * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=secrets.token_urlsafe(32),
        max_age=30 * 24 * 60 * 60,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=settings.COOKIE_PATH,
    )

    return TokenPair(access_token=access, refresh_token=refresh)

@router.post("/refresh", response_model=TokenPair)
async def refresh_tokens(
    payload: RefreshIn | None = None,
    request: Request = None,
    response: Response = None,
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    db: AsyncSession = Depends(get_db),
):
    token = (payload.refresh_token if payload and payload.refresh_token
             else request.cookies.get(settings.REFRESH_COOKIE_NAME) if request else None)
    if not token:
        raise HTTPException(status_code=400, detail="refresh token not provided")

    if (payload is None or not payload.refresh_token):
        csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME) if request else None
        if not x_csrf_token or not csrf_cookie or x_csrf_token != csrf_cookie:
            raise HTTPException(status_code=403, detail="CSRF check failed")

    try:
        # data = decode_jwt(payload.refresh_token)
        data = decode_jwt(token)
    except Exception:
        raise HTTPException(status_code=401, detail="invalid refresh token")

    if data.get("typ") != "refresh":
        raise HTTPException(status_code=400, detail="not a refresh token")

    user_id = data.get("sub")
    jti = data.get("jti")
    family = data.get("family")
    if not user_id or not jti:
        raise HTTPException(status_code=401, detail="invalid refresh claims")

    sess = await db.scalar(
        select(SessionModel).where(
            SessionModel.user_id == uuid.UUID(user_id),
            SessionModel.refresh_jti == jti,
            SessionModel.is_active.is_(True),
        )
    )
    if not sess:
        raise HTTPException(status_code=401, detail="refresh revoked or not found")

    access = encode_jwt(user_id, ttl=dt.timedelta(minutes=15), extra={"scope": "user:read"})
    new_refresh = encode_jwt(
        user_id,
        ttl=dt.timedelta(days=30),
        extra={"typ": "refresh", "family": family or str(sess.family_id)},
    )

    if response:
        if response:
            response.set_cookie(
                key=settings.REFRESH_COOKIE_NAME,
                value=new_refresh,
                max_age=30 * 24 * 60 * 60,
                httponly=True,
                secure=settings.COOKIE_SECURE,
                samesite=settings.COOKIE_SAMESITE,
                path=settings.COOKIE_PATH,
            )
            response.set_cookie(
                key=settings.CSRF_COOKIE_NAME,
                value=secrets.token_urlsafe(32),
                max_age=30 * 24 * 60 * 60,
                httponly=False,
                secure=settings.COOKIE_SECURE,
                samesite=settings.COOKIE_SAMESITE,
                path=settings.COOKIE_PATH,
            )

    return TokenPair(access_token=access, refresh_token=new_refresh)

@router.post("/logout", status_code=204)
@router.post("/logout", status_code=204)
async def logout(
    payload: LogoutIn | None = None,
    request: Request = None,
    response: Response = None,
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    db: AsyncSession = Depends(get_db),
):
    token = (payload.refresh_token if payload and payload.refresh_token
             else request.cookies.get(settings.REFRESH_COOKIE_NAME) if request else None)

    if (payload is None or not payload.refresh_token):
        csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME) if request else None
        if not x_csrf_token or not csrf_cookie or x_csrf_token != csrf_cookie:
            if response:
                response.delete_cookie(key=settings.REFRESH_COOKIE_NAME, path=settings.COOKIE_PATH)
                response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path=settings.COOKIE_PATH)
            raise HTTPException(status_code=403, detail="CSRF check failed")

    if response:
        response.delete_cookie(key=settings.REFRESH_COOKIE_NAME, path=settings.COOKIE_PATH)
        response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path=settings.COOKIE_PATH)
    return Response(status_code=204)


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(SessionModel).where(SessionModel.user_id == user.id))).scalars().all()
    return [
        SessionOut(
            id=str(r.id), device=r.device, ip=r.ip,
            is_active=bool(r.is_active), created_at=r.created_at, last_used_at=r.last_used_at
        )
        for r in rows
    ]

@router.delete("/sessions/{session_id}", status_code=204)
async def revoke_session(
    session_id: str = Path(...),
    user=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    s = await db.scalar(
        select(SessionModel).where(
            SessionModel.id == uuid.UUID(session_id),
            SessionModel.user_id == user.id
        )
    )
    if s and s.is_active:
        s.is_active = False
        await db.commit()
    return Response(status_code=204)
