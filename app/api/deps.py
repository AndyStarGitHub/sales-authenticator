from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.core.security import decode_jwt
from app.db.session import async_session_maker
from app.db.models import User
import uuid

bearer = HTTPBearer(auto_error=True)


async def get_db() -> AsyncSession:
    async with async_session_maker() as s:
        yield s


async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer),
    db: AsyncSession = Depends(get_db),
) -> User:
    token = creds.credentials
    try:
        data = decode_jwt(token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid token"
        )

    if data.get("typ") == "refresh":
        raise HTTPException(
            status_code=401,
            detail="refresh token not allowed"
        )

    sub = data.get("sub")
    if not sub:
        raise HTTPException(
            status_code=401,
            detail="invalid token subject"
        )

    user = await db.scalar(
        select(User).where(User.id == uuid.UUID(sub), User.is_active.is_(True))
    )
    if not user:
        raise HTTPException(status_code=401, detail="user not found or inactive")
    return user
