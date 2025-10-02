import datetime as dt
import uuid
import jwt
from passlib.context import CryptContext
from .config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)


def _now() -> dt.datetime:
    return dt.datetime.utcnow()


def _signing_key() -> str:
    alg = settings.JWT_ALG.upper()
    if alg.startswith("HS"):
        assert settings.JWT_SECRET, "JWT_SECRET must be set for HS* algorithms"
        return settings.JWT_SECRET

    assert settings.JWT_PRIVATE_KEY, "JWT_PRIVATE_KEY is required for RS*/ES* algorithms"
    return settings.JWT_PRIVATE_KEY


def _jwt_verify_key() -> str:
    alg = settings.JWT_ALG.upper()
    if alg.startswith("HS"):
        assert settings.JWT_SECRET, "JWT_SECRET must be set for HS* algorithms"
        return settings.JWT_SECRET

    assert settings.JWT_PUBLIC_KEY, "JWT_PUBLIC_KEY is required for RS*/ES* algorithms"
    return settings.JWT_PUBLIC_KEY


def encode_jwt(
        sub: str,
        *,
        ttl: dt.timedelta,
        extra: dict | None = None
) -> str:
    now = int(_now().timestamp())
    payload = {
        "sub": sub,
        "iss": settings.JWT_ISS,
        "aud": settings.JWT_AUD,
        "iat": now,
        "nbf": now,
        "exp": int((_now() + ttl).timestamp()),
        "jti": str(uuid.uuid4()),
        "typ": "access",
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, _signing_key(), algorithm=settings.JWT_ALG)


def decode_jwt(token: str) -> dict:
    return jwt.decode(
        token,
        _jwt_verify_key(),
        algorithms=[settings.JWT_ALG],
        audience=settings.JWT_AUD,
        issuer=settings.JWT_ISS,
        options={"require": ["exp", "iat", "nbf", "iss", "aud", "jti"]},
        leeway=30,
    )
