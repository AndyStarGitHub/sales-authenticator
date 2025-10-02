from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "sales-authenticator"
    ENV: str = "dev"

    DATABASE_URL: str = "postgresql+asyncpg://auth:auth@db:5432/auth"
    REDIS_URL: str = "redis://redis:6379/0"

    # Поки ключів RSA може не бути — дозволимо HS256 у дев-режимі.
    JWT_ALG: str = "HS256"  # для дев: HS256
    JWT_SECRET: str = "dev-secret-change-me"  # для HS256

    # Якщо (пізніше) підеш на RS256 — додаси:
    JWT_PRIVATE_KEY: str | None = None
    JWT_PUBLIC_KEY: str | None = None

    JWT_ACCESS_TTL_MIN: int = 15
    JWT_REFRESH_TTL_DAYS: int = 30
    JWT_ISS: str = "sales-platform-auth"
    JWT_AUD: str = "sales-platform-api"

    # OAuth (на потім)
    OAUTH_GOOGLE_CLIENT_ID: str = ""
    OAUTH_GOOGLE_CLIENT_SECRET: str = ""
    OAUTH_FB_CLIENT_ID: str = ""
    OAUTH_FB_CLIENT_SECRET: str = ""
    OAUTH_TW_CLIENT_ID: str = ""
    OAUTH_TW_CLIENT_SECRET: str = ""
    OAUTH_REDIRECT_BASE: str = "http://localhost:8000"

    REFRESH_COOKIE_NAME: str = "refresh_token"
    COOKIE_PATH: str = "/"
    COOKIE_SAMESITE: str = "lax"   # "lax" IS ENOUGH FOR DEV; FOR THE CROSS SITE WITH HTTPS — "none"
    COOKIE_SECURE: bool = False    # IN PROD MUST BE SET True

    CSRF_COOKIE_NAME: str = "csrf_token"
    CSRF_HEADER_NAME: str = "X-CSRF-Token"

    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: str | None = None
    GOOGLE_REDIRECT_URI: str = "http://localhost:8000/api/v1/oauth/google/callback"
    GOOGLE_SCOPE: str = "openid email profile"


settings = Settings()
