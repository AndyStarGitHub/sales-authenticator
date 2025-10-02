# Sales Authenticator

FastAPI-based authentication service for a **Sales platform**: 
email/password and **Google OAuth 2.0 / OIDC**, 
short-lived access tokens, long-lived refresh tokens in **HttpOnly cookies**, 
session tracking, and CORS. 
Designed for conversion-friendly onboarding and secure, 
production-ready patterns.

## Features

- **Email / password** authentication with secure hashing (**bcrypt** via `passlib`).
- **Google OAuth 2.0 / OIDC** (Authorization Code flow with **state**/**nonce**, `id_token` signature validation using Google JWKS via `google-auth`).
- **JWT** with **PyJWT**:
  - **Access** token (short TTL, e.g., 15 min).
  - **Refresh** token (long TTL, e.g., 30 days), rotated and tracked in DB.
- **HttpOnly refresh cookie** + **CSRF** protection via `X-CSRF-Token` header.
- **Session model** (tracks refresh **jti** and session **family_id** for SSO across devices).
- **CORS** with allowlist & credentials.

---

## Quick Start

### Prerequisites

- Docker Desktop / Docker Engine with **Docker Compose**
- (Optional) GNU **Make**

### Environment

Copy the example and adjust values:

```bash
cp .env.example .env

Minimum you need to set in .env:
# Database & cache
DATABASE_URL=postgresql+asyncpg://auth:auth@db:5432/auth
REDIS_URL=redis://redis:6379/0

# JWT
JWT_SECRET=
JWT_ALG=HS256
JWT_ISS=sales-platform-auth
JWT_AUD=sales-platform-api

# Cookies / CSRF
REFRESH_COOKIE_NAME=refresh_token
CSRF_COOKIE_NAME=csrf_token
COOKIE_SECURE=false         # true in prod (HTTPS)
COOKIE_SAMESITE=lax
COOKIE_PATH=/

# CORS
CORS_ALLOW_ORIGINS=http://localhost:3000

# Google OAuth (OIDC)
GOOGLE_CLIENT_ID=<from Google Cloud>
GOOGLE_CLIENT_SECRET=<from Google Cloud>
GOOGLE_REDIRECT_URI=http://localhost:8000/api/v1/oauth/google/callback
GOOGLE_SCOPE=openid email profile
```

### Run

# Docker Compose
docker compose up -d --build

Swagger UI: http://localhost:8000/docs

### Stop & Clean

docker compose down -v

### Endpoints (summary)

- POST /api/v1/auth/register → create user (email, password, name) → returns access + refresh (+ sets cookies)
- POST /api/v1/auth/login → returns access + refresh (+ sets cookies)
- POST /api/v1/auth/refresh → uses refresh cookie + X-CSRF-Token → returns a rotated pair
- POST /api/v1/auth/logout → invalidates current refresh (cookie + CSRF), 204 No Content
- GET /api/v1/auth/sessions → list active sessions (requires Bearer access)
- DELETE /api/v1/auth/sessions/{session_id} → revoke session (Bearer)
- GET /api/v1/users/me → profile (Bearer)
- GET /api/v1/oauth/google/login → 302 to Google + sets temporary oidc_state & oidc_nonce cookies

### Cookies & CSRF

- Refresh is set/accepted via HttpOnly cookie only.
- CSRF: for /auth/refresh and /auth/logout, pass X-CSRF-Token header equal to the value in the readable csrf_token cookie.

### Integration Tests (separate container)

# build the tests image and run
docker compose build tests
docker compose run --rm tests

The suite covers happy path:
- register → login → users/me
- refresh via cookie + CSRF

### Security Highlights

- Passwords: passlib[bcrypt] (adaptive cost).
- JWT: iss, aud, iat/nbf/exp, jti, typ=access|refresh, scope.
- MVP uses HS256; production should migrate to RS256/ES256 with managed keys (KMS/Vault).
- Refresh & CSRF: HttpOnly refresh cookie + header X-CSRF-Token; rotation and DB tracking (jti, family_id).
- OIDC: state + nonce stored in HttpOnly cookies; id_token validated against Google JWKS (google-auth) including iss/aud/exp, with small clock skew allowance.
- CORS: allowlist enforced with credentials.
- Operational: structured logs, and clear plan for rate limiting and tracing.
