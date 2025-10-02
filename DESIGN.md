# DESIGN — Sales Authenticator

FastAPI-based authentication service for a global “Sales platform.” 
The service delivers email/password auth and social login via **Google OAuth 2.0 / OIDC**, 
short-lived access tokens and long-lived refresh tokens (HttpOnly cookies), 
session tracking, and CORS. The design emphasizes conversion-friendly onboarding, 
security best practices, and production operability.

---

## Goals & Non-Goals

**Goals**
- Seamless onboarding with traditional auth and major social login(s).
- Strong security posture (JWT best practices, CSRF protection, secure OAuth/OIDC).
- SSO across devices via refresh-token sessions and rotation.
- Operable in production: containerized, observable, testable.

**Non-Goals (MVP)**
- Password reset/email delivery.
- Multi-factor authentication (2FA).
- Full device fingerprinting or anomaly detection.
- Multiple social providers beyond Google (extendable).

---

## Architecture Overview

- **FastAPI** (ASGI) application.
- **PostgreSQL** for persistent state (users, sessions).
- **Redis** (optional) for future rate limiting and token blacklists.
- **JWT** with **PyJWT**:
  - **Access token** (short TTL) for API authorization.
  - **Refresh token** (long TTL) stored in **HttpOnly cookie**, rotated and tracked in DB.
- **OIDC (Google)** Authorization Code flow with **state**/**nonce** and `id_token` validation via **google-auth** (JWKS).
- **CORS** configured with allowed origins and credentials.

```text
Browser / Mobile
   |      (CORS + Cookies)
   v
[ FastAPI app ]  <----->  [ Postgres ]
      | \
      |  \-----(optional)----> [ Redis ]   (rate limit / blacklist)
      |
      \----> Google OAuth 2.0 / OIDC endpoints
```
## Data Model (Simplified)

# User
- id: UUID (PK)
- email: citext unique
- password_hash: text | null (null for social-only accounts)
- name: text | null
- is_active: boolean
- created_at: timestamptz

# Session
- id: UUID (PK)
- user_id: UUID (FK users.id)
- family_id: UUID — groups a token “family” (SSO chain per device)
- refresh_jti: UUID — JTI of currently valid refresh token
- ip: inet | text
- user_agent: text | null
- device: text | null (optional client hint)
- created_at: timestamptz
- revoked_at: timestamptz | null

# Indexes
- users(email) unique
- sessions(user_id)
- sessions(family_id)
- sessions(refresh_jti)

# Rationale

- family_id allows revoking an entire device’s chain of refresh tokens (logout-all-on-device).
- refresh_jti enables detection of reuse or rotation anomalies.

## Token Strategy

# Access token (JWT)
- TTL: ~15 minutes
- Claims: sub, iss, aud, iat, nbf, exp, jti, typ="access", scope
- Transport: Authorization: Bearer header

# Refresh token (JWT)
- TTL: ~30 days
- Claims: sub, iss, aud, iat, nbf, exp, jti, typ="refresh", family
- Transport: HttpOnly cookie (e.g., refresh_token), not accessible to JS
- CSRF protection: separate readable cookie csrf_token + header X-CSRF-Token

# Rotation
- On /auth/refresh, a new refresh token with a new jti is minted.
- DB session row updates refresh_jti → mitigates reuse of stolen tokens.
- On /auth/logout, the current refresh_jti (and optionally the whole family) is invalidated.

## Authentication Flows

1) Email/Password

1. Register: POST /api/v1/auth/register
- Hash password with passlib[bcrypt].
- Create user.
- Issue access + refresh (set refresh cookie, set csrf_token).

2. Login: POST /api/v1/auth/login
- Verify bcrypt hash.
- Issue access + refresh (set cookies).

3. Refresh: POST /api/v1/auth/refresh
- Read refresh_token from HttpOnly cookie.
- Require X-CSRF-Token == csrf_token cookie.
- Validate refresh JWT → rotate refresh (jti) → update session row.

4. Logout: POST /api/v1/auth/logout
- CSRF required.
- Invalidate current refresh jti (and optionally the whole family).

2) Google OAuth 2.0 / OIDC

1. Login redirect: GET /api/v1/oauth/google/login
- Generate state/nonce, store as short-lived HttpOnly cookies.
- Redirect to Google Accounts with scope=openid email profile.

2. Callback: GET /api/v1/oauth/google/callback
- Exchange code → tokens.
- Validate id_token with google-auth:
    - Verify signature against Google JWKS.
    - Verify aud, iss, exp (+ small clock skew).
    - Verify nonce (from cookie).
    - Require email_verified=true.
- Upsert user (email-based linking).
- Issue our access + refresh tokens and set cookies.

## API Surface (MVP)
- POST /api/v1/auth/register
- POST /api/v1/auth/login
- POST /api/v1/auth/refresh
- POST /api/v1/auth/logout
- GET /api/v1/auth/sessions
- DELETE /api/v1/auth/sessions/{session_id}
- GET /api/v1/users/me
- GET /api/v1/oauth/google/login
- GET /api/v1/oauth/google/callback

## Security & Compliance

# Passwords
- Hashing via passlib[bcrypt] with adaptive cost.
- No plaintext storage; password never logged.

# JWT Best Practices
- Include iss, aud, iat, nbf, exp, and unique jti.
- typ distinguishes access vs refresh.
- HS256 for MVP (simplicity). For production, prefer RS256/ES256 and managed keys (KMS/Vault).
- Access tokens are short-lived; refresh tokens are rotated and tracked per session.

# CSRF
- Refresh operates via HttpOnly cookie, so it’s a CSRF vector.
- We require X-CSRF-Token header that must match a non-HttpOnly csrf_token cookie.
- This mitigates cross-site requests and aligns with double-submit token pattern.

# CORS
- allow_credentials=True
- Origin allowlist configurable via CORS_ALLOW_ORIGINS.
- Preflight handled with correct Access-Control-* headers.

# OIDC Security
- state protects against CSRF on the OAuth flow.
- nonce binds the id_token to the initiating request, preventing replay.
- id_token strictly validated (signature + iss/aud/exp) with a small clock skew allowance.
- Require email_verified; otherwise reject.

# Common Vulnerabilities
- XSS: API returns JSON only; no HTML templating; recommend CSP/HSTS at reverse-proxy level.
- Brute force: plan to add IP & account-based rate limiting on /auth/login 
(Redis counters + TTL; respond with 429 + Retry-After).
- Token replay: refresh rotation with DB jti check; reuse triggers invalidation and alerts.
- Transport security: Set COOKIE_SECURE=true and enforce HTTPS in production.

# Secrets Management
- All secrets via environment variables. For production, use secret managers 
- (Vault, AWS/GCP Secret Manager) and never bake into images.

## Observability (Production)

# Logging
- Structured logs.
- Include correlation IDs (request ID), user ID where relevant, session IDs (family_id, refresh_jti).
- Audit events: login, logout, refresh, failed login, OIDC callback errors.
- Alerts: elevated 5xx, spike in failed logins or token reuses.

## Deployment & Operations
# Containerization
- Dockerfile for the app.
- docker-compose.yml includes: app, Postgres, Redis, and tests container.

# Networking
- App listens on 0.0.0.0:8000; fronted by a reverse proxy (Nginx/Ingress) in production.

# Migrations
- Use Alembic for schema evolution (MVP can start with initial schema).

# Scalability
- App is stateless; sessions tracked in DB → horizontally scalable.
- Redis for shared state (rate limits / blacklists) across replicas.

# Resilience & Recovery
- Postgres backups & PITR.
- Rotation of JWT keys (if asymmetric) via kid headers and dual-publish windows.

## Testing Strategy
# Integration Tests (requirement)
- Executed in a separate container (tests service).
- Happy-path coverage:
    - register → login → users/me
    - refresh via cookie + CSRF

## Trade-offs & Alternatives
- HS256 vs RS256/ES256: MVP uses HS256 to reduce operational overhead. 
Production should migrate to asymmetric keys for safer rotation and limited blast radius.
- CSRF vs SameSite: We use explicit CSRF token + cookie path; SameSite=lax is set. 
In production, review against frontend’s OAuth redirect patterns.
- Session persistence model: Using DB rows instead of purely stateless refresh gives 
stronger control (revoke/track), at the cost of a DB lookup.

## Assumptions
- HTTPS termination handled by infra; in production COOKIE_SECURE=true.
- Google OAuth in Testing mode; test users whitelisted in the Google Cloud Console.
- Email is used as the primary user identifier across providers (simple linking).