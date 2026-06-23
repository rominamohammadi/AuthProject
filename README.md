[README.md](https://github.com/user-attachments/files/29266566/README.md)
# Advanced OAuth2 + JWT Demo

A FastAPI reference implementation of token-based authentication: JWT access/refresh tokens, OAuth2 scopes, role-based access control (RBAC), refresh token rotation, JTI-based revocation, and Redis-backed caching.

## Features

- **HS256-signed JWTs** with a full claim set: `sub`, `jti`, `iat`, `exp`, `type`, `roles`, `scopes`
- **Short-lived access tokens** (15 min) + **long-lived refresh tokens** (7 days)
- **Refresh token rotation** — every refresh token is one-time use; reusing one is detected and rejected
- **Token revocation** via a Redis JTI blacklist, with an in-memory fallback if Redis is unreachable
- **Token payload caching** in Redis — skips re-verifying the JWT signature on repeat requests
- **OAuth2 scope enforcement** via FastAPI `SecurityScopes`
- **Role-based guards** (`require_roles`) stackable on top of scope checks
- **User profile caching** in Redis (5 min TTL)
- **Graceful degradation** — the app keeps working (without the cache benefit) if Redis goes down

## Stack

- FastAPI
- `python-jose` (HS256 JWT)
- `bcrypt` (password hashing)
- Redis 7
- Docker / Docker Compose

## Project Structure

```
app/
├── auth.py          # JWT creation/decoding, password hashing, JTI revocation
├── cache.py         # All Redis access: token cache, blacklist, user cache
├── dependencies.py  # FastAPI auth dependencies (token validation, scopes, roles)
├── main.py          # API routes
└── models.py        # Pydantic schemas + fake in-memory user store
```

## Getting Started

### Run with Docker Compose (recommended)

```bash
docker compose up --build
```

This starts two containers:
- `api` — the FastAPI app on `http://localhost:8000`
- `redis` — Redis 7 on `localhost:6379`, with a healthcheck gating the app's startup and a named volume so data survives restarts

Interactive API docs: `http://localhost:8000/docs`

### Run locally without Docker

```bash
pip install -r requirements.txt
export REDIS_URL=redis://localhost:6379   # point at a running Redis instance
uvicorn app.main:app --reload
```

## Test Accounts

| Username | Password  | Roles   | Scopes                                   |
|----------|-----------|---------|-------------------------------------------|
| `alice`  | `secret`  | admin   | `read:users`, `write:users`, `delete:users` |
| `bob`    | `hunter2` | user    | `read:users`                              |

## API Reference

### Auth

| Method | Path            | Auth required        | Description                                      |
|--------|-----------------|-----------------------|---------------------------------------------------|
| POST   | `/auth/login`   | username + password   | OAuth2 password grant → access + refresh tokens   |
| POST   | `/auth/refresh` | valid refresh token    | Rotates refresh token → new token pair            |
| POST   | `/auth/revoke`  | valid access token     | Blacklists any token (access or refresh) by JTI   |
| GET    | `/auth/me`      | valid access token     | Returns the caller's profile (Redis-cached)       |

### Users

| Method | Path                | Required scope  | Required role | Description        |
|--------|---------------------|------------------|----------------|---------------------|
| GET    | `/users`            | `read:users`     | —              | List all users      |
| POST   | `/users`            | `write:users`    | —              | Create a user (stub)|
| DELETE | `/users/{username}` | `delete:users`   | `admin`        | Delete a user       |

### Health

| Method | Path            | Description               |
|--------|-----------------|----------------------------|
| GET    | `/health/cache` | Checks Redis connectivity  |

## Example Flow

```bash
# 1. Log in
curl -X POST http://localhost:8000/auth/login \
  -d "username=alice&password=secret"
# → { "access_token": "...", "refresh_token": "...", "token_type": "bearer" }

# 2. Call a protected endpoint
curl http://localhost:8000/users \
  -H "Authorization: Bearer <access_token>"

# 3. Refresh before the access token expires
curl -X POST http://localhost:8000/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "<refresh_token>"}'
# → new token pair; the old refresh token is now blacklisted

# 4. Revoke a token early (logout)
curl -X POST http://localhost:8000/auth/revoke \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{"token": "<token_to_revoke>"}'
```

## Redis Key Namespaces

| Key pattern                     | Purpose                                  | TTL                          |
|----------------------------------|-------------------------------------------|-------------------------------|
| `token:payload:{sha256(token)}`  | Cached decoded JWT payload                | token's remaining lifetime    |
| `revoked:jti:{jti}`              | Revocation blacklist entry                | token's remaining lifetime    |
| `user:profile:{username}`        | Cached `UserOut` JSON                     | 5 minutes (configurable)      |

Inspect them directly:

```bash
docker compose exec redis redis-cli KEYS '*'
docker compose exec redis redis-cli TTL "revoked:jti:<some-jti>"
```

## Configuration

Set via environment variables (see `docker-compose.yml`):

| Variable         | Default                   | Description                          |
|-------------------|----------------------------|----------------------------------------|
| `REDIS_URL`       | `redis://localhost:6379`  | Redis connection string               |
| `USER_CACHE_TTL`  | `300`                      | User profile cache TTL, in seconds    |

## Known Limitations

- `SECRET_KEY` is hardcoded in `app/auth.py` — move it to an environment variable before any real deployment.
- `FAKE_DB` is an in-memory dict — user data resets on every restart. Swap in a real database (e.g. via SQLAlchemy) for production use.
- The password grant flow (sending raw username/password to the server) is used here for demo simplicity; consider Authorization Code + PKCE for real-world client apps.
