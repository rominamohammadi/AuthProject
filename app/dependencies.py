"""
dependencies.py — FastAPI dependency injection for authentication

Two layers of protection:
  1. get_current_user — validates the JWT (with Redis payload cache)
  2. require_scopes   — factory enforcing OAuth2 scopes per route
  3. require_roles    — factory for role-based guards

User profile lookups are cached in Redis (5 min TTL) to avoid hitting the
DB / FAKE_DB on every authenticated request.
"""

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import OAuth2PasswordBearer, SecurityScopes

import app.cache as cache
from app.auth import decode_token
from app.models import FAKE_DB, UserOut

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/auth/login",
    scopes={
        "read:users":   "Read user profiles",
        "write:users":  "Create and update users",
        "delete:users": "Delete users (admin only)",
    },
)


# ---------------------------------------------------------------------------
# Core dependency — validate token, enforce scopes
# ---------------------------------------------------------------------------

def get_current_user(
    security_scopes: SecurityScopes,
    token: str = Depends(oauth2_scheme),
) -> dict:
    """
    Validate the Bearer token (Redis cache → JWT decode fallback).
    Enforce every scope declared on the route via Security().
    """
    auth_value = (
        f'Bearer scope="{security_scopes.scope_str}"'
        if security_scopes.scopes else "Bearer"
    )

    try:
        payload = decode_token(token, expected_type="access")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": auth_value},
        ) from exc

    token_scopes: list[str] = payload.get("scopes", [])
    for required in security_scopes.scopes:
        if required not in token_scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required scope: '{required}'",
                headers={"WWW-Authenticate": auth_value},
            )

    return payload


# ---------------------------------------------------------------------------
# User profile — cached in Redis
# ---------------------------------------------------------------------------

def get_user_profile(
    payload: dict = Security(get_current_user, scopes=[]),
) -> UserOut:
    """
    Return the authenticated user's profile.

    Cache hit  → deserialise from Redis, skip DB lookup.
    Cache miss → load from FAKE_DB, write to Redis.
    """
    username = payload.get("sub", "")

    # ---- Redis cache hit ----------------------------------------------------
    cached = cache.get_user(username)
    if cached is not None:
        return UserOut(**cached)

    # ---- Cache miss — load from DB ------------------------------------------
    record = FAKE_DB.get(username)
    if not record:
        raise HTTPException(status_code=404, detail="User not found")

    out = UserOut(
        username=record.username,
        email=record.email,
        roles=record.roles,
        scopes=record.scopes,
    )

    # Write to Redis for next time
    cache.set_user(username, out.model_dump())

    return out


# ---------------------------------------------------------------------------
# Role guard factory
# ---------------------------------------------------------------------------

def require_roles(*roles: str):
    """
    Dependency factory — enforces that the token carries at least one of
    the given roles.

    Usage:
        @router.delete("/users/{id}", dependencies=[Depends(require_roles("admin"))])
    """
    def _guard(payload: dict = Security(get_current_user, scopes=[])) -> dict:
        token_roles: list[str] = payload.get("roles", [])
        if not any(r in token_roles for r in roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of roles: {list(roles)}",
            )
        return payload
    return _guard
