"""
main.py — FastAPI service demonstrating advanced OAuth2 + JWT patterns

Endpoints
---------
POST /auth/login          OAuth2 password flow  → access + refresh tokens
POST /auth/refresh        Token rotation        → new token pair, old refresh revoked
POST /auth/revoke         Explicit revocation   → blacklist any token by JTI
GET  /auth/me             Who am I?             → no scope needed, just valid JWT

GET  /users               Read all users        → requires scope: read:users
POST /users               Create a user         → requires scope: write:users
DELETE /users/{username}  Delete a user         → requires scope: delete:users
                                                   AND role: admin

GET  /health/cache        Redis connectivity check
"""

from fastapi import Depends, FastAPI, HTTPException, Security, status
from fastapi.security import OAuth2PasswordRequestForm

import app.cache as cache
from app.auth import (
    _remaining_ttl,
    create_token_pair,
    decode_token,
    revoke_jti,
    rotate_refresh_token,
    verify_password,
)
from app.dependencies import get_current_user, get_user_profile, require_roles
from app.models import FAKE_DB, RefreshRequest, RevokeRequest, TokenResponse, UserOut

app = FastAPI(
    title="Advanced OAuth2 + JWT Demo",
    description=(
        "Demonstrates: access/refresh token pairs · custom JWT claims (jti, roles, scopes) "
        "· OAuth2 scopes · refresh token rotation · JTI-based revocation · RBAC · Redis caching"
    ),
    version="2.0.0",
)


# ===========================================================================
# /auth  — token lifecycle
# ===========================================================================

@app.post(
    "/auth/login",
    response_model=TokenResponse,
    summary="OAuth2 Password Flow",
    tags=["auth"],
)
def login(form: OAuth2PasswordRequestForm = Depends()):
    """
    OAuth2 Resource Owner Password Credentials Grant.

    Returns a short-lived **access token** (15 min) and a
    long-lived **refresh token** (7 days).

    Try: alice / secret  →  admin with all scopes
         bob   / hunter2 →  user  with read:users only
    """
    user = FAKE_DB.get(form.username)
    if not user or not verify_password(form.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.disabled:
        raise HTTPException(status_code=400, detail="Account disabled")

    access_token, refresh_token = create_token_pair(
        subject=user.username,
        roles=user.roles,
        scopes=user.scopes,
    )
    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@app.post(
    "/auth/refresh",
    response_model=TokenResponse,
    summary="Refresh Token Rotation",
    tags=["auth"],
)
def refresh(body: RefreshRequest):
    """
    Exchange a refresh token for a brand-new token pair.

    **Rotation**: the submitted refresh token is immediately blacklisted in
    Redis so it can never be reused.  Replay attacks are detected on second use.
    """
    try:
        access_token, refresh_token = rotate_refresh_token(body.refresh_token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@app.post(
    "/auth/revoke",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke any token by JTI",
    tags=["auth"],
)
def revoke(
    body: RevokeRequest,
    _payload: dict = Security(get_current_user, scopes=[]),
):
    """
    Decode the supplied token, blacklist its `jti` in Redis, and evict
    it from the payload cache.  Works for both access and refresh tokens.
    """
    for token_type in ("access", "refresh"):
        try:
            payload = decode_token(body.token, expected_type=token_type)
            break
        except ValueError:
            continue
    else:
        raise HTTPException(status_code=400, detail="Cannot decode token")

    jti = payload.get("jti")
    if jti:
        ttl = _remaining_ttl(payload)
        revoke_jti(jti, ttl)
        cache.delete_token_payload(body.token)


@app.get(
    "/auth/me",
    response_model=UserOut,
    summary="Current user profile (cached)",
    tags=["auth"],
)
def me(profile: UserOut = Depends(get_user_profile)):
    """
    Returns the authenticated user's profile.
    Profile is served from Redis cache after the first request.
    """
    return profile


# ===========================================================================
# /users  — resource endpoints protected by scopes + roles
# ===========================================================================

@app.get(
    "/users",
    response_model=list[UserOut],
    summary="List users",
    tags=["users"],
)
def list_users(
    _payload: dict = Security(get_current_user, scopes=["read:users"]),
):
    """Requires scope **read:users**."""
    return [
        UserOut(
            username=u.username,
            email=u.email,
            roles=u.roles,
            scopes=u.scopes,
        )
        for u in FAKE_DB.values()
    ]


@app.post(
    "/users",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a user (stub)",
    tags=["users"],
)
def create_user(
    _payload: dict = Security(get_current_user, scopes=["write:users"]),
):
    """Requires scope **write:users**."""
    return UserOut(
        username="new_user",
        email="new@example.com",
        roles=["user"],
        scopes=["read:users"],
    )


@app.delete(
    "/users/{username}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a user",
    tags=["users"],
    dependencies=[Depends(require_roles("admin"))],
)
def delete_user(
    username: str,
    _payload: dict = Security(get_current_user, scopes=["delete:users"]),
):
    """Requires scope **delete:users** AND role **admin**."""
    if username not in FAKE_DB:
        raise HTTPException(status_code=404, detail="User not found")
    cache.invalidate_user(username)


# ===========================================================================
# /health  — operational endpoints
# ===========================================================================

@app.get(
    "/health/cache",
    summary="Redis connectivity check",
    tags=["health"],
)
def cache_health():
    """Ping Redis and report status."""
    ok = cache.ping()
    return {
        "redis": "ok" if ok else "unavailable",
        "note":  "App degrades gracefully when Redis is unavailable" if not ok else None,
    }
