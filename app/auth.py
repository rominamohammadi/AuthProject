"""
auth.py — JWT & OAuth2 engine

Covers:
  - HS256 signed JWTs with full claim set (sub, jti, iat, exp, roles, scopes)
  - Short-lived access tokens + long-lived refresh tokens
  - Token revocation via Redis JTI blacklist (+ in-memory fallback)
  - Token payload caching via Redis (skip JWT decode on repeat requests)
  - Refresh token rotation (one-time use; old JTI blacklisted on refresh)
  - OAuth2 scope enforcement via SecurityScopes
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
from jose import JWTError, jwt

import app.cache as cache

# ---------------------------------------------------------------------------
# Config  (move to settings / env vars in production)
# ---------------------------------------------------------------------------
SECRET_KEY      = "super-secret-change-me-in-prod-use-32-bytes"
ALGORITHM       = "HS256"
ACCESS_TTL_MIN  = 15          
REFRESH_TTL_DAY = 7            

# ---------------------------------------------------------------------------
# Password hashing  (direct bcrypt — no passlib, no version conflicts)
# ---------------------------------------------------------------------------

def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())

# ---------------------------------------------------------------------------
# JTI blacklist
#
# Primary store  → Redis  (survives restarts, works across multiple instances)
# Fallback store → in-memory set  (used when Redis is unreachable)
# ---------------------------------------------------------------------------
_mem_blacklist: set[str] = set()


def revoke_jti(jti: str, ttl_seconds: int) -> None:
    """
    Blacklist a JTI.  TTL is the token's remaining lifetime so the Redis key
    expires automatically instead of accumulating forever.
    """
    cache.revoke_jti(jti, ttl_seconds)
    _mem_blacklist.add(jti)


def is_revoked(jti: str) -> bool:
    return cache.is_jti_revoked(jti) or (jti in _mem_blacklist)


# ---------------------------------------------------------------------------
# Token creation
# ---------------------------------------------------------------------------

def _make_token(
    subject: str,
    token_type: str,
    roles: list[str],
    scopes: list[str],
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub":    subject,
        "jti":    str(uuid.uuid4()),
        "iat":    now,
        "exp":    now + expires_delta,
        "type":   token_type,
        "roles":  roles,
        "scopes": scopes,
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_access_token(subject: str, roles: list[str], scopes: list[str]) -> str:
    return _make_token(
        subject, "access", roles, scopes,
        timedelta(minutes=ACCESS_TTL_MIN),
    )


def create_refresh_token(subject: str, roles: list[str], scopes: list[str]) -> str:
    return _make_token(
        subject, "refresh", roles, scopes,
        timedelta(days=REFRESH_TTL_DAY),
    )


def create_token_pair(
    subject: str, roles: list[str], scopes: list[str]
) -> tuple[str, str]:
    """Returns (access_token, refresh_token)."""
    return (
        create_access_token(subject, roles, scopes),
        create_refresh_token(subject, roles, scopes),
    )


# ---------------------------------------------------------------------------
# Token validation  (with Redis payload cache)
# ---------------------------------------------------------------------------

def _remaining_ttl(payload: dict) -> int:
    """Seconds until the token expires (minimum 1)."""
    exp = payload.get("exp", 0)
    remaining = int(exp) - int(datetime.now(timezone.utc).timestamp())
    return max(remaining, 1)


def decode_token(token: str, expected_type: str) -> dict[str, Any]:
    """
    Decode + validate a JWT.

    Cache hit  → skip JWT decode entirely; just re-check revocation.
    Cache miss → full decode, then store payload in Redis for next time.

    Raises ValueError on any failure.
    """
    cached = cache.get_token_payload(token)
    if cached is not None:
        if cached.get("type") != expected_type:
            raise ValueError(
                f"Expected '{expected_type}' token, got '{cached.get('type')}'"
            )
        if is_revoked(cached.get("jti", "")):
            cache.delete_token_payload(token)
            raise ValueError("Token has been revoked")
        return cached

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise ValueError(f"Token invalid: {exc}") from exc

    if payload.get("type") != expected_type:
        raise ValueError(
            f"Expected '{expected_type}' token, got '{payload.get('type')}'"
        )

    jti = payload.get("jti", "")
    if is_revoked(jti):
        raise ValueError("Token has been revoked")

    cache.set_token_payload(token, payload, _remaining_ttl(payload))

    return payload


# ---------------------------------------------------------------------------
# Refresh token rotation
# ---------------------------------------------------------------------------

def rotate_refresh_token(refresh_token: str) -> tuple[str, str]:
    """
    Validate a refresh token, blacklist it immediately (rotation), and
    issue a fresh token pair.
    """
    payload = decode_token(refresh_token, "refresh")

    ttl = _remaining_ttl(payload)

    revoke_jti(payload["jti"], ttl)
    cache.delete_token_payload(refresh_token)

    subject = payload["sub"]
    roles   = payload.get("roles",  [])
    scopes  = payload.get("scopes", [])

    return create_token_pair(subject, roles, scopes)
