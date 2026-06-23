"""
cache.py — Redis caching layer

Three separate concerns, three key namespaces:

  token:payload:{sha256(token)}   Decoded JWT payload (TTL = token's remaining lifetime)
  revoked:jti:{jti}               JTI blacklist entry   (TTL = token's remaining lifetime)
  user:profile:{username}         UserOut JSON          (TTL = 5 min, soft cache)

Graceful degradation:
  If Redis is unreachable any operation falls back silently — the app keeps
  working, just without the cache benefit.  The in-memory blacklist in auth.py
  acts as a last-resort fallback for revocations within the same process.
"""

import hashlib
import json
import logging
import os
from typing import Any

import redis

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------
REDIS_URL        = os.getenv("REDIS_URL", "redis://localhost:6379")
USER_CACHE_TTL   = int(os.getenv("USER_CACHE_TTL",  "300"))   # 5 min

_pool   = redis.ConnectionPool.from_url(REDIS_URL, decode_responses=True)
_client = redis.Redis(connection_pool=_pool)


def ping() -> bool:
    """Return True if Redis is reachable."""
    try:
        return _client.ping()
    except redis.RedisError:
        return False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _tok_key(raw_token: str) -> str:
    """Hashed key — never store the raw JWT in Redis."""
    digest = hashlib.sha256(raw_token.encode()).hexdigest()
    return f"token:payload:{digest}"

def _jti_key(jti: str) -> str:
    return f"revoked:jti:{jti}"

def _user_key(username: str) -> str:
    return f"user:profile:{username}"


# ---------------------------------------------------------------------------
# Token payload cache
# ---------------------------------------------------------------------------

def get_token_payload(raw_token: str) -> dict[str, Any] | None:
    """
    Return cached JWT payload or None on miss / Redis error.
    Skipping JWT signature verification on every request is the main
    performance win here — bcrypt + HMAC-SHA256 decode on each hop adds up.
    """
    try:
        data = _client.get(_tok_key(raw_token))
        return json.loads(data) if data else None
    except redis.RedisError as exc:
        log.warning("Redis get_token_payload failed: %s", exc)
        return None


def set_token_payload(raw_token: str, payload: dict[str, Any], ttl: int) -> None:
    """Cache decoded payload for the token's remaining lifetime."""
    if ttl <= 0:
        return
    try:
        _client.setex(_tok_key(raw_token), ttl, json.dumps(payload))
    except redis.RedisError as exc:
        log.warning("Redis set_token_payload failed: %s", exc)


def delete_token_payload(raw_token: str) -> None:
    """Evict a token from the payload cache (called on explicit revocation)."""
    try:
        _client.delete(_tok_key(raw_token))
    except redis.RedisError as exc:
        log.warning("Redis delete_token_payload failed: %s", exc)


# ---------------------------------------------------------------------------
# JTI blacklist
# ---------------------------------------------------------------------------

def revoke_jti(jti: str, ttl: int) -> None:
    """
    Blacklist a JTI with a TTL equal to the token's remaining lifetime.
    The entry expires automatically — the blacklist never grows unbounded.
    """
    try:
        _client.setex(_jti_key(jti), ttl, "1")
    except redis.RedisError as exc:
        log.warning("Redis revoke_jti failed: %s", exc)


def is_jti_revoked(jti: str) -> bool:
    """Return True if the JTI is in the Redis blacklist."""
    try:
        return _client.exists(_jti_key(jti)) == 1
    except redis.RedisError as exc:
        log.warning("Redis is_jti_revoked failed: %s", exc)
        return False   # fail open — let auth.py's in-memory fallback decide


# ---------------------------------------------------------------------------
# User profile cache
# ---------------------------------------------------------------------------

def get_user(username: str) -> dict | None:
    """Return cached user dict or None."""
    try:
        data = _client.get(_user_key(username))
        return json.loads(data) if data else None
    except redis.RedisError as exc:
        log.warning("Redis get_user failed: %s", exc)
        return None


def set_user(username: str, user_dict: dict) -> None:
    """Cache serialised UserOut for USER_CACHE_TTL seconds."""
    try:
        _client.setex(_user_key(username), USER_CACHE_TTL, json.dumps(user_dict))
    except redis.RedisError as exc:
        log.warning("Redis set_user failed: %s", exc)


def invalidate_user(username: str) -> None:
    """Drop a user from cache (call after profile updates)."""
    try:
        _client.delete(_user_key(username))
    except redis.RedisError as exc:
        log.warning("Redis invalidate_user failed: %s", exc)
