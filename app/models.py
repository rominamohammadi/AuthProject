"""
models.py — Pydantic schemas + fake user store
"""

from pydantic import BaseModel, field_validator
from app.auth import hash_password


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class RevokeRequest(BaseModel):
    token: str


class UserOut(BaseModel):
    username: str
    email:    str
    roles:    list[str]
    scopes:   list[str]


# ---------------------------------------------------------------------------
# Internal user record (never serialised to the client)
# ---------------------------------------------------------------------------

class UserRecord(BaseModel):
    username:        str
    email:           str
    hashed_password: str
    roles:           list[str]
    scopes:          list[str]
    disabled:        bool = False


# ---------------------------------------------------------------------------
# Fake DB  (dict keyed by username)
# ---------------------------------------------------------------------------

FAKE_DB: dict[str, UserRecord] = {
    "alice": UserRecord(
        username="alice",
        email="alice@example.com",
        hashed_password=hash_password("secret"),
        roles=["admin"],
        scopes=["read:users", "write:users", "delete:users"],
    ),
    "bob": UserRecord(
        username="bob",
        email="bob@example.com",
        hashed_password=hash_password("hunter2"),
        roles=["user"],
        scopes=["read:users"],
    ),
}


def get_user(username: str) -> UserRecord | None:
    return FAKE_DB.get(username)
