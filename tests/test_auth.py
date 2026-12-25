from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import HTTPException

from app.security.auth import (
    JWT_ALGORITHM,
    JWT_ISSUER,
    authenticate,
    create_access_token,
    get_current_user,
    password_hasher,
)


SECRET = "test-secret-for-ransomguard-32-characters-minimum"


@pytest.fixture
def auth_environment(monkeypatch):
    monkeypatch.setenv("RG_JWT_SECRET", SECRET)
    monkeypatch.setenv("RG_ADMIN_USERNAME", "admin")
    monkeypatch.setenv(
        "RG_ADMIN_PASSWORD_HASH",
        password_hasher.hash("Admin-Test-Password-123!"),
    )
    monkeypatch.setenv("RG_ANALYST_USERNAME", "analyst")
    monkeypatch.setenv(
        "RG_ANALYST_PASSWORD_HASH",
        password_hasher.hash("Analyst-Test-Password-123!"),
    )


def test_authenticate_valid_admin(auth_environment):
    user = authenticate("admin", "Admin-Test-Password-123!")
    assert user == {"username": "admin", "role": "admin"}


def test_authenticate_valid_analyst(auth_environment):
    user = authenticate("analyst", "Analyst-Test-Password-123!")
    assert user == {"username": "analyst", "role": "analyst"}


def test_authenticate_rejects_wrong_password(auth_environment):
    assert authenticate("admin", "Wrong-Password") is None


def test_authenticate_rejects_unknown_user(auth_environment):
    assert authenticate("unknown", "Some-Password") is None


def test_create_and_validate_access_token(auth_environment):
    token = create_access_token({"username": "admin", "role": "admin"})
    user = get_current_user(token=token)

    assert user == {"username": "admin", "role": "admin"}


def test_rejects_forged_token(auth_environment):
    with pytest.raises(HTTPException) as exc:
        get_current_user(token="this.is.not.a.valid.jwt")

    assert exc.value.status_code == 401


def test_rejects_expired_token(auth_environment):
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": "admin",
            "role": "admin",
            "iss": JWT_ISSUER,
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
        },
        SECRET,
        algorithm=JWT_ALGORITHM,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token)

    assert exc.value.status_code == 401


def test_rejects_wrong_issuer(auth_environment):
    token = jwt.encode(
        {
            "sub": "admin",
            "role": "admin",
            "iss": "untrusted-issuer",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
        },
        SECRET,
        algorithm=JWT_ALGORITHM,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token)

    assert exc.value.status_code == 401


def test_rejects_invalid_role_claim(auth_environment):
    token = jwt.encode(
        {
            "sub": "admin",
            "role": "superuser",
            "iss": JWT_ISSUER,
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
        },
        SECRET,
        algorithm=JWT_ALGORITHM,
    )

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token)

    assert exc.value.status_code == 401


def test_missing_jwt_secret_fails_closed(monkeypatch):
    monkeypatch.delenv("RG_JWT_SECRET", raising=False)

    with pytest.raises(HTTPException) as exc:
        create_access_token({"username": "admin", "role": "admin"})

    assert exc.value.status_code == 503


def test_weak_jwt_secret_fails_closed(monkeypatch):
    monkeypatch.setenv("RG_JWT_SECRET", "too-short")

    with pytest.raises(HTTPException) as exc:
        create_access_token({"username": "admin", "role": "admin"})

    assert exc.value.status_code == 503


def test_missing_password_hash_rejects_login(monkeypatch):
    monkeypatch.setenv("RG_ADMIN_USERNAME", "admin")
    monkeypatch.delenv("RG_ADMIN_PASSWORD_HASH", raising=False)

    assert authenticate("admin", "Any-Password") is None
