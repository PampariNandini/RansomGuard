import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")
password_hasher = PasswordHash.recommended()
JWT_ALGORITHM = "HS256"
JWT_ISSUER = "ransomguard"
TOKEN_MINUTES = 30


def _secret():
    secret = os.getenv("RG_JWT_SECRET", "")
    if len(secret) < 32:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured securely.",
        )
    return secret


def authenticate(username: str, password: str):
    accounts = [
        (
            os.getenv("RG_ADMIN_USERNAME", "admin"),
            os.getenv("RG_ADMIN_PASSWORD_HASH", ""),
            "admin",
        ),
        (
            os.getenv("RG_ANALYST_USERNAME", "analyst"),
            os.getenv("RG_ANALYST_PASSWORD_HASH", ""),
            "analyst",
        ),
    ]

    for configured_username, password_hash, role in accounts:
        if not password_hash or username != configured_username:
            continue

        try:
            valid = password_hasher.verify(password, password_hash)
        except Exception:
            valid = False

        if valid:
            return {"username": configured_username, "role": role}

    return None


def create_access_token(user: dict):
    secret = _secret()
    now = datetime.now(timezone.utc)

    payload = {
        "sub": user["username"],
        "role": user["role"],
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_MINUTES),
    }

    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)):
    secret = _secret()

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
        )
        username = payload.get("sub")
        role = payload.get("role")

        if not username or role not in {"admin", "analyst"}:
            raise ValueError("Invalid token claims.")

        return {"username": username, "role": role}

    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_role(*allowed_roles):
    def role_dependency(user: dict = Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions.",
            )
        return user

    return role_dependency
