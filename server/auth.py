from datetime import datetime, timedelta, timezone
import os
from uuid import UUID

from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pwdlib import PasswordHash

load_dotenv()

JWT_SECRET = os.environ["JWT_SECRET"]
JWT_ALGO = "HS256"

_hasher = PasswordHash.recommended()  # Argon2id when pwdlib[argon2] is installed
_bearer = HTTPBearer()


def hash_pin(pin: str) -> str:
    """Hash a plaintext PIN with Argon2id (salted, memory-hard)."""
    return _hasher.hash(pin)


def verify_pin(pin: str, pin_hash: str) -> bool:
    """Verify a plaintext PIN against a stored Argon2id hash."""
    return _hasher.verify(pin, pin_hash)


def create_access_token(account_id: UUID, ttl_minutes: int = 60) -> str:
    """Issue a signed HS256 JWT binding this caller to their account_id."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(account_id),
        "iat": now,
        "exp": now + timedelta(minutes=ttl_minutes),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def get_current_account(
    creds: HTTPAuthorizationCredentials = Depends(_bearer),
) -> UUID:
    """FastAPI dependency: verify Bearer JWT and return the caller's account_id."""
    try:
        payload = jwt.decode(
            creds.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGO],
        )
        return UUID(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )
