"""PyJWT Bearer verification dependency returning UserContext(user_id, role)."""

from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from pydantic import BaseModel, ConfigDict

from proxy.config import Settings, get_settings

bearer_scheme = HTTPBearer(auto_error=False)


class UserContext(BaseModel):
    """Cryptographically verified identity extracted solely from JWT claims."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str
    role: str


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> UserContext:
    """Validate a bearer token, including issuer, audience, and time claims."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require": ["iss", "aud", "sub", "role", "iat", "exp"]},
        )
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = payload.get("sub")
    role = payload.get("role")
    if not isinstance(user_id, str) or not user_id.strip() or len(user_id) > 128:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT 'sub' claim must be a non-empty string of at most 128 characters.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not isinstance(role, str) or not role.strip() or len(role) > 128:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT 'role' claim must be a non-empty string of at most 128 characters.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return UserContext(user_id=user_id, role=role)
