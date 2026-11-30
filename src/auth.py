
"""Supabase ES256 JWT authentication for KRYPTRION Phase II."""

import logging

import jwt

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError

from src.config import settings
from src.identity import get_user_profile


logger = logging.getLogger(__name__)

security = HTTPBearer(auto_error=False)

jwks_client = None


def get_jwks_client():
    """Create the Supabase JWKS client when needed."""

    global jwks_client

    if not settings.SUPABASE_JWKS_URL:
        raise RuntimeError("SUPABASE_JWKS_URL is not configured.")

    if jwks_client is None:
        jwks_client = PyJWKClient(
            settings.SUPABASE_JWKS_URL,
            timeout=5,
            cache_jwk_set=True,
            lifespan=300,
        )

    return jwks_client


def verify_access_token(token: str) -> dict:
    """Verify a JWT signed with the current Supabase ES256 key."""

    if not settings.SUPABASE_JWT_ISSUER:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is not configured.",
        )

    if not isinstance(token, str) or not token.strip():
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token.",
        )

    try:
        header = jwt.get_unverified_header(token)

        if header.get("alg") != "ES256":
            raise HTTPException(
                status_code=401,
                detail="Unsupported authentication token algorithm.",
            )

        signing_key = get_jwks_client().get_signing_key_from_jwt(token)

        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256"],
            audience="authenticated",
            issuer=settings.SUPABASE_JWT_ISSUER,
            options={
                "require": ["exp", "iat", "sub", "iss", "aud"]
            },
        )

        if (
            not isinstance(claims.get("sub"), str)
            or not claims["sub"].strip()
        ):
            raise HTTPException(
                status_code=401,
                detail="Authentication token has no valid user identity.",
            )

        return claims

    except HTTPException:
        raise

    except PyJWKClientConnectionError as error:
        logger.error("Supabase JWKS endpoint is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from error

    except jwt.PyJWTError as error:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired authentication token.",
        ) from error

    except Exception as error:
        logger.error(
            "Unexpected authentication verification failure: %s",
            type(error).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from error


async def get_current_identity(
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Verify the token and retrieve the user's approved profile."""

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication token is required.",
        )

    claims = verify_access_token(credentials.credentials)
    user_id = claims["sub"]

    profile = await get_user_profile(
        access_token=credentials.credentials,
        user_id=user_id,
    )

    return {
        "user_id": user_id,
        "role": profile["role"],
        "account_status": profile["account_status"],
        "claims": claims,
    }
