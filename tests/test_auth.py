
"""Tests for Supabase ES256 JWT verification."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import HTTPException

from src import auth
from src.config import settings


def create_es256_token(private_key, issuer):
    """Create a short-lived test JWT."""

    now = datetime.now(timezone.utc)

    claims = {
        "sub": str(uuid4()),
        "aud": "authenticated",
        "iss": issuer,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }

    return jwt.encode(
        claims,
        private_key,
        algorithm="ES256",
        headers={"kid": "test-key"},
    )


def test_valid_es256_token(monkeypatch):
    """A correctly signed ES256 token should be accepted."""

    private_key = ec.generate_private_key(ec.SECP256R1())
    issuer = "https://test-project.supabase.co/auth/v1"

    token = create_es256_token(private_key, issuer)

    fake_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda token: SimpleNamespace(
            key=private_key.public_key()
        )
    )

    monkeypatch.setattr(auth, "get_jwks_client", lambda: fake_client)
    monkeypatch.setattr(settings, "SUPABASE_JWT_ISSUER", issuer)

    claims = auth.verify_access_token(token)

    assert claims["iss"] == issuer
    assert claims["aud"] == "authenticated"
    assert claims["sub"]


def test_hs256_token_is_rejected(monkeypatch):
    """Legacy HS256 tokens must not be accepted."""

    token = jwt.encode(
        {
            "sub": str(uuid4()),
            "aud": "authenticated",
            "iss": "https://test-project.supabase.co/auth/v1",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "iat": datetime.now(timezone.utc),
        },
        "test-secret",
        algorithm="HS256",
    )

    with pytest.raises(HTTPException) as error:
        auth.verify_access_token(token)

    assert error.value.status_code == 401
