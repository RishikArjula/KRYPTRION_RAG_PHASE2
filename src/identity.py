
"""Secure Supabase user-profile lookup using the caller's JWT."""

import httpx

from fastapi import HTTPException

from src.access_control import normalize_role
from src.config import settings


async def get_user_profile(
    access_token: str,
    user_id: str,
) -> dict:
    """Retrieve the authenticated user's profile through Supabase RLS."""

    if not isinstance(access_token, str) or not access_token.strip():
        raise HTTPException(
            status_code=401,
            detail="Authentication token is required.",
        )

    if not isinstance(user_id, str) or not user_id.strip():
        raise HTTPException(
            status_code=403,
            detail="User identity is invalid.",
        )

    if not settings.SUPABASE_URL:
        raise HTTPException(
            status_code=503,
            detail="Supabase URL is not configured.",
        )

    if not settings.SUPABASE_PUBLISHABLE_KEY:
        raise HTTPException(
            status_code=503,
            detail="Supabase publishable key is not configured.",
        )

    endpoint = (
        f"{settings.SUPABASE_URL.rstrip('/')}/rest/v1/user_profiles"
    )

    headers = {
        "apikey": settings.SUPABASE_PUBLISHABLE_KEY,
        "Authorization": f"Bearer {access_token}",
    }

    params = {
        "id": f"eq.{user_id}",
        "select": "id,role,account_status",
    }

    try:
        timeout = httpx.Timeout(10.0, connect=5.0)

        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.get(
                endpoint,
                headers=headers,
                params=params,
            )

        if response.status_code in {401, 403}:
            raise HTTPException(
                status_code=403,
                detail="Supabase denied access to the user profile.",
            )

        response.raise_for_status()
        profiles = response.json()

    except HTTPException:
        raise

    except httpx.HTTPError as error:
        raise HTTPException(
            status_code=503,
            detail="Unable to verify the Supabase user profile.",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="Supabase returned an invalid profile response.",
        ) from error

    if not isinstance(profiles, list) or len(profiles) != 1:
        raise HTTPException(
            status_code=403,
            detail="No unique user profile was found.",
        )

    profile = profiles[0]

    if not isinstance(profile, dict):
        raise HTTPException(
            status_code=403,
            detail="Supabase returned an invalid user profile.",
        )

    if profile.get("id") != user_id:
        raise HTTPException(
            status_code=403,
            detail="User profile identity does not match the token.",
        )

    role = normalize_role(profile.get("role"))
    account_status = profile.get("account_status")

    if role is None:
        raise HTTPException(
            status_code=403,
            detail="User role is invalid or unsupported.",
        )

    if account_status != "approved":
        raise HTTPException(
            status_code=403,
            detail="Your KRYPTRION account is not approved.",
        )

    return {
        "id": user_id,
        "role": role,
        "account_status": account_status,
    }

