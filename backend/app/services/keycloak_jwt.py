"""
Keycloak OIDC JWT Verification Service via JWKS (RS256).
Validates signature, issuer, expiry, roles, and auth_time freshness for Step-Up Auth.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt
from jwt import PyJWKClient

from app.config import settings

VALID_ROLES = ("ADMIN", "SUPERVISOR", "TECHNICIAN")
STEP_UP_FRESHNESS_SECONDS = 300


@dataclass
class VerifiedUserContext:
    authenticated: bool = False
    sub: str | None = None
    username: str | None = None
    role: str | None = None
    fresh_step_up: bool = False
    error: str | None = None


_jwks_client: PyJWKClient | None = None


def _get_jwks_client() -> PyJWKClient:
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = PyJWKClient(settings.KEYCLOAK_JWKS_URL, cache_keys=True, lifespan=300)
    return _jwks_client


def verify_bearer_token(auth_header: str | None) -> VerifiedUserContext:
    if not auth_header or not auth_header.startswith("Bearer "):
        return VerifiedUserContext(authenticated=False, error="MISSING_BEARER_TOKEN")

    token = auth_header.removeprefix("Bearer ").strip()
    if not token:
        return VerifiedUserContext(authenticated=False, error="EMPTY_BEARER_TOKEN")

    try:
        signing_key = _get_jwks_client().get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            options={"verify_aud": False, "verify_exp": True, "verify_iss": False},
        )
    except Exception as exc:
        return VerifiedUserContext(authenticated=False, error=f"JWT_INVALID: {exc}")

    iss = payload.get("iss")
    if iss not in settings.expected_issuers_list:
        return VerifiedUserContext(authenticated=False, error=f"JWT_ISSUER_MISMATCH: {iss}")

    realm_roles = payload.get("realm_access", {}).get("roles", [])
    matched_role = next((r for r in VALID_ROLES if r in realm_roles), None)
    if not matched_role:
        return VerifiedUserContext(
            authenticated=False,
            sub=payload.get("sub"),
            username=payload.get("preferred_username"),
            error="NO_VALID_REALM_ROLE",
        )

    auth_time = payload.get("auth_time") or payload.get("iat") or 0
    fresh_step_up = (time.time() - float(auth_time)) <= STEP_UP_FRESHNESS_SECONDS

    return VerifiedUserContext(
        authenticated=True,
        sub=payload.get("sub"),
        username=payload.get("preferred_username"),
        role=matched_role,
        fresh_step_up=fresh_step_up,
        error=None,
    )
