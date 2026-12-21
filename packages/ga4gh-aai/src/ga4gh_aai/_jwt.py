"""Low-level JWT helpers shared by the client and the validators."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

import jwt

from .errors import (
    ExpiredTokenError,
    InvalidClaimsError,
    InvalidSignatureError,
    MalformedTokenError,
    NotYetValidError,
    UnsupportedAlgorithmError,
)
from .models import UnverifiedJwt
from .profile import AAIProfile

MAX_TOKEN_CHARS = 1024 * 1024


def _segment(data: str) -> dict[str, Any]:
    try:
        decoded = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        value = json.loads(decoded)
    except (ValueError, binascii.Error) as exc:
        raise MalformedTokenError("token segment is not base64url-encoded JSON") from exc
    if not isinstance(value, dict):
        raise MalformedTokenError("token segment is not a JSON object")
    return value


def decode_unverified(token: str) -> UnverifiedJwt:
    """Decode a JWT WITHOUT verifying anything. The result is not a validated credential."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS:
        raise MalformedTokenError("token is not a string of acceptable size")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise MalformedTokenError("token is not a JWS Compact Serialization")
    return UnverifiedJwt(header=_segment(parts[0]), claims=_segment(parts[1]))


def permitted_alg(header: Any, profile: AAIProfile) -> str:
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in profile.signing_algorithms:
        raise UnsupportedAlgorithmError(
            f"signing algorithm is not permitted by AAI {profile.version} "
            f"(allowed: {', '.join(sorted(profile.signing_algorithms))})"
        )
    return alg


def verify_signature(token: str, key: Any, alg: str) -> dict[str, Any]:
    """Verify the JWS signature only; time and claim checks are done by the caller."""
    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=[alg],
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise InvalidSignatureError("signature verification failed") from exc
    except jwt.PyJWTError as exc:
        raise InvalidSignatureError(f"token could not be verified ({type(exc).__name__})") from exc
    if not isinstance(claims, dict):
        raise MalformedTokenError("token payload is not a JSON object")
    return claims


def number(claims: Any, name: str, *, required: bool = True) -> float | None:
    value = claims.get(name)
    if value is None and not required:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidClaimsError(f"claim '{name}' is missing or not a number")
    return float(value)


def string(claims: Any, name: str, *, required: bool = True) -> str | None:
    value = claims.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value:
        raise InvalidClaimsError(f"claim '{name}' is missing or not a string")
    return value


def audiences(claims: Any) -> tuple[str, ...]:
    aud = claims.get("aud")
    if aud is None:
        return ()
    if isinstance(aud, str):
        return (aud,)
    if isinstance(aud, list) and all(isinstance(a, str) for a in aud):
        return tuple(aud)
    raise InvalidClaimsError("claim 'aud' is not a string or list of strings")


def scopes(claims: Any) -> tuple[str, ...]:
    scope = claims.get("scope")
    if scope is None:
        return ()
    if not isinstance(scope, str):
        raise InvalidClaimsError("claim 'scope' is not a space-delimited string")
    return tuple(scope.split())


def check_times(claims: Any, now: float, leeway: float) -> tuple[float, float]:
    """Require ``iat`` and ``exp`` and check them (and ``nbf`` if present). Returns (iat, exp)."""
    exp = number(claims, "exp")
    iat = number(claims, "iat")
    nbf = number(claims, "nbf", required=False)
    assert exp is not None and iat is not None
    if now >= exp + leeway:
        raise ExpiredTokenError("token has expired")
    if iat > now + leeway:
        raise NotYetValidError("token 'iat' is in the future")
    if nbf is not None and nbf > now + leeway:
        raise NotYetValidError("token is not valid yet ('nbf')")
    return iat, exp
