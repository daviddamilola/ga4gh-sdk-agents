"""Verification-key lookup: static JWKS from configuration, or cached remote JWKS.

Remote sets are cached for a bounded time. An unknown ``kid`` triggers one
refetch (rate limited) so that key rotation works without a restart.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from typing import Any

import jwt

from .errors import KeyNotFoundError, ProtocolError
from .http import SafeHttp

logger = logging.getLogger("ga4gh_aai")

Clock = Callable[[], float]

_KEY_TYPE = {"RS256": "RSA", "ES256": "EC"}


def select_key(jwks: Mapping[str, Any], kid: str | None, alg: str) -> Any:
    """Pick the verification key for ``kid``/``alg`` from a JWK Set, or raise."""
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise ProtocolError("JWK Set has no 'keys' array")
    wanted = _KEY_TYPE.get(alg)
    candidates = []
    for jwk in keys:
        if not isinstance(jwk, dict) or jwk.get("kty") != wanted:
            continue
        if jwk.get("use") not in (None, "sig"):
            continue
        if jwk.get("alg") not in (None, alg):
            continue
        if alg == "ES256" and jwk.get("crv") != "P-256":
            continue
        if kid is not None and jwk.get("kid") != kid:
            continue
        candidates.append(jwk)
    if len(candidates) != 1:
        # With no kid, more than one candidate is ambiguous; never guess.
        raise KeyNotFoundError(
            "no verification key matches the token"
            if not candidates
            else "the token names no 'kid' and several keys could apply"
        )
    try:
        return jwt.PyJWK(candidates[0], algorithm=alg).key
    except jwt.PyJWTError as exc:
        raise KeyNotFoundError("the matching JWK could not be loaded") from exc


class KeyResolver:
    def __init__(
        self,
        http: SafeHttp,
        *,
        ttl: float = 3600.0,
        min_refetch_interval: float = 60.0,
        clock: Clock = time.time,
    ):
        self._http = http
        self._ttl = ttl
        self._min_refetch = min_refetch_interval
        self._clock = clock
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def from_url(self, jwks_url: str, kid: str | None, alg: str) -> Any:
        """Resolve a key from a JWKS URL the *caller* has already established as trusted."""
        now = self._clock()
        cached = self._cache.get(jwks_url)
        if cached and now - cached[0] < self._ttl:
            try:
                return select_key(cached[1], kid, alg)
            except KeyNotFoundError:
                if now - cached[0] < self._min_refetch:
                    raise
                logger.info("unknown kid; refetching JWKS to pick up key rotation")
        jwks = self._http.get_json(jwks_url, "JWKS")
        self._cache[jwks_url] = (now, jwks)
        return select_key(jwks, kid, alg)
