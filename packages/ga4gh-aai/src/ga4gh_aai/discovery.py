"""OIDC Discovery with a bounded-lifetime cache."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .errors import DiscoveryError
from .http import SafeHttp

Clock = Callable[[], float]


@dataclass(frozen=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str | None
    token_endpoint: str | None
    userinfo_endpoint: str | None
    jwks_uri: str | None
    grant_types_supported: tuple[str, ...] | None
    code_challenge_methods_supported: tuple[str, ...] | None
    scopes_supported: tuple[str, ...] | None
    raw: dict[str, Any] = field(repr=False, default_factory=dict)

    def require(self, name: str) -> str:
        value = getattr(self, name)
        if not value:
            raise DiscoveryError(f"issuer metadata for {self.issuer} has no '{name}'")
        return str(value)


def _string_list(raw: dict[str, Any], name: str) -> tuple[str, ...] | None:
    value = raw.get(name)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise DiscoveryError(f"issuer metadata field '{name}' is not a list of strings")
    return tuple(value)


class MetadataProvider:
    """Fetches ``<issuer>/.well-known/openid-configuration`` for issuers the caller trusts.

    Callers must only pass issuers that come from trusted configuration; this class
    does not decide trust, it only refuses metadata that does not belong to the issuer.
    """

    def __init__(self, http: SafeHttp, *, ttl: float = 3600.0, clock: Clock = time.time):
        self._http = http
        self._ttl = ttl
        self._clock = clock
        self._cache: dict[str, tuple[float, ProviderMetadata]] = {}

    def get(self, issuer: str) -> ProviderMetadata:
        cached = self._cache.get(issuer)
        now = self._clock()
        if cached and now - cached[0] < self._ttl:
            return cached[1]
        metadata = self._fetch(issuer)
        self._cache[issuer] = (now, metadata)
        return metadata

    def _fetch(self, issuer: str) -> ProviderMetadata:
        url = issuer.rstrip("/") + "/.well-known/openid-configuration"
        raw = self._http.get_json(url, "discovery")
        if raw.get("issuer") != issuer:
            raise DiscoveryError(
                f"metadata served for {issuer} names a different issuer; "
                "configure the issuer exactly as the provider publishes it"
            )
        endpoints: dict[str, str | None] = {}
        for name in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            value = raw.get(name)
            if value is not None:
                if not isinstance(value, str):
                    raise DiscoveryError(f"issuer metadata field '{name}' is not a string")
                self._http.policy.check(value, name)
            endpoints[name] = value
        return ProviderMetadata(
            issuer=issuer,
            authorization_endpoint=endpoints["authorization_endpoint"],
            token_endpoint=endpoints["token_endpoint"],
            userinfo_endpoint=endpoints["userinfo_endpoint"],
            jwks_uri=endpoints["jwks_uri"],
            grant_types_supported=_string_list(raw, "grant_types_supported"),
            code_challenge_methods_supported=_string_list(raw, "code_challenge_methods_supported"),
            scopes_supported=_string_list(raw, "scopes_supported"),
            raw=raw,
        )
