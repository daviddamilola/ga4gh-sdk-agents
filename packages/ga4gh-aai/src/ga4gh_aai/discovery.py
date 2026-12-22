"""OIDC Discovery with a bounded-lifetime cache."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, ClassVar

from pydantic import Field, model_validator

from ._model import ErrorType, WireModel
from .errors import DiscoveryError
from .http import SafeHttp

Clock = Callable[[], float]


class ProviderMetadata(WireModel):
    """The parts of an OIDC discovery document the SDK uses; ``raw`` holds all of it."""

    error_type: ClassVar[ErrorType] = DiscoveryError
    label: ClassVar[str] = "issuer metadata"

    issuer: str
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    userinfo_endpoint: str | None = None
    jwks_uri: str | None = None
    grant_types_supported: tuple[str, ...] | None = Field(default=None, strict=False)
    code_challenge_methods_supported: tuple[str, ...] | None = Field(default=None, strict=False)
    scopes_supported: tuple[str, ...] | None = Field(default=None, strict=False)
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)

    @model_validator(mode="before")
    @classmethod
    def _keep_raw(cls, data: Any) -> Any:
        if isinstance(data, dict) and "raw" not in data:
            return {**data, "raw": dict(data)}
        return data

    def require(self, name: str) -> str:
        value = getattr(self, name)
        if not value:
            raise DiscoveryError(f"issuer metadata for {self.issuer} has no '{name}'")
        return str(value)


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
        metadata = ProviderMetadata.parse(raw)
        for name in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            value = getattr(metadata, name)
            if value is not None:
                self._http.policy.check(value, name)
        return metadata
