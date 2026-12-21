"""Trust configuration for the clearinghouse role.

Nothing is trusted unless it is listed here. A Passport Clearinghouse must have
sufficient trust in the Broker, the Visa Issuer *and* the Visa Assertion Source
before a Visa can count as evidence, so all three are configured explicitly.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .errors import ConfigurationError


@dataclass(frozen=True)
class TrustedBroker:
    """A Broker / Passport Issuer whose Passports and access tokens are accepted.

    Keys come from ``static_jwks`` if given, else ``jwks_uri`` if given, else from the
    ``jwks_uri`` in the issuer's own discovery metadata.
    """

    issuer: str
    jwks_uri: str | None = None
    static_jwks: Mapping[str, Any] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class TrustedVisaIssuer:
    """A Visa Issuer, the key locations trusted for it, and the sources it may speak for.

    ``jku`` lists the only ``jku`` header values accepted for this ``iss``; the check
    happens before any request is made. ``static_jwks`` (keys received out of band)
    takes precedence and means ``jku`` is never fetched.

    ``trusted_sources`` are the Visa Assertion Source URLs accepted from this issuer.
    Set ``trust_any_source=True`` only if you trust the issuer to vet every source.

    ``allow_access_token_visas`` enables the legacy Visa Access Token format
    (AAI 1.0 "Embedded Access Token"), whose keys are found through the issuer's
    discovery metadata. It is off by default and proposed for removal upstream.
    """

    issuer: str
    jku: Collection[str] = ()
    static_jwks: Mapping[str, Any] | None = field(default=None, repr=False)
    trusted_sources: Collection[str] = ()
    trust_any_source: bool = False
    allow_access_token_visas: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.jku, str) or isinstance(self.trusted_sources, str):
            raise ConfigurationError("jku and trusted_sources must be collections of URLs")
        if not self.trusted_sources and not self.trust_any_source:
            raise ConfigurationError(
                f"visa issuer {self.issuer}: list trusted_sources, or set "
                "trust_any_source=True to accept every assertion source it signs for"
            )
        if not self.jku and self.static_jwks is None and not self.allow_access_token_visas:
            raise ConfigurationError(
                f"visa issuer {self.issuer}: no way to obtain keys; configure jku or static_jwks"
            )

    def trusts_source(self, source: str) -> bool:
        # URL claims are opaque identifiers: case-sensitive full-string comparison.
        return self.trust_any_source or source in self.trusted_sources


class TrustPolicy:
    def __init__(
        self,
        brokers: Iterable[TrustedBroker] = (),
        visa_issuers: Iterable[TrustedVisaIssuer] = (),
    ):
        self._brokers = {b.issuer: b for b in brokers}
        self._visa_issuers = {v.issuer: v for v in visa_issuers}

    def broker(self, issuer: str) -> TrustedBroker | None:
        return self._brokers.get(issuer)

    def visa_issuer(self, issuer: str) -> TrustedVisaIssuer | None:
        return self._visa_issuers.get(issuer)
