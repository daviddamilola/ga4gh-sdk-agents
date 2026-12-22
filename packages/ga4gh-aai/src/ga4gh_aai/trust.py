"""Trust configuration for the clearinghouse role.

Nothing is trusted unless it is listed here. A Passport Clearinghouse must have
sufficient trust in the Broker, the Visa Issuer *and* the Visa Assertion Source
before a Visa can count as evidence, so all three are configured explicitly.

The models can be built in Python or loaded from a mapping (decoded JSON/YAML)
with ``TrustPolicy.parse(...)``. Invalid configuration raises
:class:`~ga4gh_aai.errors.ConfigurationError`.
"""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import Field, model_validator
from typing_extensions import Self

from ._model import ConfigModel


class TrustedBroker(ConfigModel):
    """A Broker / Passport Issuer whose Passports and access tokens are accepted.

    Keys come from ``static_jwks`` if given, else ``jwks_uri`` if given, else from the
    ``jwks_uri`` in the issuer's own discovery metadata.
    """

    label: ClassVar[str] = "trusted broker"

    issuer: str = Field(min_length=1)
    jwks_uri: str | None = None
    static_jwks: dict[str, Any] | None = Field(default=None, repr=False)


class TrustedVisaIssuer(ConfigModel):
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

    label: ClassVar[str] = "trusted visa issuer"

    issuer: str = Field(min_length=1)
    jku: frozenset[str] = frozenset()
    static_jwks: dict[str, Any] | None = Field(default=None, repr=False)
    trusted_sources: frozenset[str] = frozenset()
    trust_any_source: bool = False
    allow_access_token_visas: bool = False

    @model_validator(mode="after")
    def _explicit_trust(self) -> Self:
        if not self.trusted_sources and not self.trust_any_source:
            raise ValueError(
                "list trusted_sources, or set trust_any_source=True to accept every "
                "assertion source this issuer signs for"
            )
        if not self.jku and self.static_jwks is None and not self.allow_access_token_visas:
            raise ValueError("no way to obtain keys; configure jku or static_jwks")
        return self

    def trusts_source(self, source: str) -> bool:
        # URL claims are opaque identifiers: case-sensitive full-string comparison.
        return self.trust_any_source or source in self.trusted_sources


class TrustPolicy(ConfigModel):
    """Everything a clearinghouse trusts. Issuers are matched by exact string."""

    label: ClassVar[str] = "trust policy"

    brokers: tuple[TrustedBroker, ...] = ()
    visa_issuers: tuple[TrustedVisaIssuer, ...] = ()

    @model_validator(mode="after")
    def _unique_issuers(self) -> Self:
        for entries in (self.brokers, self.visa_issuers):
            issuers = [entry.issuer for entry in entries]
            if len(set(issuers)) != len(issuers):
                raise ValueError("an issuer is listed more than once")
        return self

    def broker(self, issuer: str) -> TrustedBroker | None:
        return next((b for b in self.brokers if b.issuer == issuer), None)

    def visa_issuer(self, issuer: str) -> TrustedVisaIssuer | None:
        return next((v for v in self.visa_issuers if v.issuer == issuer), None)
