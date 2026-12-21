"""AAI specification versions and what each one permits.

The differences between versions are data here so that the rest of the SDK
never hard-codes "what a broker does".
"""

from __future__ import annotations

from dataclasses import dataclass

PASSPORT_SCOPE = "ga4gh_passport_v1"
PASSPORT_CLAIM = "ga4gh_passport_v1"
VISA_CLAIM = "ga4gh_visa_v1"

PASSPORT_JWT_TYP = "vnd.ga4gh.passport+jwt"
VISA_JWT_TYP = "vnd.ga4gh.visa+jwt"

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105
PASSPORT_TOKEN_TYPE = "urn:ga4gh:params:oauth:token-type:passport"  # noqa: S105
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105


@dataclass(frozen=True)
class AAIProfile:
    """The subset of AAI behaviour that depends on the specification version."""

    version: str
    #: JWS algorithms a conformant issuer may use. Anything else is rejected.
    signing_algorithms: frozenset[str]
    #: Whether the Passport JWT format and RFC 8693 token exchange exist in this version.
    passport_token_exchange: bool


#: AAI OIDC Profile 1.2 / 1.2.1 (1.2.1 made no normative changes).
AAI_1_2 = AAIProfile(
    version="1.2",
    signing_algorithms=frozenset({"RS256", "ES256"}),
    passport_token_exchange=True,
)

#: Compatibility profile for AAI 1.0 brokers: RS256 only, UserInfo only.
AAI_1_0 = AAIProfile(
    version="1.0",
    signing_algorithms=frozenset({"RS256"}),
    passport_token_exchange=False,
)
