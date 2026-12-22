"""A data service checking a Passport before serving a dataset.

Framework-neutral: call ``authorize`` from your request handler with the value of
the Authorization header. The policy at the bottom is the data holder's, not the SDK's.
"""

from __future__ import annotations

from ga4gh_aai import (
    Clearinghouse,
    TrustedBroker,
    TrustedVisaIssuer,
    TrustPolicy,
    ValidatedPassport,
    errors,
    require_ttl,
)

SERVICE_URL = "https://drs.example.org/ga4gh/drs/v1"
DAC = "https://dac.example.org"

clearinghouse = Clearinghouse(
    TrustPolicy(
        brokers=[TrustedBroker(issuer="https://broker.example.org/oidc")],
        visa_issuers=[
            TrustedVisaIssuer(
                issuer="https://visas.example.org",
                jku=["https://visas.example.org/jwks"],
                trusted_sources=[DAC],
            )
        ],
    ),
    audiences=[SERVICE_URL],
)


def authorize(authorization_header: str, dataset_url: str, session_seconds: float) -> float:
    """Return the time until which access may last, or raise PermissionError."""
    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise PermissionError("missing bearer token")
    try:
        evidence = clearinghouse.validate_passport(token)
    except errors.ValidationError as invalid:
        # The message is safe to log; it contains no token or claim values.
        raise PermissionError(f"passport rejected: {invalid}") from invalid
    return dataset_policy(evidence, dataset_url, session_seconds)


def dataset_policy(evidence: ValidatedPassport, dataset_url: str, session_seconds: float) -> float:
    """This data holder's rule: a grant from our DAC for exactly this dataset."""
    grants = evidence.find("ControlledAccessGrants", value=dataset_url, source=DAC, by="dac")
    if not grants:
        raise PermissionError("no access grant for this dataset")
    try:
        return require_ttl(grants, session_seconds, passport=evidence)
    except errors.PolicyError as too_long:
        raise PermissionError(str(too_long)) from too_long
