"""Typed errors.

Every failure the SDK can produce is a subclass of :class:`AAIError`. Messages
never contain token material, secrets or claim values that may be sensitive.
"""

from __future__ import annotations


class AAIError(Exception):
    """Base class for every error raised by this SDK."""


# --- configuration -----------------------------------------------------------


class ConfigurationError(AAIError):
    """The SDK was configured in a way that cannot be made safe or meaningful."""


class InsecureTransportError(ConfigurationError):
    """A URL is not HTTPS and its host was not explicitly allowed to be insecure."""


# --- network and protocol ----------------------------------------------------


class NetworkError(AAIError):
    """The remote endpoint could not be reached or did not answer usefully."""


class ProtocolError(AAIError):
    """A provider answered, but not in the way the specifications require."""


class DiscoveryError(ProtocolError):
    """OIDC discovery metadata is missing, malformed or inconsistent."""


class UnsupportedFeatureError(AAIError):
    """The provider (or the selected AAI profile) does not support the requested feature."""


# --- authentication (client role) -------------------------------------------


class AuthenticationError(AAIError):
    """The client could not obtain or use credentials."""


class OAuthError(AuthenticationError):
    """An OAuth 2.0 error response (RFC 6749 section 5.2) from the provider."""

    def __init__(self, error: str, description: str | None = None, status: int | None = None):
        self.error = error
        self.description = description
        self.status = status
        detail = f": {description}" if description else ""
        super().__init__(f"provider returned OAuth error '{error}'{detail}")


class StateMismatchError(AuthenticationError):
    """The authorization response does not belong to the request that was started."""


class NotAuthenticatedError(AuthenticationError):
    """No tokens are available; the user has to authenticate first."""


class TokenExpiredError(AuthenticationError):
    """The access token has expired and could not be refreshed."""


class InsufficientScopeError(AuthenticationError):
    """The access token is not a Passport-Scoped Access Token."""


class TokenAudienceError(AuthenticationError):
    """A token was about to be sent to a destination it is not intended for."""


# --- validation (clearinghouse role) ----------------------------------------


class ValidationError(AAIError):
    """A credential failed validation and must not be used as evidence."""


class MalformedTokenError(ValidationError):
    """The token is not a well-formed JWS Compact Serialization JWT."""


class UnsupportedAlgorithmError(ValidationError):
    """The signing algorithm is not permitted by the selected AAI profile."""


class UntrustedIssuerError(ValidationError):
    """The issuer is not in the configured trust policy."""


class UntrustedKeySourceError(ValidationError):
    """The ``jku`` is not trusted for the token's issuer. No request was made to it."""


class UntrustedSourceError(ValidationError):
    """The Visa Assertion Source is not trusted for this Visa Issuer."""


class KeyNotFoundError(ValidationError):
    """No usable verification key was found for the token."""


class InvalidSignatureError(ValidationError):
    """The signature does not verify."""


class ExpiredTokenError(ValidationError):
    """The token is past its ``exp``."""


class NotYetValidError(ValidationError):
    """The token's ``iat`` or ``nbf`` is in the future."""


class InvalidAudienceError(ValidationError):
    """The token is not intended for this recipient."""


class InvalidClaimsError(ValidationError):
    """Required claims are missing or do not have the shape the specification requires."""


class UnsupportedVisaTypeError(ValidationError):
    """A custom Visa type this clearinghouse was not configured to support (it is ignored)."""


class LegacyVisaFormatError(ValidationError):
    """A Visa Access Token was received but that legacy format is not enabled for its issuer."""


class StaleVisaError(ValidationError):
    """A Visa Access Token is older than the limit after which re-confirmation is required."""


class IdentityMismatchError(ValidationError):
    """The Visa's identity is neither the Passport's identity nor linked to it."""


class ConditionsNotMetError(ValidationError):
    """The Visa carries ``conditions`` that are not satisfied by the other Visas."""


# --- policy -----------------------------------------------------------------


class PolicyError(AAIError):
    """Validated evidence does not satisfy a policy helper's requirement."""
