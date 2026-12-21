"""Value objects.

Unverified and validated data are different types on purpose:

* :class:`UnverifiedJwt` is what you get from decoding. It is not evidence.
* :class:`ValidatedVisa` / :class:`ValidatedPassport` can only be produced by the
  validators in :mod:`ga4gh_aai.validation`.
"""

from __future__ import annotations

import enum
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .errors import ConfigurationError, TokenAudienceError, ValidationError


class SecretToken:
    """A bearer credential. ``repr``/``str`` are redacted; call :meth:`reveal` to use it."""

    __slots__ = ("_value",)

    def __init__(self, value: str):
        if not isinstance(value, str) or not value:
            raise ValueError("token must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretToken(<redacted>)"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SecretToken) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class UnverifiedJwt:
    """Decoded but NOT validated. Never base an access decision on this."""

    header: Mapping[str, Any]
    claims: Mapping[str, Any] = field(repr=False)


@dataclass(frozen=True)
class TokenSet:
    """Tokens issued to this client by the Broker.

    ``access_token`` is the Passport-Scoped Access Token. It is for the Broker only
    (UserInfo and token exchange) and must not be forwarded to other services.
    """

    issuer: str
    access_token: SecretToken
    token_type: str
    expires_at: float | None
    scope: tuple[str, ...] | None
    refresh_token: SecretToken | None = None
    id_token: SecretToken | None = None
    subject: str | None = None

    def is_expired(self, now: float, leeway: float = 30.0) -> bool:
        return self.expires_at is not None and now >= self.expires_at - leeway


@dataclass(frozen=True)
class UserInfoVisas:
    """Visas from the Broker's UserInfo endpoint. The Visa strings are unverified."""

    issuer: str
    subject: str
    visas: tuple[str, ...] = field(repr=False)
    claims: Mapping[str, Any] = field(repr=False, default_factory=dict)


@dataclass(frozen=True)
class PassportToken:
    """A Passport JWT obtained by token exchange, bound to the destinations it was requested for.

    The client has not validated it; the receiving Passport Clearinghouse does that.
    """

    token: SecretToken
    destinations: tuple[str, ...]

    def bearer_for(self, url: str) -> dict[str, str]:
        """``Authorization`` header for ``url``, refusing destinations it was not requested for."""
        if not any(_url_within(url, destination) for destination in self.destinations):
            host = urlsplit(url).hostname
            raise TokenAudienceError(
                f"this Passport was not requested for host '{host}'; "
                "exchange a new one for that destination"
            )
        return {"Authorization": f"Bearer {self.token.reveal()}"}


def _url_within(url: str, base: str) -> bool:
    u, b = urlsplit(url), urlsplit(base)
    if (u.scheme, u.hostname, u.port) != (b.scheme, b.hostname, b.port):
        return False
    if ".." in u.path.split("/"):
        return False
    base_path = b.path.rstrip("/")
    return u.path == base_path or u.path.startswith(base_path + "/")


def check_destinations(destinations: tuple[str, ...]) -> None:
    for destination in destinations:
        parts = urlsplit(destination)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ConfigurationError("each destination must be an absolute http(s) URL")


# --- Passport / Visa ---------------------------------------------------------


class VisaFormat(enum.Enum):
    DOCUMENT_TOKEN = "visa_document_token"  # noqa: S105
    ACCESS_TOKEN = "visa_access_token"  # legacy, AAI 1.0  # noqa: S105


class IdentityBinding(enum.Enum):
    """How a Visa's {sub, iss} identity relates to the Passport's."""

    #: Same ``sub`` and ``iss`` as the Passport.
    SAME = "same"
    #: Connected through LinkedIdentities Visas from trusted issuers and sources.
    LINKED = "linked"
    #: Different identity, accepted only because the trusted Broker bundled it.
    BROKER_ASSERTED = "broker_asserted"


class PassportOrigin(enum.Enum):
    #: A signed Passport JWT (token exchange).
    PASSPORT_JWT = "passport_jwt"
    #: A Visa list from the Broker's UserInfo endpoint; bound to the Broker by TLS only.
    USERINFO = "userinfo"


@dataclass(frozen=True)
class ConditionClause:
    type: str
    #: (claim name, match kind, suffix), e.g. ("value", "pattern", "faculty@*")
    matchers: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class VisaObject:
    """The ``ga4gh_visa_v1`` claim."""

    type: str
    asserted: float
    value: str
    source: str
    by: str | None = None
    #: Disjunctive normal form: outer tuple is OR, inner tuple is AND.
    conditions: tuple[tuple[ConditionClause, ...], ...] = ()
    #: Claims this SDK does not know. Ignored for all decisions.
    extra: Mapping[str, Any] = field(default_factory=dict, repr=False)


_SEAL = object()


@dataclass(frozen=True)
class ValidatedVisa:
    """A Visa whose signature, issuer trust, key source, times and claims were all checked.

    This is evidence for a policy decision, not an access grant.
    """

    issuer: str
    subject: str
    issued_at: float
    expires_at: float
    jti: str | None
    visa: VisaObject
    format: VisaFormat
    token: SecretToken
    binding: IdentityBinding | None = None
    _seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _SEAL:
            raise TypeError("ValidatedVisa is only created by ga4gh_aai validators")

    @property
    def type(self) -> str:
        return self.visa.type

    @property
    def value(self) -> str:
        return self.visa.value

    @property
    def source(self) -> str:
        return self.visa.source

    @property
    def by(self) -> str | None:
        return self.visa.by


@dataclass(frozen=True)
class RejectedVisa:
    """A Visa that was ignored, and why. The hints are UNVERIFIED and for diagnostics only."""

    error: ValidationError
    unverified_issuer: str | None = None
    unverified_type: str | None = None


@dataclass(frozen=True)
class ValidatedPassport:
    """Validated evidence about one researcher, for the data holder's policy to evaluate."""

    origin: PassportOrigin
    issuer: str
    subject: str
    audience: tuple[str, ...]
    issued_at: float | None
    expires_at: float | None
    jti: str | None
    visas: tuple[ValidatedVisa, ...]
    rejected: tuple[RejectedVisa, ...]
    _seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _SEAL:
            raise TypeError("ValidatedPassport is only created by ga4gh_aai validators")

    def find(
        self,
        type: str,  # noqa: A002 - mirrors the Visa claim name
        *,
        value: str | None = None,
        source: str | None = None,
        by: str | None = None,
    ) -> tuple[ValidatedVisa, ...]:
        """Visas matching every given field by case-sensitive full-string comparison.

        An absent ``by`` on a Visa is "unknown" and never matches a requested ``by``.
        """
        return tuple(self._find(type, value, source, by))

    def _find(
        self, type_: str, value: str | None, source: str | None, by: str | None
    ) -> Iterator[ValidatedVisa]:
        for visa in self.visas:
            if visa.type != type_:
                continue
            if value is not None and visa.value != value:
                continue
            if source is not None and visa.source != source:
                continue
            if by is not None and visa.by != by:
                continue
            yield visa
