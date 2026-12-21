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
from typing import Any, ClassVar, Literal
from urllib.parse import unquote, urlsplit

from pydantic import ConfigDict, Field, SerializationInfo, field_validator, model_validator
from pydantic_core import core_schema
from typing_extensions import Self

from ._model import ErrorType, Model, WireModel
from .errors import (
    ConfigurationError,
    InvalidClaimsError,
    TokenAudienceError,
    ValidationError,
)

#: ``model_dump`` context key that makes :class:`SecretToken` fields serialise in clear.
REVEAL_SECRETS = "ga4gh_aai_reveal_secrets"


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

    # -- pydantic: accepts a str or a SecretToken; serialises redacted unless asked ------

    @classmethod
    def _coerce(cls, value: Any) -> SecretToken:
        return value if isinstance(value, SecretToken) else cls(value)

    def _serialize(self, info: SerializationInfo) -> str:
        if isinstance(info.context, dict) and info.context.get(REVEAL_SECRETS) is True:
            return self._value
        return "<redacted>"

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: Any) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls._coerce,
            serialization=core_schema.plain_serializer_function_ser_schema(
                cls._serialize, info_arg=True
            ),
        )

    @classmethod
    def __get_pydantic_json_schema__(cls, schema: Any, handler: Any) -> dict[str, Any]:
        return {"type": "string", "format": "password", "writeOnly": True}


@dataclass(frozen=True)
class UnverifiedJwt:
    """Decoded but NOT validated. Never base an access decision on this."""

    header: Mapping[str, Any]
    claims: Mapping[str, Any] = field(repr=False)


class TokenSet(Model):
    """Tokens issued to this client by the Broker.

    ``access_token`` is the Passport-Scoped Access Token. It is for the Broker only
    (UserInfo and token exchange) and must not be forwarded to other services.

    ``model_dump()`` redacts the tokens. A :class:`~ga4gh_aai.storage.TokenStore` that
    has to persist them uses :meth:`to_storage` / :meth:`from_storage`.
    """

    label: ClassVar[str] = "token set"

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

    def to_storage(self) -> dict[str, Any]:
        """JSON-compatible form that CONTAINS THE TOKENS. Only for a secure token store."""
        return self.model_dump(mode="json", context={REVEAL_SECRETS: True})

    @classmethod
    def from_storage(cls, data: Any) -> TokenSet:
        return cls.parse(data)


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


LINKED_IDENTITIES = "LinkedIdentities"
#: Standard types whose ``value`` is a URL Claim.
URL_VALUED_VISA_TYPES = ("AcceptedTermsAndPolicies", "ResearcherStatus", "ControlledAccessGrants")
#: Standard types that MUST carry ``by``.
BY_REQUIRED_VISA_TYPES = ("AcceptedTermsAndPolicies", "ControlledAccessGrants")
STANDARD_VISA_TYPES = frozenset({"AffiliationAndRole", LINKED_IDENTITIES, *URL_VALUED_VISA_TYPES})
MAX_URL_CLAIM_LENGTH = 255

#: String-valued Visa Object claims a condition clause may match (``type`` is always required).
CONDITION_MATCHABLE = ("value", "source", "by")
_CONDITION_FORBIDDEN = ("conditions", "asserted")


def parse_linked_identities(value: str) -> tuple[tuple[str, str], ...]:
    """Decode a LinkedIdentities value into (sub, iss) pairs."""
    pairs = []
    for entry in value.split(";"):
        sub, sep, iss = entry.partition(",")
        if not sep or not sub or not iss or "," in iss:
            raise InvalidClaimsError("LinkedIdentities value is not '<sub>,<iss>' entries")
        pairs.append((unquote(sub), unquote(iss)))
    return tuple(pairs)


def parse_conditions(raw: Any) -> tuple[tuple[ConditionClause, ...], ...]:
    """Parse the two-nested-lists structure. Malformed structure rejects the Visa."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise InvalidClaimsError("visa 'conditions' is not a list")
    parsed = []
    for group in raw:
        if not isinstance(group, list) or not group:
            raise InvalidClaimsError("visa 'conditions' must be a list of non-empty lists")
        parsed.append(tuple(_parse_clause(clause) for clause in group))
    return tuple(parsed)


def _parse_clause(clause: Any) -> ConditionClause:
    if not isinstance(clause, dict):
        raise InvalidClaimsError("condition clause is not an object")
    type_ = clause.get("type")
    if not isinstance(type_, str) or not type_:
        raise InvalidClaimsError("condition clause has no 'type'")
    matchers = []
    for name, spec in clause.items():
        if name == "type":
            continue
        if name in _CONDITION_FORBIDDEN:
            raise InvalidClaimsError(f"condition clause must not match '{name}'")
        if not isinstance(spec, str):
            raise InvalidClaimsError("condition clause values must be strings")
        kind, sep, suffix = spec.partition(":")
        if not sep:
            kind = ""  # no prefix: can never match
        matchers.append((name, kind, suffix))
    if not matchers:
        raise InvalidClaimsError("condition clause needs a claim besides 'type'")
    return ConditionClause(type=type_, matchers=tuple(matchers))


class VisaObject(WireModel):
    """The ``ga4gh_visa_v1`` claim, with the Passport specification's shape rules applied.

    Build it from a decoded claim with ``VisaObject.parse(claim)``; a claim that breaks a
    rule raises :class:`~ga4gh_aai.errors.InvalidClaimsError`. Parsing checks shape only.
    Whether the Visa is trusted, current and of a supported type is the validator's job.
    """

    model_config = ConfigDict(extra="allow")
    error_type: ClassVar[ErrorType] = InvalidClaimsError
    label: ClassVar[str] = "visa object"

    type: str = Field(min_length=1)
    asserted: float
    value: str = Field(min_length=1)
    source: str = Field(min_length=1, max_length=MAX_URL_CLAIM_LENGTH)
    by: Literal["self", "peer", "system", "so", "dac"] | None = None
    #: Disjunctive normal form: outer tuple is OR, inner tuple is AND.
    conditions: tuple[tuple[ConditionClause, ...], ...] = ()

    @field_validator("conditions", mode="before")
    @classmethod
    def _conditions(cls, raw: Any) -> Any:
        if isinstance(raw, tuple):  # already parsed
            return raw
        return parse_conditions(raw)

    @model_validator(mode="after")
    def _type_rules(self) -> Self:
        if self.type in BY_REQUIRED_VISA_TYPES and self.by is None:
            raise ValueError(f"a {self.type} visa must include 'by'")
        if self.type in URL_VALUED_VISA_TYPES and len(self.value) > MAX_URL_CLAIM_LENGTH:
            raise ValueError("'value' exceeds the URL claim length limit")
        if self.type == "AffiliationAndRole" and "@" not in self.value:
            raise ValueError("AffiliationAndRole value has no '@'")
        if self.type == LINKED_IDENTITIES:
            parse_linked_identities(self.value)
        return self

    @property
    def extra(self) -> Mapping[str, Any]:
        """Claims this SDK does not know. Ignored for all decisions."""
        return self.model_extra or {}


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
