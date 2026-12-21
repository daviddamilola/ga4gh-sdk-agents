"""Visa and Passport validation.

Order matters and is the same everywhere: decode -> algorithm allow-list ->
issuer trust -> key-source trust -> signature -> times -> claims. Nothing is
fetched for an issuer or ``jku`` that is not in the trust policy.
"""

from __future__ import annotations

import dataclasses
import logging
import time
from collections.abc import Callable, Collection, Iterable
from typing import Any, Literal
from urllib.parse import unquote

from . import _jwt
from .conditions import conditions_met, parse_conditions
from .discovery import MetadataProvider
from .errors import (
    ConditionsNotMetError,
    IdentityMismatchError,
    InvalidAudienceError,
    InvalidClaimsError,
    LegacyVisaFormatError,
    MalformedTokenError,
    StaleVisaError,
    UnsupportedFeatureError,
    UnsupportedVisaTypeError,
    UntrustedIssuerError,
    UntrustedKeySourceError,
    UntrustedSourceError,
    ValidationError,
)
from .keys import KeyResolver, select_key
from .models import (
    _SEAL,
    IdentityBinding,
    PassportOrigin,
    RejectedVisa,
    SecretToken,
    ValidatedPassport,
    ValidatedVisa,
    VisaFormat,
    VisaObject,
)
from .profile import AAI_1_2, PASSPORT_CLAIM, PASSPORT_JWT_TYP, VISA_CLAIM, AAIProfile
from .trust import TrustedBroker, TrustPolicy

logger = logging.getLogger("ga4gh_aai")

Clock = Callable[[], float]

LINKED_IDENTITIES = "LinkedIdentities"
#: Standard types whose ``value`` is a URL Claim.
_URL_VALUED = ("AcceptedTermsAndPolicies", "ResearcherStatus", "ControlledAccessGrants")
#: Standard types that MUST carry ``by``.
_BY_REQUIRED = ("AcceptedTermsAndPolicies", "ControlledAccessGrants")
STANDARD_VISA_TYPES = frozenset({"AffiliationAndRole", LINKED_IDENTITIES, *_URL_VALUED})
BY_VALUES = frozenset({"self", "peer", "system", "so", "dac"})
MAX_URL_CLAIM_LENGTH = 255

_VISA_OBJECT_FIELDS = ("type", "asserted", "value", "source", "by", "conditions")


def parse_linked_identities(value: str) -> tuple[tuple[str, str], ...]:
    """Decode a LinkedIdentities value into (sub, iss) pairs."""
    pairs = []
    for entry in value.split(";"):
        sub, sep, iss = entry.partition(",")
        if not sep or not sub or not iss or "," in iss:
            raise InvalidClaimsError("LinkedIdentities value is not '<sub>,<iss>' entries")
        pairs.append((unquote(sub), unquote(iss)))
    return tuple(pairs)


class VisaValidator:
    """Validates a single Visa JWT against the trust policy."""

    def __init__(
        self,
        trust: TrustPolicy,
        keys: KeyResolver,
        metadata: MetadataProvider,
        *,
        profile: AAIProfile = AAI_1_2,
        clock: Clock = time.time,
        leeway: float = 60.0,
        audiences: Collection[str] = (),
        supported_custom_types: Collection[str] = (),
        max_access_token_visa_age: float = 3600.0,
    ):
        self._trust = trust
        self._keys = keys
        self._metadata = metadata
        self._profile = profile
        self._clock = clock
        self._leeway = leeway
        self._audiences = frozenset(audiences)
        self._custom_types = frozenset(supported_custom_types)
        self._max_at_age = max_access_token_visa_age

    def validate(self, token: str) -> ValidatedVisa:
        unverified = _jwt.decode_unverified(token)
        header = unverified.header
        alg = _jwt.permitted_alg(header, self._profile)

        issuer = unverified.claims.get("iss")
        trusted = self._trust.visa_issuer(issuer) if isinstance(issuer, str) else None
        if trusted is None or not isinstance(issuer, str):
            raise UntrustedIssuerError("visa issuer is not in the trust policy")

        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise MalformedTokenError("'kid' header is not a string")
        jku = header.get("jku")
        scope = _jwt.scopes(unverified.claims)

        if jku is not None:
            fmt = VisaFormat.DOCUMENT_TOKEN
            if "openid" in scope:
                raise InvalidClaimsError("a Visa Document Token must not carry the 'openid' scope")
            if trusted.static_jwks is not None:
                key = select_key(trusted.static_jwks, kid, alg)
            else:
                # MUST be checked before the jku endpoint is called.
                if not isinstance(jku, str) or jku not in trusted.jku:
                    raise UntrustedKeySourceError(
                        "the visa's 'jku' is not trusted for its issuer; it was not fetched"
                    )
                key = self._keys.from_url(jku, kid, alg)
        else:
            fmt = VisaFormat.ACCESS_TOKEN
            if not trusted.allow_access_token_visas:
                raise LegacyVisaFormatError(
                    "visa has no 'jku' (legacy Visa Access Token) and that format is not "
                    "enabled for its issuer"
                )
            if "openid" not in scope:
                raise InvalidClaimsError("visa has neither a 'jku' header nor the 'openid' scope")
            if "aud" in unverified.claims:
                raise InvalidClaimsError("a Visa Access Token must not include 'aud'")
            if trusted.static_jwks is not None:
                key = select_key(trusted.static_jwks, kid, alg)
            else:
                jwks_uri = self._metadata.get(issuer).require("jwks_uri")
                key = self._keys.from_url(jwks_uri, kid, alg)

        claims = _jwt.verify_signature(token, key, alg)
        now = self._clock()
        iat, exp = _jwt.check_times(claims, now, self._leeway)
        subject = _jwt.string(claims, "sub")
        assert subject is not None

        if fmt is VisaFormat.ACCESS_TOKEN and now - iat > self._max_at_age:
            # The spec allows older tokens only if Access Token Polling confirms them;
            # polling is not implemented, so they are rejected.
            raise StaleVisaError(
                "Visa Access Token is older than the permitted age and cannot be re-confirmed"
            )

        audience = _jwt.audiences(claims)
        if audience and not self._audiences.intersection(audience):
            raise InvalidAudienceError("visa is addressed to a different audience")

        visa = self._visa_object(claims.get(VISA_CLAIM), now)
        if not trusted.trusts_source(visa.source):
            raise UntrustedSourceError("visa assertion source is not trusted for its issuer")

        return ValidatedVisa(
            issuer=issuer,
            subject=subject,
            issued_at=iat,
            expires_at=exp,
            jti=_jwt.string(claims, "jti", required=False),
            visa=visa,
            format=fmt,
            token=SecretToken(token),
            _seal=_SEAL,
        )

    def _visa_object(self, raw: Any, now: float) -> VisaObject:
        if not isinstance(raw, dict):
            raise InvalidClaimsError(f"token has no '{VISA_CLAIM}' object")
        type_ = _jwt.string(raw, "type")
        value = _jwt.string(raw, "value")
        source = _jwt.string(raw, "source")
        asserted = _jwt.number(raw, "asserted")
        by = _jwt.string(raw, "by", required=False)
        assert type_ and value and source and asserted is not None

        if type_ not in STANDARD_VISA_TYPES and type_ not in self._custom_types:
            raise UnsupportedVisaTypeError("visa type is not supported by this clearinghouse")
        if asserted > now + self._leeway:
            raise InvalidClaimsError("visa 'asserted' is in the future")
        if len(source) > MAX_URL_CLAIM_LENGTH:
            raise InvalidClaimsError("visa 'source' exceeds the URL claim length limit")
        if by is not None and by not in BY_VALUES:
            raise InvalidClaimsError("visa 'by' is not one of the defined values")
        if type_ in _BY_REQUIRED and by is None:
            raise InvalidClaimsError(f"a {type_} visa must include 'by'")
        if type_ in _URL_VALUED and len(value) > MAX_URL_CLAIM_LENGTH:
            raise InvalidClaimsError("visa 'value' exceeds the URL claim length limit")
        if type_ == "AffiliationAndRole" and "@" not in value:
            raise InvalidClaimsError("AffiliationAndRole value has no '@'")
        if type_ == LINKED_IDENTITIES:
            parse_linked_identities(value)

        return VisaObject(
            type=type_,
            asserted=asserted,
            value=value,
            source=source,
            by=by,
            conditions=parse_conditions(raw.get("conditions")),
            extra={k: v for k, v in raw.items() if k not in _VISA_OBJECT_FIELDS},
        )


IdentityBindingMode = Literal["strict", "broker"]


class PassportValidator:
    """Validates Passport JWTs, and Visa sets obtained from a trusted Broker's UserInfo.

    ``identity_binding``:

    * ``"strict"`` (default): a Visa counts only if its {sub, iss} is the Passport's
      identity or is connected to it by LinkedIdentities Visas.
    * ``"broker"``: additionally accept Visas for other identities on the strength of
      the trusted Broker having bundled them (reported as ``BROKER_ASSERTED``).
    """

    def __init__(
        self,
        trust: TrustPolicy,
        keys: KeyResolver,
        metadata: MetadataProvider,
        visas: VisaValidator,
        *,
        profile: AAIProfile = AAI_1_2,
        clock: Clock = time.time,
        leeway: float = 60.0,
        audiences: Collection[str] = (),
        require_audience: bool = False,
        identity_binding: IdentityBindingMode = "strict",
    ):
        self._trust = trust
        self._keys = keys
        self._metadata = metadata
        self._visas = visas
        self._profile = profile
        self._clock = clock
        self._leeway = leeway
        self._audiences = frozenset(audiences)
        self._require_audience = require_audience
        self._binding: IdentityBindingMode = identity_binding

    # -- keys for brokers ----------------------------------------------------

    def broker_key(self, broker: TrustedBroker, kid: str | None, alg: str) -> Any:
        if broker.static_jwks is not None:
            return select_key(broker.static_jwks, kid, alg)
        jwks_uri = broker.jwks_uri or self._metadata.get(broker.issuer).require("jwks_uri")
        return self._keys.from_url(jwks_uri, kid, alg)

    def trusted_broker(self, issuer: Any) -> TrustedBroker:
        broker = self._trust.broker(issuer) if isinstance(issuer, str) else None
        if broker is None:
            raise UntrustedIssuerError("broker is not in the trust policy")
        return broker

    # -- entry points --------------------------------------------------------

    def validate_passport(self, token: str) -> ValidatedPassport:
        if not self._profile.passport_token_exchange:
            raise UnsupportedFeatureError(
                f"Passport JWTs do not exist in AAI {self._profile.version}"
            )
        unverified = _jwt.decode_unverified(token)
        typ = unverified.header.get("typ")
        if not isinstance(typ, str) or typ.lower() not in (
            PASSPORT_JWT_TYP,
            "application/" + PASSPORT_JWT_TYP,
        ):
            raise MalformedTokenError(f"token 'typ' is not {PASSPORT_JWT_TYP}")
        alg = _jwt.permitted_alg(unverified.header, self._profile)
        broker = self.trusted_broker(unverified.claims.get("iss"))
        kid = unverified.header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise MalformedTokenError("'kid' header is not a string")

        claims = _jwt.verify_signature(token, self.broker_key(broker, kid, alg), alg)
        iat, exp = _jwt.check_times(claims, self._clock(), self._leeway)
        subject = _jwt.string(claims, "sub")
        assert subject is not None

        audience = _jwt.audiences(claims)
        if audience:
            if not self._audiences.intersection(audience):
                raise InvalidAudienceError("passport is addressed to a different audience")
        elif self._require_audience:
            raise InvalidAudienceError("passport has no 'aud' and one is required")

        raw_visas = claims.get(PASSPORT_CLAIM)
        if not isinstance(raw_visas, list) or not all(isinstance(v, str) for v in raw_visas):
            raise InvalidClaimsError(f"passport '{PASSPORT_CLAIM}' is not a list of visa JWTs")

        visas, rejected = self._evaluate(raw_visas, subject, broker.issuer)
        return ValidatedPassport(
            origin=PassportOrigin.PASSPORT_JWT,
            issuer=broker.issuer,
            subject=subject,
            audience=audience,
            issued_at=iat,
            expires_at=exp,
            jti=_jwt.string(claims, "jti", required=False),
            visas=visas,
            rejected=rejected,
            _seal=_SEAL,
        )

    def validate_userinfo_visas(
        self, visas: Iterable[str], *, subject: str, broker_issuer: str
    ) -> ValidatedPassport:
        """Validate Visas that this process itself fetched from ``broker_issuer``'s UserInfo.

        There is no signed Passport here: the association with ``subject`` rests on the
        TLS connection to the trusted Broker, so only pass values obtained that way.
        """
        broker = self.trusted_broker(broker_issuer)
        validated, rejected = self._evaluate(list(visas), subject, broker.issuer)
        return ValidatedPassport(
            origin=PassportOrigin.USERINFO,
            issuer=broker.issuer,
            subject=subject,
            audience=(),
            issued_at=None,
            expires_at=None,
            jti=None,
            visas=validated,
            rejected=rejected,
            _seal=_SEAL,
        )

    # -- visa set evaluation -------------------------------------------------

    def _evaluate(
        self, raw_visas: list[str], subject: str, issuer: str
    ) -> tuple[tuple[ValidatedVisa, ...], tuple[RejectedVisa, ...]]:
        rejected: list[RejectedVisa] = []
        valid: list[ValidatedVisa] = []
        for raw in raw_visas:
            try:
                valid.append(self._visas.validate(raw))
            except ValidationError as error:
                rejected.append(_rejection(raw, error))

        # Identity: the Passport's identity plus everything LinkedIdentities connect to it.
        # Linking visas that carry conditions are not used to establish links.
        linked = _linked_component(
            (subject, issuer),
            [v for v in valid if v.type == LINKED_IDENTITIES and not v.visa.conditions],
        )
        bound: list[ValidatedVisa] = []
        for visa in valid:
            identity = (visa.subject, visa.issuer)
            if identity == (subject, issuer):
                binding = IdentityBinding.SAME
            elif identity in linked:
                binding = IdentityBinding.LINKED
            elif self._binding == "broker":
                binding = IdentityBinding.BROKER_ASSERTED
            else:
                rejected.append(
                    RejectedVisa(
                        IdentityMismatchError(
                            "visa identity is not the passport identity and is not linked to it"
                        ),
                        visa.issuer,
                        visa.type,
                    )
                )
                continue
            bound.append(dataclasses.replace(visa, binding=binding))

        # Conditions are evaluated against the other accepted, condition-free visas.
        pool = [v.visa for v in bound if not v.visa.conditions]
        accepted: list[ValidatedVisa] = []
        for visa in bound:
            if conditions_met(visa.visa.conditions, pool):
                accepted.append(visa)
            else:
                rejected.append(
                    RejectedVisa(
                        ConditionsNotMetError("visa conditions are not met by the other visas"),
                        visa.issuer,
                        visa.type,
                    )
                )
        if rejected:
            logger.info(
                "ignored %d of %d visas: %s",
                len(rejected),
                len(raw_visas),
                ", ".join(sorted({type(r.error).__name__ for r in rejected})),
            )
        return tuple(accepted), tuple(rejected)


def _linked_component(
    start: tuple[str, str], linking_visas: list[ValidatedVisa]
) -> set[tuple[str, str]]:
    edges: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for visa in linking_visas:
        own = (visa.subject, visa.issuer)
        for other in parse_linked_identities(visa.value):
            edges.setdefault(own, set()).add(other)
            edges.setdefault(other, set()).add(own)
    seen = {start}
    frontier = [start]
    while frontier:
        for neighbour in edges.get(frontier.pop(), ()):
            if neighbour not in seen:
                seen.add(neighbour)
                frontier.append(neighbour)
    return seen


def _rejection(raw: str, error: ValidationError) -> RejectedVisa:
    issuer = type_ = None
    try:
        claims = _jwt.decode_unverified(raw).claims
        if isinstance(claims.get("iss"), str):
            issuer = claims["iss"]
        visa = claims.get(VISA_CLAIM)
        if isinstance(visa, dict) and isinstance(visa.get("type"), str):
            type_ = visa["type"]
    except ValidationError:
        pass
    return RejectedVisa(error, issuer, type_)
