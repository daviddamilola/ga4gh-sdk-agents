"""Passport Clearinghouse role facade.

It turns credentials into :class:`~ga4gh_aai.models.ValidatedPassport` evidence.
It never answers "may this user have access?": a valid Visa is an input to the
data holder's policy, not an approval.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Iterable

from . import _jwt, oidc
from .discovery import MetadataProvider
from .errors import InvalidAudienceError, InvalidClaimsError, PolicyError
from .http import HttpTransport, SafeHttp, UrlPolicy
from .keys import KeyResolver
from .models import SecretToken, ValidatedPassport, ValidatedVisa
from .profile import AAI_1_2, PASSPORT_SCOPE, AAIProfile
from .trust import TrustPolicy
from .validation import IdentityBindingMode, PassportValidator, VisaValidator

Clock = Callable[[], float]


class Clearinghouse:
    """Validates what a client presents to a data service.

    ``audiences`` are the values by which this service is named in the ``aud`` of
    Passports and Visas: its base URL, or whatever your Broker puts there (the AAI
    specification's Passport example shows client IDs). A Passport or Visa carrying an
    ``aud`` that names none of them is rejected.

    ``access_token_client_ids`` applies to the legacy access-token flow only. The ``aud``
    of a Passport-Scoped Access Token holds OAuth client IDs, not this service. Leave it
    empty to accept access tokens issued to any client of a trusted Broker; set it to
    accept only tokens whose ``aud`` names one of the listed clients.
    """

    def __init__(
        self,
        trust: TrustPolicy,
        *,
        audiences: Collection[str] = (),
        require_audience: bool = False,
        access_token_client_ids: Collection[str] = (),
        identity_binding: IdentityBindingMode = "strict",
        supported_custom_visa_types: Collection[str] = (),
        profile: AAIProfile = AAI_1_2,
        transport: HttpTransport | None = None,
        url_policy: UrlPolicy | None = None,
        clock: Clock = time.time,
        leeway: float = 60.0,
    ):
        self.profile = profile
        self._clock = clock
        self._leeway = leeway
        self._client_ids = frozenset(access_token_client_ids)
        self._http = SafeHttp(transport, url_policy)
        self._metadata = MetadataProvider(self._http, clock=clock)
        self._keys = KeyResolver(self._http, clock=clock)
        self._visas = VisaValidator(
            trust,
            self._keys,
            self._metadata,
            profile=profile,
            clock=clock,
            leeway=leeway,
            audiences=audiences,
            supported_custom_types=supported_custom_visa_types,
        )
        self._passports = PassportValidator(
            trust,
            self._keys,
            self._metadata,
            self._visas,
            profile=profile,
            clock=clock,
            leeway=leeway,
            audiences=audiences,
            require_audience=require_audience,
            identity_binding=identity_binding,
        )

    def validate_passport(self, passport_jwt: str) -> ValidatedPassport:
        """Validate a Passport JWT (AAI 1.2 token-exchange flow) and the Visas inside it.

        A Passport that fails raises. Individual Visas that fail are ignored and
        reported in ``.rejected``; they never appear in ``.visas``.
        """
        return self._passports.validate_passport(passport_jwt)

    def validate_visa(self, visa_jwt: str) -> ValidatedVisa:
        """Validate one Visa in isolation (no identity binding, conditions not evaluated)."""
        return self._visas.validate(visa_jwt)

    def validate_userinfo_visas(
        self, visas: Iterable[str], *, subject: str, broker_issuer: str
    ) -> ValidatedPassport:
        """Validate Visas this process fetched itself from a trusted Broker's UserInfo."""
        return self._passports.validate_userinfo_visas(
            visas, subject=subject, broker_issuer=broker_issuer
        )

    def evidence_from_access_token(self, access_token: str) -> ValidatedPassport:
        """Legacy flow: accept a Passport-Scoped Access Token and resolve it at its Broker.

        The token is verified as a JWT from a trusted Broker first, and is then sent
        only to that Broker's UserInfo endpoint.
        """
        unverified = _jwt.decode_unverified(access_token)
        alg = _jwt.permitted_alg(unverified.header, self.profile)
        broker = self._passports.trusted_broker(unverified.claims.get("iss"))
        kid = unverified.header.get("kid")
        key = self._passports.broker_key(broker, kid if isinstance(kid, str) else None, alg)
        claims = _jwt.verify_signature(access_token, key, alg)
        _jwt.check_times(claims, self._clock(), self._leeway)
        subject = _jwt.string(claims, "sub")
        assert subject is not None
        scope = _jwt.scopes(claims)
        if "openid" not in scope or PASSPORT_SCOPE not in scope:
            raise InvalidClaimsError("access token is not a Passport-Scoped Access Token")
        if self._client_ids and not self._client_ids.intersection(_jwt.audiences(claims)):
            raise InvalidAudienceError("access token was not issued to an accepted client")

        _, visas, _ = oidc.fetch_userinfo(
            self._http,
            self._metadata.get(broker.issuer),
            self._keys,
            self.profile,
            SecretToken(access_token),
            expected_subject=subject,
        )
        return self._passports.validate_userinfo_visas(
            visas, subject=subject, broker_issuer=broker.issuer
        )


def access_expiry(
    visas: Iterable[ValidatedVisa],
    *,
    max_assertion_age: float | None = None,
    passport: ValidatedPassport | None = None,
) -> float:
    """Latest time access based on ``visas`` may last (GA4GH Passport, "Visa Expiry").

    The minimum ``exp`` across the Visas, further limited by ``asserted + max_assertion_age``
    when a local maximum assertion age is given, and by the Passport's own ``exp`` if passed.
    """
    limits: list[float] = []
    for visa in visas:
        limits.append(visa.expires_at)
        if max_assertion_age is not None:
            limits.append(visa.visa.asserted + max_assertion_age)
    if not limits:
        raise PolicyError("no visas to derive an expiry from")
    if passport is not None and passport.expires_at is not None:
        limits.append(passport.expires_at)
    return min(limits)


def require_ttl(
    visas: Iterable[ValidatedVisa],
    requested_ttl: float,
    *,
    now: float | None = None,
    max_assertion_age: float | None = None,
    passport: ValidatedPassport | None = None,
) -> float:
    """Raise :class:`PolicyError` unless the evidence outlives ``requested_ttl`` seconds.

    Returns the expiry timestamp that the granted access must not exceed.
    """
    expiry = access_expiry(visas, max_assertion_age=max_assertion_age, passport=passport)
    current = time.time() if now is None else now
    if current + requested_ttl >= expiry:
        raise PolicyError("the requested access duration outlives the supporting visas")
    return expiry
