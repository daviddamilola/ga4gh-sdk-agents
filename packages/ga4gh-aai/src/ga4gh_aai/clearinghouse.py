"""Passport Clearinghouse role facade.

It turns credentials into :class:`~ga4gh_aai.models.ValidatedPassport` evidence.
It never answers "may this user have access?": a valid Visa is an input to the
data holder's policy, not an approval.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Iterable

from . import _jwt, oidc
from ._flow import Flow, run, run_async
from .discovery import MetadataProvider
from .errors import InvalidAudienceError, InvalidClaimsError, PolicyError
from .http import AsyncHttpTransport, AsyncSafeHttp, HttpTransport, SafeHttp, UrlPolicy
from .keys import KeyResolver
from .models import SecretToken, ValidatedPassport, ValidatedVisa
from .profile import AAI_1_2, PASSPORT_SCOPE, AAIProfile
from .trust import TrustPolicy
from .validation import IdentityBindingMode, PassportValidator, VisaValidator

Clock = Callable[[], float]


class _ClearinghouseFlows:
    """Everything a clearinghouse does, as flows; the two public classes only run them."""

    def __init__(
        self,
        trust: TrustPolicy,
        *,
        policy: UrlPolicy,
        audiences: Collection[str],
        require_audience: bool,
        access_token_client_ids: Collection[str],
        identity_binding: IdentityBindingMode,
        supported_custom_visa_types: Collection[str],
        profile: AAIProfile,
        clock: Clock,
        leeway: float,
    ):
        self.profile = profile
        self._clock = clock
        self._leeway = leeway
        self._client_ids = frozenset(access_token_client_ids)
        self._metadata = MetadataProvider(policy, clock=clock)
        self._keys = KeyResolver(clock=clock)
        self.visas = VisaValidator(
            trust,
            self._keys,
            self._metadata,
            profile=profile,
            clock=clock,
            leeway=leeway,
            audiences=audiences,
            supported_custom_types=supported_custom_visa_types,
        )
        self.passports = PassportValidator(
            trust,
            self._keys,
            self._metadata,
            self.visas,
            profile=profile,
            clock=clock,
            leeway=leeway,
            audiences=audiences,
            require_audience=require_audience,
            identity_binding=identity_binding,
        )

    def evidence_from_access_token(self, access_token: str) -> Flow[ValidatedPassport]:
        unverified = _jwt.decode_unverified(access_token)
        alg = _jwt.permitted_alg(unverified.header, self.profile)
        broker = self.passports.trusted_broker(unverified.claims.get("iss"))
        kid = unverified.header.get("kid")
        key = yield from self.passports.broker_key(
            broker, kid if isinstance(kid, str) else None, alg
        )
        claims = _jwt.verify_signature(access_token, key, alg)
        _jwt.check_times(claims, self._clock(), self._leeway)
        subject = _jwt.string(claims, "sub")
        assert subject is not None
        scope = _jwt.scopes(claims)
        if "openid" not in scope or PASSPORT_SCOPE not in scope:
            raise InvalidClaimsError("access token is not a Passport-Scoped Access Token")
        if self._client_ids and not self._client_ids.intersection(_jwt.audiences(claims)):
            raise InvalidAudienceError("access token was not issued to an accepted client")

        metadata = yield from self._metadata.get(broker.issuer)
        _, visas, _ = yield from oidc.fetch_userinfo(
            metadata,
            self._keys,
            self.profile,
            SecretToken(access_token),
            expected_subject=subject,
        )
        evidence = yield from self.passports.validate_userinfo_visas(
            visas, subject=subject, broker_issuer=broker.issuer
        )
        return evidence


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

    The methods block while keys or metadata are fetched. In an asyncio service use
    :class:`AsyncClearinghouse`, which performs the same checks.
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
        self._http = SafeHttp(transport, url_policy)
        self._flows = _ClearinghouseFlows(
            trust,
            policy=self._http.policy,
            audiences=audiences,
            require_audience=require_audience,
            access_token_client_ids=access_token_client_ids,
            identity_binding=identity_binding,
            supported_custom_visa_types=supported_custom_visa_types,
            profile=profile,
            clock=clock,
            leeway=leeway,
        )

    def validate_passport(self, passport_jwt: str) -> ValidatedPassport:
        """Validate a Passport JWT (AAI 1.2 token-exchange flow) and the Visas inside it.

        A Passport that fails raises. Individual Visas that fail are ignored and
        reported in ``.rejected``; they never appear in ``.visas``.
        """
        return run(self._flows.passports.validate_passport(passport_jwt), self._http)

    def validate_visa(self, visa_jwt: str) -> ValidatedVisa:
        """Validate one Visa in isolation (no identity binding, conditions not evaluated)."""
        return run(self._flows.visas.validate(visa_jwt), self._http)

    def validate_userinfo_visas(
        self, visas: Iterable[str], *, subject: str, broker_issuer: str
    ) -> ValidatedPassport:
        """Validate Visas this process fetched itself from a trusted Broker's UserInfo."""
        return run(
            self._flows.passports.validate_userinfo_visas(
                visas, subject=subject, broker_issuer=broker_issuer
            ),
            self._http,
        )

    def evidence_from_access_token(self, access_token: str) -> ValidatedPassport:
        """Legacy flow: accept a Passport-Scoped Access Token and resolve it at its Broker.

        The token is verified as a JWT from a trusted Broker first, and is then sent
        only to that Broker's UserInfo endpoint.
        """
        return run(self._flows.evidence_from_access_token(access_token), self._http)


class AsyncClearinghouse:
    """:class:`Clearinghouse` for asyncio: the same arguments, checks and errors.

    Every validation method is a coroutine. ``transport`` is an
    :class:`~ga4gh_aai.http.AsyncHttpTransport`; the default uses ``httpx.AsyncClient``.
    One instance can serve concurrent requests. Close it with :meth:`aclose` or use it
    as an ``async with`` block.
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
        transport: AsyncHttpTransport | None = None,
        url_policy: UrlPolicy | None = None,
        clock: Clock = time.time,
        leeway: float = 60.0,
    ):
        self.profile = profile
        self._http = AsyncSafeHttp(transport, url_policy)
        self._flows = _ClearinghouseFlows(
            trust,
            policy=self._http.policy,
            audiences=audiences,
            require_audience=require_audience,
            access_token_client_ids=access_token_client_ids,
            identity_binding=identity_binding,
            supported_custom_visa_types=supported_custom_visa_types,
            profile=profile,
            clock=clock,
            leeway=leeway,
        )

    async def validate_passport(self, passport_jwt: str) -> ValidatedPassport:
        """See :meth:`Clearinghouse.validate_passport`."""
        return await run_async(self._flows.passports.validate_passport(passport_jwt), self._http)

    async def validate_visa(self, visa_jwt: str) -> ValidatedVisa:
        """See :meth:`Clearinghouse.validate_visa`."""
        return await run_async(self._flows.visas.validate(visa_jwt), self._http)

    async def validate_userinfo_visas(
        self, visas: Iterable[str], *, subject: str, broker_issuer: str
    ) -> ValidatedPassport:
        """See :meth:`Clearinghouse.validate_userinfo_visas`."""
        return await run_async(
            self._flows.passports.validate_userinfo_visas(
                visas, subject=subject, broker_issuer=broker_issuer
            ),
            self._http,
        )

    async def evidence_from_access_token(self, access_token: str) -> ValidatedPassport:
        """See :meth:`Clearinghouse.evidence_from_access_token`."""
        return await run_async(self._flows.evidence_from_access_token(access_token), self._http)

    async def aclose(self) -> None:
        """Close the default HTTP client. A transport you supplied stays open."""
        await self._http.aclose()

    async def __aenter__(self) -> AsyncClearinghouse:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()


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
