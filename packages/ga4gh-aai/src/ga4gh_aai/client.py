"""Client role facade: authenticate a researcher and obtain Visas or a Passport.

The client does not decide access and does not validate Visas for authorization;
that is the clearinghouse role (:mod:`ga4gh_aai.clearinghouse`).

:class:`AAIClient` blocks; :class:`AsyncAAIClient` is the same API as coroutines.
Both run the steps in :class:`_ClientFlows`.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit

from . import oidc
from ._flow import Flow, delete_tokens, load_tokens, run, run_async, save_tokens
from .discovery import MetadataProvider, ProviderMetadata
from .errors import (
    InsufficientScopeError,
    NotAuthenticatedError,
    OAuthError,
    TokenExpiredError,
)
from .http import AsyncHttpTransport, AsyncSafeHttp, HttpTransport, SafeHttp, UrlPolicy
from .keys import KeyResolver
from .models import PassportToken, TokenSet, UserInfoVisas, check_destinations
from .oidc import AuthorizationRequest, ClientCredentials
from .profile import AAI_1_2, PASSPORT_SCOPE, AAIProfile
from .storage import AsyncTokenStore, InMemoryTokenStore, TokenStore

Clock = Callable[[], float]


class _ClientFlows:
    """Everything a client does, as flows; the two public classes only run them."""

    def __init__(
        self,
        *,
        policy: UrlPolicy,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None,
        client_auth_method: str,
        scopes: Sequence[str],
        profile: AAIProfile,
        store_key: str,
        clock: Clock,
    ):
        if "openid" not in scopes:
            raise ValueError("the 'openid' scope is required")
        policy.check(issuer, "issuer")
        self.issuer = issuer
        self.profile = profile
        self._credentials = ClientCredentials(client_id, client_secret, client_auth_method)  # type: ignore[arg-type]
        self._redirect_uri = redirect_uri
        self._scopes = tuple(scopes)
        self._clock = clock
        self._metadata = MetadataProvider(policy, clock=clock)
        self._keys = KeyResolver(clock=clock)
        self._store_key = store_key

    def metadata(self) -> Flow[ProviderMetadata]:
        metadata = yield from self._metadata.get(self.issuer)
        return metadata

    # -- authentication ------------------------------------------------------

    def begin_authorization(
        self, extra_params: Mapping[str, str] | None
    ) -> Flow[AuthorizationRequest]:
        metadata = yield from self.metadata()
        return oidc.build_authorization_request(
            metadata,
            client_id=self._credentials.client_id,
            redirect_uri=self._redirect_uri,
            scopes=self._scopes,
            extra_params=extra_params,
        )

    def complete_authorization(
        self, request: AuthorizationRequest, callback: str | Mapping[str, str]
    ) -> Flow[TokenSet]:
        params = (
            dict(parse_qsl(urlsplit(callback).query)) if isinstance(callback, str) else callback
        )
        code = oidc.authorization_code_from_callback(request, params, self.issuer)
        metadata = yield from self.metadata()
        tokens = yield from oidc.redeem_authorization_code(
            metadata,
            self._credentials,
            self._keys,
            self.profile,
            request,
            code,
            clock=self._clock,
        )
        yield from save_tokens(self._store_key, tokens)
        return tokens

    def refresh(self) -> Flow[TokenSet]:
        tokens = yield from self._stored()
        metadata = yield from self.metadata()
        refreshed = yield from oidc.refresh_tokens(
            metadata, self._credentials, tokens, clock=self._clock
        )
        yield from save_tokens(self._store_key, refreshed)
        return refreshed

    def tokens(self) -> Flow[TokenSet]:
        tokens = yield from self._stored()
        if not tokens.is_expired(self._clock()):
            return tokens
        if tokens.refresh_token is None:
            raise TokenExpiredError(
                "the access token has expired and no refresh token was issued; re-authenticate"
            )
        try:
            refreshed = yield from self.refresh()
        except OAuthError as error:
            raise TokenExpiredError(
                f"the access token has expired and refresh failed ({error.error}); re-authenticate"
            ) from error
        return refreshed

    def sign_out(self) -> Flow[None]:
        yield from delete_tokens(self._store_key)

    def _stored(self) -> Flow[TokenSet]:
        tokens = yield from load_tokens(self._store_key)
        if tokens is None:
            raise NotAuthenticatedError("no tokens stored; run the authorization flow first")
        return tokens

    def passport_scoped(self) -> Flow[TokenSet]:
        """Current tokens, which must hold a Passport-Scoped Access Token."""
        tokens = yield from self.tokens()
        if tokens.scope is not None and PASSPORT_SCOPE not in tokens.scope:
            raise InsufficientScopeError(
                f"the Broker did not grant the '{PASSPORT_SCOPE}' scope; "
                "the access token is not a Passport-Scoped Access Token"
            )
        return tokens

    # -- visas and passports -------------------------------------------------

    def fetch_visas(self, tokens: TokenSet) -> Flow[UserInfoVisas]:
        metadata = yield from self.metadata()
        subject, visas, claims = yield from oidc.fetch_userinfo(
            metadata,
            self._keys,
            self.profile,
            tokens.access_token,
            expected_subject=tokens.subject,
        )
        return UserInfoVisas(issuer=self.issuer, subject=subject, visas=visas, claims=claims)

    @staticmethod
    def passport_resources(destinations: Sequence[str]) -> tuple[str, ...]:
        resources = tuple(destinations)
        if not resources:
            raise ValueError("name at least one destination the Passport is intended for")
        check_destinations(resources)
        return resources

    def exchange_for_passport(
        self, tokens: TokenSet, resources: tuple[str, ...], send_resource_indicators: bool
    ) -> Flow[PassportToken]:
        metadata = yield from self.metadata()
        passport = yield from oidc.exchange_for_passport(
            metadata,
            self._credentials,
            self.profile,
            tokens.access_token,
            resources=resources if send_resource_indicators else (),
        )
        return PassportToken(token=passport, destinations=resources)


class AAIClient:
    """One OAuth client registered at one Broker.

    Typical use::

        client = AAIClient(issuer=..., client_id=..., redirect_uri=...)
        request = client.begin_authorization()      # send the user to request.url
        client.complete_authorization(request, callback_url)
        visas = client.fetch_visas()                # legacy UserInfo flow
        passport = client.exchange_for_passport(destinations=[...])  # AAI 1.2

    The methods block on network calls. Under asyncio use :class:`AsyncAAIClient`.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        client_auth_method: str = "client_secret_basic",
        scopes: Sequence[str] = ("openid", PASSPORT_SCOPE),
        profile: AAIProfile = AAI_1_2,
        transport: HttpTransport | None = None,
        url_policy: UrlPolicy | None = None,
        token_store: TokenStore | None = None,
        store_key: str = "default",
        clock: Clock = time.time,
    ):
        self._flows = _ClientFlows(
            policy=url_policy or UrlPolicy(),
            issuer=issuer,
            client_id=client_id,
            redirect_uri=redirect_uri,
            client_secret=client_secret,
            client_auth_method=client_auth_method,
            scopes=scopes,
            profile=profile,
            store_key=store_key,
            clock=clock,
        )
        self.issuer = issuer
        self.profile = profile
        self._http = SafeHttp(transport, url_policy)
        self._store: TokenStore = token_store or InMemoryTokenStore()

    @property
    def url_policy(self) -> UrlPolicy:
        """The URL policy this client applies to every address it contacts."""
        return self._http.policy

    # -- discovery -----------------------------------------------------------

    def metadata(self) -> ProviderMetadata:
        return run(self._flows.metadata(), self._http)

    # -- authentication ------------------------------------------------------

    def begin_authorization(
        self, extra_params: Mapping[str, str] | None = None
    ) -> AuthorizationRequest:
        """Start Authorization Code + PKCE. Redirect the user to ``.url`` and keep the object."""
        return run(self._flows.begin_authorization(extra_params), self._http)

    def complete_authorization(
        self, request: AuthorizationRequest, callback: str | Mapping[str, str]
    ) -> TokenSet:
        """Finish the flow from the redirect URL (or its query parameters)."""
        return run(self._flows.complete_authorization(request, callback), self._http, self._store)

    def refresh(self) -> TokenSet:
        """Use the refresh token. Raises if none was issued or the Broker refuses it."""
        return run(self._flows.refresh(), self._http, self._store)

    def tokens(self) -> TokenSet:
        """Current tokens, refreshed if expired. Raises instead of returning stale tokens."""
        return run(self._flows.tokens(), self._http, self._store)

    def sign_out(self) -> None:
        """Forget the stored tokens (local only; does not revoke them at the Broker)."""
        run(self._flows.sign_out(), self._http, self._store)

    # -- visas and passports -------------------------------------------------

    def fetch_visas(self) -> UserInfoVisas:
        """Legacy flow: get the user's Visas from the Broker's UserInfo endpoint.

        The returned Visa JWTs are unverified strings. Validate them with a
        :class:`~ga4gh_aai.clearinghouse.Clearinghouse` before relying on them.
        """
        tokens = run(self._flows.passport_scoped(), self._http, self._store)
        return run(self._flows.fetch_visas(tokens), self._http)

    def exchange_for_passport(
        self, destinations: Sequence[str], *, send_resource_indicators: bool = True
    ) -> PassportToken:
        """AAI 1.2 flow: exchange the access token for a Passport JWT for ``destinations``.

        ``destinations`` are the base URLs of the services (Passport Clearinghouses) the
        Passport will be presented to. They are sent as RFC 8693 ``resource`` parameters
        unless ``send_resource_indicators`` is False, and the returned token refuses to
        produce an Authorization header for any other URL.

        Raises :class:`~ga4gh_aai.errors.UnsupportedFeatureError` if the Broker does not
        support token exchange; fall back to :meth:`fetch_visas` explicitly if appropriate.
        """
        resources = self._flows.passport_resources(destinations)
        tokens = run(self._flows.passport_scoped(), self._http, self._store)
        return run(
            self._flows.exchange_for_passport(tokens, resources, send_resource_indicators),
            self._http,
        )


class AsyncAAIClient:
    """:class:`AAIClient` for asyncio: the same arguments, steps and errors.

    Every method is a coroutine::

        client = AsyncAAIClient(issuer=..., client_id=..., redirect_uri=...)
        request = await client.begin_authorization()
        await client.complete_authorization(request, callback_url)
        passport = await client.exchange_for_passport(destinations=[...])

    ``transport`` is an :class:`~ga4gh_aai.http.AsyncHttpTransport`; the default uses
    ``httpx.AsyncClient``. ``token_store`` may be an
    :class:`~ga4gh_aai.storage.AsyncTokenStore` or a plain
    :class:`~ga4gh_aai.storage.TokenStore` that does not block.

    Concurrent calls are safe. Reading, refreshing and replacing the stored tokens
    happens one call at a time, so an expired access token is refreshed once however
    many tasks ask for it; the UserInfo and token-exchange requests then run in parallel.

    Close it with :meth:`aclose` or use it as an ``async with`` block.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        client_auth_method: str = "client_secret_basic",
        scopes: Sequence[str] = ("openid", PASSPORT_SCOPE),
        profile: AAIProfile = AAI_1_2,
        transport: AsyncHttpTransport | None = None,
        url_policy: UrlPolicy | None = None,
        token_store: TokenStore | AsyncTokenStore | None = None,
        store_key: str = "default",
        clock: Clock = time.time,
    ):
        self._flows = _ClientFlows(
            policy=url_policy or UrlPolicy(),
            issuer=issuer,
            client_id=client_id,
            redirect_uri=redirect_uri,
            client_secret=client_secret,
            client_auth_method=client_auth_method,
            scopes=scopes,
            profile=profile,
            store_key=store_key,
            clock=clock,
        )
        self.issuer = issuer
        self.profile = profile
        self._http = AsyncSafeHttp(transport, url_policy)
        self._store: TokenStore | AsyncTokenStore = token_store or InMemoryTokenStore()
        self._token_lock = asyncio.Lock()

    @property
    def url_policy(self) -> UrlPolicy:
        """The URL policy this client applies to every address it contacts."""
        return self._http.policy

    async def metadata(self) -> ProviderMetadata:
        return await run_async(self._flows.metadata(), self._http)

    async def begin_authorization(
        self, extra_params: Mapping[str, str] | None = None
    ) -> AuthorizationRequest:
        """See :meth:`AAIClient.begin_authorization`."""
        return await run_async(self._flows.begin_authorization(extra_params), self._http)

    async def complete_authorization(
        self, request: AuthorizationRequest, callback: str | Mapping[str, str]
    ) -> TokenSet:
        """See :meth:`AAIClient.complete_authorization`."""
        async with self._token_lock:
            return await run_async(
                self._flows.complete_authorization(request, callback), self._http, self._store
            )

    async def refresh(self) -> TokenSet:
        """See :meth:`AAIClient.refresh`."""
        async with self._token_lock:
            return await run_async(self._flows.refresh(), self._http, self._store)

    async def tokens(self) -> TokenSet:
        """See :meth:`AAIClient.tokens`."""
        async with self._token_lock:
            return await run_async(self._flows.tokens(), self._http, self._store)

    async def sign_out(self) -> None:
        """See :meth:`AAIClient.sign_out`."""
        async with self._token_lock:
            await run_async(self._flows.sign_out(), self._http, self._store)

    async def _passport_scoped(self) -> TokenSet:
        async with self._token_lock:
            return await run_async(self._flows.passport_scoped(), self._http, self._store)

    async def fetch_visas(self) -> UserInfoVisas:
        """See :meth:`AAIClient.fetch_visas`."""
        tokens = await self._passport_scoped()
        return await run_async(self._flows.fetch_visas(tokens), self._http)

    async def exchange_for_passport(
        self, destinations: Sequence[str], *, send_resource_indicators: bool = True
    ) -> PassportToken:
        """See :meth:`AAIClient.exchange_for_passport`."""
        resources = self._flows.passport_resources(destinations)
        tokens = await self._passport_scoped()
        return await run_async(
            self._flows.exchange_for_passport(tokens, resources, send_resource_indicators),
            self._http,
        )

    async def aclose(self) -> None:
        """Close the default HTTP client. A transport you supplied stays open."""
        await self._http.aclose()

    async def __aenter__(self) -> AsyncAAIClient:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self._http.aclose()
