"""Client role facade: authenticate a researcher and obtain Visas or a Passport.

The client does not decide access and does not validate Visas for authorization;
that is the clearinghouse role (:mod:`ga4gh_aai.clearinghouse`).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit

from . import oidc
from .discovery import MetadataProvider, ProviderMetadata
from .errors import (
    InsufficientScopeError,
    NotAuthenticatedError,
    OAuthError,
    TokenExpiredError,
)
from .http import HttpTransport, SafeHttp, UrlPolicy
from .keys import KeyResolver
from .models import PassportToken, SecretToken, TokenSet, UserInfoVisas, check_destinations
from .oidc import AuthorizationRequest, ClientCredentials
from .profile import AAI_1_2, PASSPORT_SCOPE, AAIProfile
from .storage import InMemoryTokenStore, TokenStore

Clock = Callable[[], float]


class AAIClient:
    """One OAuth client registered at one Broker.

    Typical use::

        client = AAIClient(issuer=..., client_id=..., redirect_uri=...)
        request = client.begin_authorization()      # send the user to request.url
        client.complete_authorization(request, callback_url)
        visas = client.fetch_visas()                # legacy UserInfo flow
        passport = client.exchange_for_passport(destinations=[...])  # AAI 1.2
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
        if "openid" not in scopes:
            raise ValueError("the 'openid' scope is required")
        self.issuer = issuer
        self.profile = profile
        self._credentials = ClientCredentials(client_id, client_secret, client_auth_method)  # type: ignore[arg-type]
        self._redirect_uri = redirect_uri
        self._scopes = tuple(scopes)
        self._clock = clock
        self._http = SafeHttp(transport, url_policy)
        self._http.policy.check(issuer, "issuer")
        self._metadata = MetadataProvider(self._http, clock=clock)
        self._keys = KeyResolver(self._http, clock=clock)
        self._store: TokenStore = token_store or InMemoryTokenStore()
        self._store_key = store_key

    @property
    def url_policy(self) -> UrlPolicy:
        """The URL policy this client applies to every address it contacts."""
        return self._http.policy

    # -- discovery -----------------------------------------------------------

    def metadata(self) -> ProviderMetadata:
        return self._metadata.get(self.issuer)

    # -- authentication ------------------------------------------------------

    def begin_authorization(
        self, extra_params: Mapping[str, str] | None = None
    ) -> AuthorizationRequest:
        """Start Authorization Code + PKCE. Redirect the user to ``.url`` and keep the object."""
        return oidc.build_authorization_request(
            self.metadata(),
            client_id=self._credentials.client_id,
            redirect_uri=self._redirect_uri,
            scopes=self._scopes,
            extra_params=extra_params,
        )

    def complete_authorization(
        self, request: AuthorizationRequest, callback: str | Mapping[str, str]
    ) -> TokenSet:
        """Finish the flow from the redirect URL (or its query parameters)."""
        params = (
            dict(parse_qsl(urlsplit(callback).query)) if isinstance(callback, str) else callback
        )
        code = oidc.authorization_code_from_callback(request, params, self.issuer)
        tokens = oidc.redeem_authorization_code(
            self._http,
            self.metadata(),
            self._credentials,
            self._keys,
            self.profile,
            request,
            code,
            clock=self._clock,
        )
        self._store.save(self._store_key, tokens)
        return tokens

    def refresh(self) -> TokenSet:
        """Use the refresh token. Raises if none was issued or the Broker refuses it."""
        tokens = self._stored()
        refreshed = oidc.refresh_tokens(
            self._http, self.metadata(), self._credentials, tokens, clock=self._clock
        )
        self._store.save(self._store_key, refreshed)
        return refreshed

    def tokens(self) -> TokenSet:
        """Current tokens, refreshed if expired. Raises instead of returning stale tokens."""
        tokens = self._stored()
        if not tokens.is_expired(self._clock()):
            return tokens
        if tokens.refresh_token is None:
            raise TokenExpiredError(
                "the access token has expired and no refresh token was issued; re-authenticate"
            )
        try:
            return self.refresh()
        except OAuthError as error:
            raise TokenExpiredError(
                f"the access token has expired and refresh failed ({error.error}); re-authenticate"
            ) from error

    def sign_out(self) -> None:
        """Forget the stored tokens (local only; does not revoke them at the Broker)."""
        self._store.delete(self._store_key)

    def _stored(self) -> TokenSet:
        tokens = self._store.load(self._store_key)
        if tokens is None:
            raise NotAuthenticatedError("no tokens stored; run the authorization flow first")
        return tokens

    def _passport_scoped_access_token(self) -> tuple[TokenSet, SecretToken]:
        tokens = self.tokens()
        if tokens.scope is not None and PASSPORT_SCOPE not in tokens.scope:
            raise InsufficientScopeError(
                f"the Broker did not grant the '{PASSPORT_SCOPE}' scope; "
                "the access token is not a Passport-Scoped Access Token"
            )
        return tokens, tokens.access_token

    # -- visas and passports -------------------------------------------------

    def fetch_visas(self) -> UserInfoVisas:
        """Legacy flow: get the user's Visas from the Broker's UserInfo endpoint.

        The returned Visa JWTs are unverified strings. Validate them with a
        :class:`~ga4gh_aai.clearinghouse.Clearinghouse` before relying on them.
        """
        tokens, access_token = self._passport_scoped_access_token()
        subject, visas, claims = oidc.fetch_userinfo(
            self._http,
            self.metadata(),
            self._keys,
            self.profile,
            access_token,
            expected_subject=tokens.subject,
        )
        return UserInfoVisas(issuer=self.issuer, subject=subject, visas=visas, claims=claims)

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
        resources = tuple(destinations)
        if not resources:
            raise ValueError("name at least one destination the Passport is intended for")
        check_destinations(resources)
        _, access_token = self._passport_scoped_access_token()
        passport = oidc.exchange_for_passport(
            self._http,
            self.metadata(),
            self._credentials,
            self.profile,
            access_token,
            resources=resources if send_resource_indicators else (),
        )
        return PassportToken(token=passport, destinations=resources)
