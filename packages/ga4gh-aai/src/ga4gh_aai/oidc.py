"""Protocol steps (strategies) used by the client facade and the clearinghouse.

Each function is exactly one protocol interaction. The ones that talk to the Broker
are flows (see :mod:`ga4gh_aai._flow`): the blocking and asyncio facades run the same
step, so its checks cannot differ between them.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal
from urllib.parse import quote, urlencode

from pydantic import Field, field_validator

from . import _jwt
from ._flow import Flow, http_request
from ._model import ErrorType, WireModel
from .discovery import ProviderMetadata
from .errors import (
    ConfigurationError,
    InvalidAudienceError,
    InvalidClaimsError,
    OAuthError,
    ProtocolError,
    StateMismatchError,
    UnsupportedFeatureError,
)
from .http import HttpResponse
from .keys import KeyResolver
from .models import SecretToken, TokenSet
from .profile import (
    ACCESS_TOKEN_TYPE,
    PASSPORT_CLAIM,
    PASSPORT_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT,
    AAIProfile,
)

Clock = Callable[[], float]


@dataclass(frozen=True)
class ClientCredentials:
    """How this client authenticates to the token endpoint.

    No ``client_secret`` means a public client (PKCE only). Never ship a secret
    in a browser or a distributed application.
    """

    client_id: str
    client_secret: str | None = field(default=None, repr=False)
    method: Literal["client_secret_basic", "client_secret_post"] = "client_secret_basic"

    def apply(self, form: dict[str, str | list[str]], headers: dict[str, str]) -> None:
        if self.client_secret is None:
            form["client_id"] = self.client_id
        elif self.method == "client_secret_post":
            form["client_id"] = self.client_id
            form["client_secret"] = self.client_secret
        else:
            pair = f"{quote(self.client_id, safe='')}:{quote(self.client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()


@dataclass(frozen=True)
class AuthorizationRequest:
    """State of an in-flight authorization. Keep it server-side (e.g. in the user's session)."""

    url: str
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str


def build_authorization_request(
    metadata: ProviderMetadata,
    *,
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...],
    extra_params: Mapping[str, str] | None = None,
) -> AuthorizationRequest:
    """Authorization Code flow with PKCE (S256), ``state`` and ``nonce``."""
    methods = metadata.code_challenge_methods_supported
    if methods is not None and "S256" not in methods:
        raise UnsupportedFeatureError(f"{metadata.issuer} does not advertise PKCE S256")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    for key, value in (extra_params or {}).items():
        if key in params:
            raise ConfigurationError(f"extra parameter '{key}' would override a protocol parameter")
        params[key] = value
    endpoint = metadata.require("authorization_endpoint")
    separator = "&" if "?" in endpoint else "?"
    return AuthorizationRequest(
        url=endpoint + separator + urlencode(params),
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
    )


def authorization_code_from_callback(
    request: AuthorizationRequest, params: Mapping[str, str], issuer: str
) -> str:
    """Check the authorization response belongs to ``request`` and return the code."""
    state = params.get("state")
    if not state or not hmac.compare_digest(state.encode(), request.state.encode()):
        raise StateMismatchError("authorization response 'state' does not match")
    if "error" in params:
        raise OAuthError(params["error"], params.get("error_description"))
    # RFC 9207: if the provider identifies itself, it has to be the one we asked.
    if "iss" in params and params["iss"] != issuer:
        raise StateMismatchError("authorization response came from a different issuer")
    code = params.get("code")
    if not code:
        raise ProtocolError("authorization response has neither 'code' nor 'error'")
    return code


# --- token endpoint ----------------------------------------------------------


def _token_endpoint_call(
    metadata: ProviderMetadata,
    credentials: ClientCredentials,
    form: dict[str, str | list[str]],
) -> Flow[dict[str, Any]]:
    headers = {"Accept": "application/json"}
    credentials.apply(form, headers)
    response = yield from http_request(
        "POST", metadata.require("token_endpoint"), "token", headers=headers, form=form
    )
    if response.status != 200:
        raise _oauth_error(response)
    return response.json_object("token response")


def _oauth_error(response: HttpResponse) -> Exception:
    try:
        body = response.json_object("error response")
    except ProtocolError:
        body = {}
    error = body.get("error")
    if isinstance(error, str):
        description = body.get("error_description")
        return OAuthError(
            error, description if isinstance(description, str) else None, response.status
        )
    return ProtocolError(f"token endpoint returned HTTP {response.status} without an OAuth error")


class _TokenResponse(WireModel):
    """RFC 6749 section 5.1."""

    error_type: ClassVar[ErrorType] = ProtocolError
    label: ClassVar[str] = "token response"

    access_token: str = Field(min_length=1)
    token_type: str
    expires_in: float | None = None
    scope: str | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    issued_token_type: str | None = None

    @field_validator("token_type")
    @classmethod
    def _bearer(cls, value: str) -> str:
        if value.lower() != "bearer":
            raise ValueError("is not Bearer")
        return value


def _token_set(
    body: dict[str, Any],
    *,
    issuer: str,
    now: float,
    previous: TokenSet | None = None,
    subject: str | None = None,
) -> TokenSet:
    response = _TokenResponse.parse(body)
    return TokenSet(
        issuer=issuer,
        access_token=SecretToken(response.access_token),
        token_type="Bearer",  # noqa: S106
        expires_at=now + response.expires_in if response.expires_in is not None else None,
        scope=tuple(response.scope.split())
        if response.scope is not None
        else (previous.scope if previous else None),
        refresh_token=SecretToken(response.refresh_token)
        if response.refresh_token
        else (previous.refresh_token if previous else None),
        id_token=SecretToken(response.id_token) if response.id_token else None,
        subject=subject or (previous.subject if previous else None),
    )


def redeem_authorization_code(
    metadata: ProviderMetadata,
    credentials: ClientCredentials,
    keys: KeyResolver,
    profile: AAIProfile,
    request: AuthorizationRequest,
    code: str,
    *,
    clock: Clock,
    leeway: float = 60.0,
) -> Flow[TokenSet]:
    body = yield from _token_endpoint_call(
        metadata,
        credentials,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": request.redirect_uri,
            "code_verifier": request.code_verifier,
        },
    )
    id_token = body.get("id_token")
    if not isinstance(id_token, str):
        raise ProtocolError("token response has no 'id_token' although 'openid' was requested")
    claims = yield from validate_id_token(
        id_token,
        metadata,
        keys,
        profile,
        client_id=credentials.client_id,
        nonce=request.nonce,
        now=clock(),
        leeway=leeway,
    )
    return _token_set(body, issuer=metadata.issuer, now=clock(), subject=claims["sub"])


def refresh_tokens(
    metadata: ProviderMetadata,
    credentials: ClientCredentials,
    tokens: TokenSet,
    *,
    clock: Clock,
) -> Flow[TokenSet]:
    if tokens.refresh_token is None:
        raise UnsupportedFeatureError("no refresh token was issued; the user must re-authenticate")
    body = yield from _token_endpoint_call(
        metadata,
        credentials,
        {"grant_type": "refresh_token", "refresh_token": tokens.refresh_token.reveal()},
    )
    return _token_set(body, issuer=metadata.issuer, now=clock(), previous=tokens)


def exchange_for_passport(
    metadata: ProviderMetadata,
    credentials: ClientCredentials,
    profile: AAIProfile,
    access_token: SecretToken,
    *,
    resources: tuple[str, ...] = (),
) -> Flow[SecretToken]:
    """RFC 8693 token exchange of a Passport-Scoped Access Token for a Passport JWT."""
    if not profile.passport_token_exchange:
        raise UnsupportedFeatureError(
            f"token exchange for a Passport is not part of AAI {profile.version}; "
            "use the UserInfo flow"
        )
    grants = metadata.grant_types_supported
    if grants is not None and TOKEN_EXCHANGE_GRANT not in grants:
        raise UnsupportedFeatureError(
            f"{metadata.issuer} does not advertise the token-exchange grant; use the UserInfo flow"
        )
    form: dict[str, str | list[str]] = {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "requested_token_type": PASSPORT_TOKEN_TYPE,
        "subject_token": access_token.reveal(),
        "subject_token_type": ACCESS_TOKEN_TYPE,
    }
    if resources:
        form["resource"] = list(resources)
    try:
        body = yield from _token_endpoint_call(metadata, credentials, form)
    except OAuthError as error:
        if error.error == "unsupported_grant_type":
            raise UnsupportedFeatureError(
                f"{metadata.issuer} does not support token exchange; use the UserInfo flow"
            ) from error
        raise
    response = _TokenResponse.parse(body)
    if response.issued_token_type != PASSPORT_TOKEN_TYPE:
        raise ProtocolError("token exchange did not issue a GA4GH Passport")
    return SecretToken(response.access_token)


# --- ID token and UserInfo ---------------------------------------------------


def validate_id_token(
    id_token: str,
    metadata: ProviderMetadata,
    keys: KeyResolver,
    profile: AAIProfile,
    *,
    client_id: str,
    nonce: str,
    now: float,
    leeway: float = 60.0,
) -> Flow[dict[str, Any]]:
    unverified = _jwt.decode_unverified(id_token)
    alg = _jwt.permitted_alg(unverified.header, profile)
    kid = unverified.header.get("kid")
    key = yield from keys.from_url(
        metadata.require("jwks_uri"), kid if isinstance(kid, str) else None, alg
    )
    claims = _jwt.verify_signature(id_token, key, alg)
    if claims.get("iss") != metadata.issuer:
        raise InvalidClaimsError("ID token was issued by a different issuer")
    audience = _jwt.audiences(claims)
    if client_id not in audience:
        raise InvalidAudienceError("ID token is not addressed to this client")
    if len(audience) > 1 and claims.get("azp") != client_id:
        raise InvalidAudienceError("ID token has several audiences and 'azp' is not this client")
    _jwt.check_times(claims, now, leeway)
    _jwt.string(claims, "sub")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(
        token_nonce.encode(), nonce.encode()
    ):
        raise InvalidClaimsError("ID token 'nonce' does not match the authorization request")
    return claims


def fetch_userinfo(
    metadata: ProviderMetadata,
    keys: KeyResolver,
    profile: AAIProfile,
    access_token: SecretToken,
    *,
    expected_subject: str | None = None,
) -> Flow[tuple[str, tuple[str, ...], dict[str, Any]]]:
    """Call the Broker's UserInfo endpoint. Returns (sub, unverified visa JWTs, all claims).

    The access token is sent only to the ``userinfo_endpoint`` from the Broker's metadata.
    """
    response = yield from http_request(
        "GET",
        metadata.require("userinfo_endpoint"),
        "userinfo",
        headers={"Authorization": f"Bearer {access_token.reveal()}"},
    )
    if response.status in (401, 403):
        raise OAuthError(
            _www_authenticate_error(response) or "invalid_token",
            "the Broker rejected the access token at the UserInfo endpoint",
            response.status,
        )
    if response.status != 200:
        raise ProtocolError(f"UserInfo endpoint returned HTTP {response.status}")
    content_type = (response.header("content-type") or "").split(";")[0].strip().lower()
    if content_type == "application/jwt":
        token = response.body.decode("ascii", errors="replace").strip()
        unverified = _jwt.decode_unverified(token)
        alg = _jwt.permitted_alg(unverified.header, profile)
        kid = unverified.header.get("kid")
        key = yield from keys.from_url(
            metadata.require("jwks_uri"), kid if isinstance(kid, str) else None, alg
        )
        claims = _jwt.verify_signature(token, key, alg)
        if claims.get("iss", metadata.issuer) != metadata.issuer:
            raise InvalidClaimsError("signed UserInfo response names a different issuer")
    else:
        claims = response.json_object("UserInfo response")

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise ProtocolError("UserInfo response has no 'sub'")
    if expected_subject is not None and subject != expected_subject:
        raise ProtocolError("UserInfo 'sub' does not match the authenticated user")
    visas = claims.get(PASSPORT_CLAIM)
    if visas is None:
        raise ProtocolError(
            f"UserInfo response has no '{PASSPORT_CLAIM}' claim; was the "
            f"'{PASSPORT_CLAIM}' scope granted?"
        )
    if not isinstance(visas, list) or not all(isinstance(v, str) for v in visas):
        raise ProtocolError(f"UserInfo '{PASSPORT_CLAIM}' is not a list of visa JWTs")
    return subject, tuple(visas), claims


def _www_authenticate_error(response: HttpResponse) -> str | None:
    challenge = response.header("www-authenticate") or ""
    marker = 'error="'
    start = challenge.find(marker)
    if start == -1:
        return None
    end = challenge.find('"', start + len(marker))
    return challenge[start + len(marker) : end] if end != -1 else None
