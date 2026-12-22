from __future__ import annotations

import time
from urllib.parse import parse_qsl, urlsplit

import pytest

from aai_fakes import BROKER, CLIENT_SECRET, DRS, REDIRECT, Env
from ga4gh_aai import AAI_1_0, UrlPolicy, errors


@pytest.fixture
def env(both_apis: Env) -> Env:
    return both_apis


def test_authorization_request_uses_pkce_state_and_nonce(env: Env):
    request = env.client().begin_authorization()
    params = dict(parse_qsl(urlsplit(request.url).query))
    assert request.url.startswith(BROKER + "/authorize?")
    assert params["code_challenge_method"] == "S256"
    assert params["scope"] == "openid ga4gh_passport_v1"
    assert params["state"] == request.state and params["nonce"] == request.nonce
    assert request.code_verifier not in request.url
    assert request.code_verifier not in repr(request)


def test_code_flow_issues_tokens_and_validates_id_token(env: Env):
    client = env.signed_in_client()
    tokens = client.tokens()
    assert tokens.subject == "alice"
    assert tokens.scope == ("openid", "ga4gh_passport_v1")
    assert tokens.refresh_token is not None


def test_public_client_sends_no_secret(env: Env):
    client = env.client(client_secret=None)
    request = client.begin_authorization()
    with pytest.raises(errors.OAuthError) as caught:  # fake broker requires the secret
        client.complete_authorization(request, env.broker.authorize(request.url))
    assert caught.value.error == "invalid_client"
    token_call = env.network.requests[-1]
    assert "Authorization" not in token_call.headers
    assert token_call.form["client_id"] == "portal"
    assert "client_secret" not in token_call.form


def test_state_mismatch_is_rejected_before_the_token_endpoint(env: Env):
    client = env.client()
    request = client.begin_authorization()
    with pytest.raises(errors.StateMismatchError):
        client.complete_authorization(request, f"{REDIRECT}?code=abc&state=forged")
    assert not any(url.endswith("/token") for url in env.network.urls())


def test_authorization_error_response_is_surfaced(env: Env):
    client = env.client()
    request = client.begin_authorization()
    with pytest.raises(errors.OAuthError) as caught:
        client.complete_authorization(request, {"error": "access_denied", "state": request.state})
    assert caught.value.error == "access_denied"


def test_id_token_with_wrong_nonce_is_rejected(env: Env):
    client = env.client()
    request = client.begin_authorization()
    other = client.begin_authorization()
    callback = env.broker.authorize(other.url)  # code bound to another request's nonce
    code = dict(parse_qsl(urlsplit(callback).query))["code"]
    env.broker._codes[code].challenge = dict(parse_qsl(urlsplit(request.url).query))[
        "code_challenge"
    ]
    with pytest.raises(errors.InvalidClaimsError):
        client.complete_authorization(request, {"code": code, "state": request.state})


def test_not_authenticated(env: Env):
    with pytest.raises(errors.NotAuthenticatedError):
        env.client().fetch_visas()


# --- legacy UserInfo flow ------------------------------------------------------


def test_userinfo_flow_returns_visas(env: Env):
    visa = env.issuer.visa()
    env.broker.visas["alice"] = [visa]
    result = env.signed_in_client().fetch_visas()
    assert result.subject == "alice"
    assert result.visas == (visa,)


def test_userinfo_flow_works_under_the_1_0_profile(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]
    client = env.signed_in_client(profile=AAI_1_0)
    assert len(client.fetch_visas().visas) == 1
    with pytest.raises(errors.UnsupportedFeatureError):
        client.exchange_for_passport([DRS])


def test_signed_userinfo_response_is_verified(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]
    env.broker.userinfo_as_jwt = True
    assert len(env.signed_in_client().fetch_visas().visas) == 1


def test_userinfo_without_passport_scope_is_an_explicit_error(env: Env):
    env.broker.granted_scope = "openid"
    client = env.signed_in_client()
    with pytest.raises(errors.InsufficientScopeError):
        client.fetch_visas()
    with pytest.raises(errors.InsufficientScopeError):
        client.exchange_for_passport([DRS])


# --- token exchange flow -------------------------------------------------------


def test_token_exchange_returns_passport_for_destination(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]
    client = env.signed_in_client()
    passport = client.exchange_for_passport([DRS])
    form = env.network.requests[-1].form
    assert form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert form["requested_token_type"] == "urn:ga4gh:params:oauth:token-type:passport"
    assert form["subject_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert form["resource"] == [DRS]
    # The passport validates at the clearinghouse it was requested for.
    evidence = env.clearinghouse(identity_binding="broker").validate_passport(
        passport.token.reveal()
    )
    assert [v.type for v in evidence.visas] == ["ControlledAccessGrants"]


@pytest.mark.parametrize("advertised", [True, False])
def test_token_exchange_unsupported_is_explicit(env: Env, advertised: bool):
    env.broker.supports_token_exchange = False
    env.broker.advertise_grants = advertised
    client = env.signed_in_client()
    with pytest.raises(errors.UnsupportedFeatureError):
        client.exchange_for_passport([DRS])


def test_token_exchange_requires_passport_token_type(env: Env, monkeypatch):
    client = env.signed_in_client()
    original = env.broker._token

    def wrong_type(request):
        response = original(request)
        return type(response)(
            200, response.headers, response.body.replace(b"token-type:passport", b"token-type:jwt")
        )

    monkeypatch.setattr(env.broker, "_token", wrong_type)
    with pytest.raises(errors.ProtocolError):
        client.exchange_for_passport([DRS])


# --- which token goes where ----------------------------------------------------


def test_access_token_only_ever_reaches_the_broker(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]
    client = env.signed_in_client()
    access_token = client.tokens().access_token.reveal()
    client.fetch_visas()
    client.exchange_for_passport([DRS])
    carrying = env.network.requests_carrying(access_token)
    assert {r.url for r in carrying} == {BROKER + "/userinfo", BROKER + "/token"}
    # ... and the client secret only reaches the token endpoint.
    import base64

    basic = base64.b64encode(f"portal:{CLIENT_SECRET}".encode()).decode()
    assert {r.url for r in env.network.requests_carrying(basic)} == {BROKER + "/token"}


def test_passport_is_bound_to_its_destinations(env: Env):
    client = env.signed_in_client()
    passport = client.exchange_for_passport([DRS])
    header = passport.bearer_for(DRS + "/objects/abc")
    assert header["Authorization"] == "Bearer " + passport.token.reveal()
    for elsewhere in (
        "https://evil.example/ga4gh/drs/v1/objects/abc",
        "https://drs.example/other",
        "https://drs.example/ga4gh/drs/v1/../../admin",
        "http://drs.example/ga4gh/drs/v1/objects/abc",
        "https://drs.example.evil.example/ga4gh/drs/v1",
    ):
        with pytest.raises(errors.TokenAudienceError):
            passport.bearer_for(elsewhere)


def test_tokens_are_redacted_in_repr(env: Env):
    client = env.signed_in_client()
    tokens = client.tokens()
    passport = client.exchange_for_passport([DRS])
    for secret in (tokens.access_token.reveal(), tokens.refresh_token.reveal()):
        assert secret not in repr(tokens) and secret not in str(tokens.access_token)
    assert passport.token.reveal() not in repr(passport)


# --- expiry and refresh --------------------------------------------------------


def test_expired_token_is_refreshed(env: Env):
    now = [time.time()]
    client = env.signed_in_client(clock=lambda: now[0])
    first = client.tokens()
    now[0] += env.broker.access_token_ttl + 1
    second = client.tokens()
    assert second.access_token != first.access_token
    assert second.subject == "alice"


def test_expired_token_without_refresh_token_raises(env: Env):
    env.broker.issue_refresh_tokens = False
    now = [time.time()]
    client = env.signed_in_client(clock=lambda: now[0])
    now[0] += env.broker.access_token_ttl + 1
    with pytest.raises(errors.TokenExpiredError):
        client.fetch_visas()
    with pytest.raises(errors.UnsupportedFeatureError):
        client.refresh()


def test_failed_refresh_is_surfaced(env: Env):
    now = [time.time()]
    client = env.signed_in_client(clock=lambda: now[0])
    env.broker._refresh.clear()  # revoked at the broker
    now[0] += env.broker.access_token_ttl + 1
    with pytest.raises(errors.TokenExpiredError):
        client.tokens()


# --- transport security --------------------------------------------------------


def test_http_issuer_is_refused_unless_explicitly_allowed(env: Env):
    with pytest.raises(errors.InsecureTransportError):
        env.client(issuer="http://localhost:8080/oidc")
    env.client(
        issuer="http://localhost:8080/oidc",
        url_policy=UrlPolicy(allow_insecure_hosts={"localhost"}),
    )


def test_metadata_with_insecure_endpoint_is_refused(env: Env):
    env.broker.metadata_overrides["token_endpoint"] = "http://broker.example/oidc/token"
    with pytest.raises(errors.InsecureTransportError):
        env.client().begin_authorization()


def test_metadata_for_a_different_issuer_is_refused(env: Env):
    env.broker.metadata_overrides["issuer"] = "https://other.example"
    with pytest.raises(errors.DiscoveryError):
        env.client().begin_authorization()


def test_network_failure_is_typed(env: Env):
    env.network.handlers.clear()
    with pytest.raises(errors.NetworkError):
        env.client().begin_authorization()
