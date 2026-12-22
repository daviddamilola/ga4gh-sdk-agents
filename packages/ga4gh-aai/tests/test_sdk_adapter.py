"""The adapter for the GA4GH SDK Python bindings (ga4gh_aai.sdk)."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import jwt
import pytest

from aai_fakes import BROKER, DRS, Env
from ga4gh_aai import UrlPolicy, errors
from ga4gh_aai.sdk import PassportProvider, use_passports

TES = "https://tes.example/ga4gh/tes/v1"


class FakeConfiguration:
    """Stands in for ga4gh_sdk.Configuration."""

    def __init__(self, base_path: str):
        self.base_path = base_path
        self.provider: Any = None
        self.audience: str | None = None

    def get_base_path(self) -> str:
        return self.base_path

    def set_token_provider(self, provider: Any, *, audience: str | None = None) -> None:
        self.provider, self.audience = provider, audience


def claims_of(token: str) -> dict[str, Any]:
    return jwt.decode(token, options={"verify_signature": False})


def test_provider_returns_a_passport_for_the_audience_with_its_reuse_time(env: Env):
    provider = PassportProvider(env.signed_in_client(), destinations=[DRS])
    token, reusable_for = provider(DRS)
    assert claims_of(token)["aud"] == [DRS]
    assert 200 < reusable_for <= 270  # fake Passports last 300 s; margin is 30 s
    assert env.network.requests[-1].form["resource"] == [DRS]


def test_passport_goes_only_to_the_broker(env: Env):
    provider = PassportProvider(env.signed_in_client(), destinations=[DRS])
    token, _ = provider(DRS)
    assert not env.network.requests_carrying(token)  # the adapter itself sends it nowhere
    assert all(url.startswith(BROKER) for url in env.network.urls())


def test_audience_outside_the_destinations_is_refused_without_an_exchange(env: Env):
    provider = PassportProvider(env.signed_in_client(), destinations=[DRS])
    before = len(env.network.requests)
    for audience in (TES, "https://drs.example/other", DRS + "/../../admin", "", None):
        with pytest.raises(errors.TokenAudienceError):
            provider(audience)  # type: ignore[arg-type]
    assert len(env.network.requests) == before


def test_sub_path_of_a_destination_is_accepted(env: Env):
    provider = PassportProvider(env.signed_in_client(), destinations=["https://drs.example"])
    token, _ = provider(DRS)
    assert claims_of(token)["aud"] == [DRS]


def test_insecure_or_credentialed_destinations_are_refused(env: Env):
    client = env.signed_in_client()
    with pytest.raises(errors.InsecureTransportError):
        PassportProvider(client, destinations=["http://drs.example/ga4gh/drs/v1"])
    with pytest.raises(errors.ConfigurationError):
        PassportProvider(client, destinations=["https://user:pw@drs.example/ga4gh/drs/v1"])
    with pytest.raises(errors.ConfigurationError):
        PassportProvider(client, destinations=[])
    with pytest.raises(errors.ConfigurationError):
        PassportProvider(client, destinations=[DRS], reuse_margin=-1)


def test_passport_without_a_usable_expiry_is_not_reused(env: Env):
    client = env.signed_in_client()
    provider = PassportProvider(client, destinations=[DRS], clock=lambda: time.time() + 280)
    assert isinstance(provider(DRS), str)  # 20 s left is inside the 30 s margin


def test_not_signed_in_raises_a_typed_error(env: Env):
    provider = PassportProvider(env.client(), destinations=[DRS])
    with pytest.raises(errors.NotAuthenticatedError):
        provider(DRS)


def test_expired_access_token_is_refreshed_before_the_exchange(env: Env):
    env.broker.access_token_ttl = 1
    client = env.signed_in_client()
    env.broker.access_token_ttl = 600
    provider = PassportProvider(client, destinations=[DRS])
    token, _ = provider(DRS)
    grants = [r.form["grant_type"] for r in env.network.requests if r.form]
    assert grants[-2:] == ["refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"]
    assert claims_of(token)["sub"] == "alice"


def test_broker_without_token_exchange_raises(env: Env):
    env.broker.supports_token_exchange = False
    provider = PassportProvider(env.signed_in_client(), destinations=[DRS])
    with pytest.raises(errors.UnsupportedFeatureError):
        provider(DRS)


def test_use_passports_binds_the_provider_to_the_api_root(env: Env):
    config = FakeConfiguration(DRS)
    provider = use_passports(config, env.signed_in_client())
    assert config.provider is provider and config.audience is None
    assert provider.destinations == (DRS,)
    with pytest.raises(errors.TokenAudienceError):
        provider(TES)


def test_use_passports_with_an_explicit_audience(env: Env):
    config = FakeConfiguration(DRS)
    provider = use_passports(config, env.signed_in_client(), audience="https://drs.example")
    assert config.audience == "https://drs.example"
    token, _ = provider("https://drs.example")
    assert claims_of(token)["aud"] == ["https://drs.example"]


# --- against the real bindings -------------------------------------------------


class _Service(BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None]] = []

    def do_GET(self) -> None:  # noqa: N802
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        body = json.dumps(
            {
                "id": "org.example.tes",
                "name": "test",
                "type": {"group": "org.ga4gh", "artifact": "tes", "version": "1.1.0"},
                "organization": {"name": "example", "url": "https://example.org"},
                "version": "1.0.0",
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def service() -> Iterator[str]:
    _Service.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/ga4gh/tes/v1"
    finally:
        server.shutdown()
        server.server_close()


def test_real_bindings_send_the_passport_as_bearer(env: Env, service: str):
    ga4gh_sdk = pytest.importorskip("ga4gh_sdk")
    client = env.signed_in_client(url_policy=UrlPolicy(allow_insecure_hosts={"127.0.0.1"}))
    config = ga4gh_sdk.Configuration(service)
    use_passports(config, client)

    ga4gh_sdk.ServiceInfo(config).get_service_info()
    ga4gh_sdk.ServiceInfo(config).get_service_info()

    assert _Service.seen, "the bindings made no request"
    headers = [authorization for _, authorization in _Service.seen]
    assert all(h and h.startswith("Bearer ") for h in headers)
    passport = claims_of(headers[0].removeprefix("Bearer "))
    assert passport["aud"] == [service] and passport["sub"] == "alice"
    exchanges = [
        r for r in env.network.requests if r.form and "token-exchange" in r.form["grant_type"]
    ]
    assert len(exchanges) == 1  # the bindings reused the Passport for the second call


def test_real_bindings_do_not_send_the_request_when_the_provider_refuses(env: Env, service: str):
    ga4gh_sdk = pytest.importorskip("ga4gh_sdk")
    client = env.client(url_policy=UrlPolicy(allow_insecure_hosts={"127.0.0.1"}))  # not signed in
    config = ga4gh_sdk.Configuration(service)
    use_passports(config, client)
    with pytest.raises(RuntimeError):
        ga4gh_sdk.ServiceInfo(config).get_service_info()
    assert _Service.seen == []
