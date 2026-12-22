"""What only the asyncio API has: concurrency, async ports, closing.

The protocol and validation cases themselves run against both APIs in
test_client.py and test_clearinghouse.py.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx
import pytest

from aai_fakes import CLIENT_ID, CLIENT_SECRET, DRS, REDIRECT, AsyncFakeNetwork, Env
from ga4gh_aai import (
    AsyncAAIClient,
    AsyncClearinghouse,
    AsyncHttpxTransport,
    TokenSet,
    errors,
)
from ga4gh_aai.http import AsyncSafeHttp

TES = "https://tes.example/ga4gh/tes/v1"


def make_client(env: Env, **kwargs: Any) -> AsyncAAIClient:
    options: dict[str, Any] = {
        "issuer": env.broker.issuer,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": REDIRECT,
        "transport": AsyncFakeNetwork(env.network),
    }
    options.update(kwargs)
    return AsyncAAIClient(**options)


async def sign_in(env: Env, client: AsyncAAIClient) -> None:
    request = await client.begin_authorization()
    await client.complete_authorization(request, env.broker.authorize(request.url))


def grants(env: Env) -> list[str]:
    return [r.form["grant_type"] for r in env.network.requests if r.form]


def test_concurrent_calls_refresh_an_expired_token_once(env: Env):
    async def scenario() -> None:
        now = [time.time()]
        client = make_client(env, clock=lambda: now[0])
        await sign_in(env, client)
        now[0] += 3600  # the access token has expired
        passports = await asyncio.gather(
            client.exchange_for_passport([DRS]),
            client.exchange_for_passport([TES]),
            client.fetch_visas(),
            client.tokens(),
        )
        assert passports[0].destinations == (DRS,) and passports[1].destinations == (TES,)

    asyncio.run(scenario())
    # Refresh tokens are single-use at the fake Broker: a second refresh would have failed.
    assert grants(env).count("refresh_token") == 1
    assert grants(env).count("urn:ietf:params:oauth:grant-type:token-exchange") == 2


def test_one_clearinghouse_validates_concurrently(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]

    async def scenario() -> list[Any]:
        clearinghouse = AsyncClearinghouse(
            env.trust(),
            audiences=[DRS],
            identity_binding="broker",
            transport=AsyncFakeNetwork(env.network),
        )
        good = env.broker.passport(aud=DRS)
        other_audience = env.broker.passport(aud=TES)
        return await asyncio.gather(
            *(clearinghouse.validate_passport(good) for _ in range(5)),
            clearinghouse.validate_passport(other_audience),
            return_exceptions=True,
        )

    *accepted, refused = asyncio.run(scenario())
    assert all(len(evidence.visas) == 1 for evidence in accepted)
    assert isinstance(refused, errors.InvalidAudienceError)


def test_async_and_plain_token_stores_both_work(env: Env):
    class AsyncStore:
        def __init__(self) -> None:
            self.tokens: dict[str, TokenSet] = {}
            self.calls: list[str] = []

        async def load(self, key: str) -> TokenSet | None:
            await asyncio.sleep(0)
            self.calls.append("load")
            return self.tokens.get(key)

        async def save(self, key: str, tokens: TokenSet) -> None:
            self.calls.append("save")
            self.tokens[key] = tokens

        async def delete(self, key: str) -> None:
            self.calls.append("delete")
            self.tokens.pop(key, None)

    async def scenario() -> AsyncStore:
        store = AsyncStore()
        client = make_client(env, token_store=store, store_key="alice")
        await sign_in(env, client)
        assert (await client.tokens()).subject == "alice"
        await client.sign_out()
        with pytest.raises(errors.NotAuthenticatedError):
            await client.tokens()
        return store

    store = asyncio.run(scenario())
    assert store.calls == ["save", "load", "delete", "load"] and store.tokens == {}


def test_plain_http_is_refused_before_any_request(env: Env):
    async def scenario() -> None:
        with pytest.raises(errors.InsecureTransportError):
            make_client(env, issuer="http://broker.example/oidc")
        clearinghouse = AsyncClearinghouse(
            env.trust(jku=["http://visas.example/jwks"]), transport=AsyncFakeNetwork(env.network)
        )
        visa = env.issuer.visa(headers={"jku": "http://visas.example/jwks"})
        with pytest.raises(errors.InsecureTransportError):
            await clearinghouse.validate_visa(visa)

    asyncio.run(scenario())
    assert env.network.requests == []


def test_async_httpx_adapter_does_not_follow_redirects_or_leak_urls():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"location": "https://evil.example/"})
        raise httpx.ConnectError("boom https://broker.example/secret?token=abc")

    async def scenario() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            http = AsyncSafeHttp(AsyncHttpxTransport(client))
            with pytest.raises(errors.ProtocolError):
                await http.request("GET", "https://broker.example/redirect", "test")
            with pytest.raises(errors.NetworkError) as caught:
                await http.request("GET", "https://broker.example/secret?token=abc", "test")
            assert "abc" not in str(caught.value)

    asyncio.run(scenario())


def test_aclose_closes_only_the_client_the_sdk_created(env: Env):
    async def scenario() -> None:
        async with AsyncAAIClient(
            issuer=env.broker.issuer, client_id=CLIENT_ID, redirect_uri=REDIRECT
        ) as owned:
            default_client = owned._http.transport._client  # type: ignore[attr-defined]
        assert default_client.is_closed

        mine = httpx.AsyncClient()
        async with AsyncClearinghouse(env.trust(), transport=AsyncHttpxTransport(mine)):
            pass
        assert not mine.is_closed
        await mine.aclose()

    asyncio.run(scenario())
