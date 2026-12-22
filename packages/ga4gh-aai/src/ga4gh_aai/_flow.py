"""One implementation of every protocol step, run by a blocking or an asyncio driver.

A *flow* is a generator that contains the logic of a step and yields an effect
whenever it needs the outside world: an HTTP call, or a token-store operation.
:func:`run` performs the effects with blocking calls, :func:`run_async` with
awaited ones. The checks between the effects are therefore the same code for
:class:`~ga4gh_aai.AAIClient` and :class:`~ga4gh_aai.AsyncAAIClient`, and for the
two clearinghouse classes.
"""

from __future__ import annotations

import inspect
from collections.abc import Generator, Mapping
from dataclasses import dataclass, field
from typing import Any, TypeVar

from .errors import ConfigurationError, NetworkError
from .http import AsyncSafeHttp, HttpResponse, SafeHttp, origin
from .models import TokenSet
from .storage import AsyncTokenStore, TokenStore

T = TypeVar("T")


@dataclass(frozen=True)
class HttpCall:
    method: str
    url: str
    purpose: str
    headers: Mapping[str, str] | None = field(default=None, repr=False)
    form: Mapping[str, str | list[str]] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class StoreLoad:
    key: str


@dataclass(frozen=True)
class StoreSave:
    key: str
    tokens: TokenSet


@dataclass(frozen=True)
class StoreDelete:
    key: str


Effect = HttpCall | StoreLoad | StoreSave | StoreDelete
Flow = Generator[Effect, Any, T]


# --- effects, as typed sub-flows ---------------------------------------------


def http_request(
    method: str,
    url: str,
    purpose: str,
    *,
    headers: Mapping[str, str] | None = None,
    form: Mapping[str, str | list[str]] | None = None,
) -> Flow[HttpResponse]:
    response: HttpResponse = yield HttpCall(method, url, purpose, headers, form)
    return response


def get_json(url: str, purpose: str) -> Flow[dict[str, Any]]:
    response = yield from http_request("GET", url, purpose, headers={"Accept": "application/json"})
    if response.status != 200:
        raise NetworkError(f"{purpose} request to {origin(url)} returned HTTP {response.status}")
    return response.json_object(f"{purpose} response")


def load_tokens(key: str) -> Flow[TokenSet | None]:
    tokens: TokenSet | None = yield StoreLoad(key)
    return tokens


def save_tokens(key: str, tokens: TokenSet) -> Flow[None]:
    yield StoreSave(key, tokens)


def delete_tokens(key: str) -> Flow[None]:
    yield StoreDelete(key)


# --- drivers -----------------------------------------------------------------


def _store_call(effect: Effect, store: TokenStore | AsyncTokenStore | None) -> Any:
    if store is None:
        raise ConfigurationError("this operation needs a token store")
    if isinstance(effect, StoreLoad):
        return store.load(effect.key)
    if isinstance(effect, StoreSave):
        return store.save(effect.key, effect.tokens)
    if isinstance(effect, StoreDelete):
        return store.delete(effect.key)
    raise TypeError(f"unknown effect {type(effect).__name__}")


def run(flow: Flow[T], http: SafeHttp, store: TokenStore | None = None) -> T:
    """Run ``flow`` to completion with blocking I/O."""
    try:
        effect = next(flow)
        while True:
            try:
                if isinstance(effect, HttpCall):
                    result: Any = http.request(
                        effect.method,
                        effect.url,
                        effect.purpose,
                        headers=effect.headers,
                        form=effect.form,
                    )
                else:
                    result = _store_call(effect, store)
            except Exception as error:  # noqa: BLE001 - handed to the flow, which may handle it
                effect = flow.throw(error)
            else:
                effect = flow.send(result)
    except StopIteration as done:
        value: T = done.value
        return value


async def run_async(
    flow: Flow[T], http: AsyncSafeHttp, store: TokenStore | AsyncTokenStore | None = None
) -> T:
    """Run ``flow`` to completion on the running event loop."""
    try:
        effect = next(flow)
        while True:
            try:
                if isinstance(effect, HttpCall):
                    result: Any = await http.request(
                        effect.method,
                        effect.url,
                        effect.purpose,
                        headers=effect.headers,
                        form=effect.form,
                    )
                else:
                    result = _store_call(effect, store)
                    if inspect.isawaitable(result):
                        result = await result
            except Exception as error:  # noqa: BLE001 - handed to the flow, which may handle it
                effect = flow.throw(error)
            else:
                effect = flow.send(result)
    except StopIteration as done:
        value: T = done.value
        return value
