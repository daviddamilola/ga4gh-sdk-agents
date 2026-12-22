from __future__ import annotations

import asyncio
from collections.abc import Iterator

import pytest

from aai_fakes import Env, FakeBroker, FakeNetwork, FakeVisaIssuer


@pytest.fixture
def env() -> Env:
    """The blocking API."""
    network = FakeNetwork()
    return Env(network, FakeBroker(network), FakeVisaIssuer(network))


@pytest.fixture(params=["blocking", "asyncio"])
def both_apis(request: pytest.FixtureRequest) -> Iterator[Env]:
    """The same environment twice: AAIClient/Clearinghouse, then their asyncio twins.

    test_client.py and test_clearinghouse.py use this as ``env``, so every success and
    rejection case there runs against both APIs.
    """
    network = FakeNetwork()
    env = Env(network, FakeBroker(network), FakeVisaIssuer(network))
    if request.param == "blocking":
        yield env
        return
    env.loop = asyncio.new_event_loop()
    try:
        yield env
    finally:
        env.loop.close()
