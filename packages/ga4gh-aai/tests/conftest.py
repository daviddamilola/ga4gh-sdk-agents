from __future__ import annotations

import pytest

from aai_fakes import Env, FakeBroker, FakeNetwork, FakeVisaIssuer


@pytest.fixture
def env() -> Env:
    network = FakeNetwork()
    return Env(network, FakeBroker(network), FakeVisaIssuer(network))
