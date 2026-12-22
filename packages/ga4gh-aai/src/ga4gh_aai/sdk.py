"""Adapter for the GA4GH SDK Python bindings (the ``ga4gh-sdk`` distribution).

Those bindings call TES, WES, DRS and TRS services and send whatever bearer token
they are given. This module supplies that token: a Passport, exchanged for the one
service the request goes to.

    from ga4gh_sdk import Configuration, DRS
    from ga4gh_aai.sdk import use_passports

    config = Configuration("https://drs.example/ga4gh/drs/v1")
    use_passports(config, client)          # client: a signed-in AAIClient
    drs = DRS(config)

Nothing here imports ``ga4gh_sdk``; the provider is a plain callable that follows the
bindings' token-provider contract (``provider(audience) -> str | (str, seconds)``).
Install the bindings with ``pip install "ga4gh-aai[sdk]"`` (Python 3.11+).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from typing import Protocol

from ._jwt import decode_unverified
from .client import AAIClient
from .errors import AAIError, ConfigurationError, TokenAudienceError
from .models import check_destinations, url_within

Clock = Callable[[], float]
ProvidedToken = str | tuple[str, float]


class SdkConfiguration(Protocol):
    """The part of ``ga4gh_sdk.Configuration`` this adapter uses."""

    def get_base_path(self) -> str: ...

    def set_token_provider(
        self, provider: Callable[[str], ProvidedToken] | None, *, audience: str | None = None
    ) -> None: ...


class PassportProvider:
    """Token provider that exchanges the user's access token for a Passport per service.

    ``destinations`` are the API roots a Passport may be requested for. A request for any
    other audience raises :class:`~ga4gh_aai.errors.TokenAudienceError` and nothing is
    exchanged, so a configuration pointed elsewhere cannot obtain the user's Passport.

    The provider keeps no tokens. It tells the bindings how long they may reuse a Passport
    (until ``reuse_margin`` seconds before its ``exp``); a Passport without a usable ``exp``
    is requested again for every call.

    The Passport is not validated here; the receiving service does that.
    """

    def __init__(
        self,
        client: AAIClient,
        *,
        destinations: Sequence[str],
        reuse_margin: float = 30.0,
        clock: Clock = time.time,
    ):
        self._destinations = tuple(destinations)
        if not self._destinations:
            raise ConfigurationError("name at least one destination a Passport may be sent to")
        check_destinations(self._destinations)
        for destination in self._destinations:
            client.url_policy.check(destination, "Passport destination")
        if reuse_margin < 0:
            raise ConfigurationError("reuse_margin must not be negative")
        self._client = client
        self._reuse_margin = reuse_margin
        self._clock = clock
        # The bindings may call from several threads; a refresh must not run twice at once.
        self._lock = threading.Lock()

    @property
    def destinations(self) -> tuple[str, ...]:
        return self._destinations

    def __call__(self, audience: str) -> ProvidedToken:
        if not isinstance(audience, str) or not any(
            url_within(audience, destination) for destination in self._destinations
        ):
            raise TokenAudienceError(
                "a Passport was requested for a service that is not one of this "
                "provider's destinations"
            )
        self._client.url_policy.check(audience, "Passport destination")
        with self._lock:
            passport = self._client.exchange_for_passport([audience])
        token = passport.token.reveal()
        reusable_for = self._reusable_for(token)
        return token if reusable_for is None else (token, reusable_for)

    def _reusable_for(self, token: str) -> float | None:
        try:
            expires_at = decode_unverified(token).claims.get("exp")
        except AAIError:
            return None  # opaque to the client; let the service judge it
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            return None
        remaining = float(expires_at) - self._clock() - self._reuse_margin
        return remaining if remaining > 0 else None


def use_passports(
    config: SdkConfiguration,
    client: AAIClient,
    *,
    audience: str | None = None,
    reuse_margin: float = 30.0,
) -> PassportProvider:
    """Make clients built from ``config`` authenticate with a Passport from ``client``.

    The Passport is requested for ``audience`` or, by default, the configuration's API
    root, and for nothing else. Call this after ``config.from_file()`` (which replaces all
    settings) and before building ``TES(config)``, ``DRS(config)`` and so on.
    """
    destination = audience if audience is not None else config.get_base_path()
    provider = PassportProvider(client, destinations=[destination], reuse_margin=reuse_margin)
    if audience is None:
        config.set_token_provider(provider)
    else:
        config.set_token_provider(provider, audience=audience)
    return provider
