"""HTTP port, the default httpx adapter, and the URL policy applied to every request.

The SDK only talks to URLs that come from trusted configuration or from the
metadata of a trusted issuer, and every one of them goes through
:class:`UrlPolicy` first. Redirects are never followed.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from .errors import ConfigurationError, InsecureTransportError, NetworkError, ProtocolError

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def header(self, name: str) -> str | None:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return None

    def json_object(self, what: str) -> dict[str, Any]:
        try:
            data = json.loads(self.body)
        except ValueError as exc:
            raise ProtocolError(f"{what} is not valid JSON") from exc
        if not isinstance(data, dict):
            raise ProtocolError(f"{what} is not a JSON object")
        return data


class HttpTransport(Protocol):
    """Port for outbound HTTP. Implementations must not follow redirects."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        form: Mapping[str, str | list[str]] | None = None,
        timeout: float = 10.0,
    ) -> HttpResponse: ...


class HttpxTransport:
    """Default adapter. Proxy/CA settings come from the supplied or default httpx client."""

    def __init__(self, client: httpx.Client | None = None):
        self._client = client or httpx.Client(follow_redirects=False)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        form: Mapping[str, str | list[str]] | None = None,
        timeout: float = 10.0,
    ) -> HttpResponse:
        try:
            response = self._client.request(
                method,
                url,
                headers=dict(headers or {}),
                data=dict(form) if form is not None else None,
                timeout=timeout,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            # Only the exception type: httpx messages can echo the request URL.
            raise NetworkError(f"request to {_origin(url)} failed ({type(exc).__name__})") from None
        return HttpResponse(response.status_code, dict(response.headers), response.content)

    def close(self) -> None:
        self._client.close()


@dataclass(frozen=True)
class UrlPolicy:
    """Which URLs the SDK may contact.

    HTTPS is required. ``allow_insecure_hosts`` is the explicit, local-development-only
    exception: plain ``http`` is accepted for exactly those host names.
    """

    allow_insecure_hosts: Collection[str] = field(default_factory=frozenset)

    def check(self, url: str, purpose: str) -> str:
        parts = urlsplit(url)
        if not parts.hostname:
            raise ConfigurationError(f"{purpose} URL has no host")
        if parts.username or parts.password:
            raise ConfigurationError(f"{purpose} URL must not embed credentials")
        if parts.fragment:
            raise ConfigurationError(f"{purpose} URL must not contain a fragment")
        if parts.scheme == "https":
            return url
        if parts.scheme == "http" and parts.hostname in self.allow_insecure_hosts:
            return url
        raise InsecureTransportError(
            f"{purpose} URL for host '{parts.hostname}' is not HTTPS; "
            "add the host to UrlPolicy.allow_insecure_hosts only for local development"
        )


class SafeHttp:
    """Applies the URL policy and response hygiene on top of a transport."""

    def __init__(self, transport: HttpTransport | None = None, policy: UrlPolicy | None = None):
        self.transport: HttpTransport = transport or HttpxTransport()
        self.policy = policy or UrlPolicy()

    def request(
        self,
        method: str,
        url: str,
        purpose: str,
        *,
        headers: Mapping[str, str] | None = None,
        form: Mapping[str, str | list[str]] | None = None,
    ) -> HttpResponse:
        self.policy.check(url, purpose)
        try:
            response = self.transport.request(method, url, headers=headers, form=form)
        except NetworkError:
            raise
        except OSError as exc:
            raise NetworkError(
                f"{purpose} request to {_origin(url)} failed ({type(exc).__name__})"
            ) from None
        if 300 <= response.status < 400:
            raise ProtocolError(
                f"{purpose} endpoint at {_origin(url)} answered with a redirect "
                f"({response.status}); redirects are not followed"
            )
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise ProtocolError(f"{purpose} response from {_origin(url)} is too large")
        return response

    def get_json(self, url: str, purpose: str) -> dict[str, Any]:
        response = self.request("GET", url, purpose, headers={"Accept": "application/json"})
        if response.status != 200:
            raise NetworkError(
                f"{purpose} request to {_origin(url)} returned HTTP {response.status}"
            )
        return response.json_object(f"{purpose} response")


def _origin(url: str) -> str:
    """Scheme and host only, so query strings never reach logs or error messages."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}"
