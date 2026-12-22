from __future__ import annotations

import os

import httpx
import pytest

from ga4gh_aai import HttpxTransport, UrlPolicy, errors
from ga4gh_aai._flow import run
from ga4gh_aai.conditions import wildcard_match
from ga4gh_aai.discovery import MetadataProvider
from ga4gh_aai.http import SafeHttp
from ga4gh_aai.keys import KeyResolver
from ga4gh_aai.validation import parse_linked_identities


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("faculty@*", "faculty@uni.example", True),
        ("faculty@*", "student@uni.example", False),
        ("*", "", True),
        ("?", "", False),
        ("a?c", "abc", True),
        ("a?c", "ac", False),
        ("*.example", "a.b.example", True),
        ("a*b*c", "a--b--b--c", True),
        ("a*b*c", "a--b--b--", False),
        ("[ab]", "a", False),  # no character classes: brackets are literal
        ("[ab]", "[ab]", True),
        ("Faculty@*", "faculty@x", False),  # case-sensitive
    ],
)
def test_wildcard_match(pattern, text, expected):
    assert wildcard_match(pattern, text) is expected


def test_linked_identities_decoding():
    value = "123456,https%3A%2F%2Fexample.org%2Fa%7Cb%2Cc;7890,https%3A%2F%2Fexample2.org"
    assert parse_linked_identities(value) == (
        ("123456", "https://example.org/a|b,c"),
        ("7890", "https://example2.org"),
    )


@pytest.mark.parametrize(
    "url",
    ["http://broker.example/x", "ftp://broker.example", "https://user:pw@broker.example", "nope"],
)
def test_url_policy_refuses(url):
    with pytest.raises(errors.ConfigurationError):
        UrlPolicy().check(url, "test")


def test_url_policy_local_exception_is_per_host():
    policy = UrlPolicy(allow_insecure_hosts={"localhost"})
    policy.check("http://localhost:8080/oidc", "test")
    with pytest.raises(errors.InsecureTransportError):
        policy.check("http://localhost.evil.example/oidc", "test")


def test_httpx_adapter_does_not_follow_redirects_or_leak_urls():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"location": "https://evil.example/"})
        raise httpx.ConnectError("boom https://broker.example/secret?token=abc")

    http = SafeHttp(HttpxTransport(httpx.Client(transport=httpx.MockTransport(handler))))
    with pytest.raises(errors.ProtocolError):
        http.get_json("https://broker.example/redirect", "test")
    with pytest.raises(errors.NetworkError) as caught:
        http.get_json("https://broker.example/secret?token=abc", "test")
    assert "abc" not in str(caught.value)


@pytest.mark.live
@pytest.mark.skipif(
    not os.environ.get("GA4GH_AAI_LIVE_ISSUER"), reason="set GA4GH_AAI_LIVE_ISSUER to run"
)
def test_live_discovery_and_jwks():
    """Interoperability smoke test against a real Broker (no credentials needed)."""
    http = SafeHttp()
    metadata = run(MetadataProvider(http.policy).get(os.environ["GA4GH_AAI_LIVE_ISSUER"]), http)
    assert metadata.token_endpoint and metadata.userinfo_endpoint
    assert "ga4gh_passport_v1" in (metadata.scopes_supported or ())
    jwks = http.get_json(metadata.require("jwks_uri"), "JWKS")
    assert jwks["keys"]
    with pytest.raises(errors.KeyNotFoundError):
        run(KeyResolver().from_url(metadata.require("jwks_uri"), "no-such-kid", "RS256"), http)
