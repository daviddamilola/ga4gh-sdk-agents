"""A representative AAI environment, in process.

``FakeNetwork`` implements the SDK's HTTP port and records every request, so tests
can assert exactly which credential went to which destination. ``FakeBroker`` and
``FakeVisaIssuer`` sign real JWTs with real keys.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from ga4gh_aai import (
    AAIClient,
    AsyncAAIClient,
    AsyncClearinghouse,
    Clearinghouse,
    HttpResponse,
    TrustedBroker,
    TrustedVisaIssuer,
    TrustPolicy,
)

BROKER = "https://broker.example/oidc"
VISA_ISSUER = "https://visas.example"
SOURCE = "https://dac.example/committee"
CLIENT_ID = "portal"
CLIENT_SECRET = "s3cret"
REDIRECT = "https://portal.example/callback"
DRS = "https://drs.example/ga4gh/drs/v1"
DATASET = "https://dac.example/datasets/710"


@dataclass
class Request:
    method: str
    url: str
    headers: dict[str, str]
    form: dict[str, Any] | None


class SigningKey:
    def __init__(self, alg: str = "RS256", kid: str | None = None):
        self.alg = alg
        self.kid = kid or uuid.uuid4().hex[:8]
        if alg == "RS256":
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            jwk = RSAAlgorithm.to_jwk(self.private.public_key(), as_dict=True)
        else:
            self.private = ec.generate_private_key(ec.SECP256R1())
            jwk = ECAlgorithm.to_jwk(self.private.public_key(), as_dict=True)
        self.jwk = {**jwk, "kid": self.kid, "use": "sig"}

    def sign(self, claims: dict[str, Any], headers: dict[str, Any] | None = None) -> str:
        merged = {"kid": self.kid, **(headers or {})}
        return jwt.encode(claims, self.private, algorithm=self.alg, headers=merged)


def json_response(data: Any, status: int = 200) -> HttpResponse:
    return HttpResponse(status, {"content-type": "application/json"}, json.dumps(data).encode())


class FakeNetwork:
    def __init__(self) -> None:
        self.requests: list[Request] = []
        self.handlers: dict[str, Any] = {}

    def request(self, method, url, *, headers=None, form=None, timeout=10.0) -> HttpResponse:
        self.requests.append(
            Request(method, url, dict(headers or {}), dict(form) if form else None)
        )
        parts = urlsplit(url)
        handler = self.handlers.get(parts.netloc)
        if handler is None:
            raise OSError(f"no such host {parts.netloc}")
        return handler(self.requests[-1], parts.path)

    def urls(self) -> list[str]:
        return [r.url for r in self.requests]

    def requests_carrying(self, secret: str) -> list[Request]:
        return [
            r
            for r in self.requests
            if secret in json.dumps([r.url, r.headers, r.form], default=str)
        ]


class AsyncFakeNetwork:
    """The same fake network behind the asyncio HTTP port."""

    def __init__(self, network: FakeNetwork):
        self.network = network

    async def request(self, method, url, *, headers=None, form=None, timeout=10.0) -> HttpResponse:
        await asyncio.sleep(0)  # give other tasks a turn, as real I/O would
        return self.network.request(method, url, headers=headers, form=form, timeout=timeout)


class Blocking:
    """Calls an asyncio facade like its blocking twin, so one test body covers both."""

    def __init__(self, target: Any, loop: asyncio.AbstractEventLoop):
        self.target = target
        self._loop = loop

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self.target, name)
        if not inspect.iscoroutinefunction(attribute):
            return attribute
        return lambda *args, **kwargs: self._loop.run_until_complete(attribute(*args, **kwargs))


class FakeVisaIssuer:
    def __init__(self, network: FakeNetwork, issuer: str = VISA_ISSUER, alg: str = "RS256"):
        self.issuer = issuer
        self.key = SigningKey(alg)
        self.jku = issuer + "/jwks"
        self.jwks_keys = [self.key.jwk]
        self.jwks_fetches = 0
        network.handlers[urlsplit(issuer).netloc] = self._handle

    def _handle(self, request: Request, path: str) -> HttpResponse:
        if path == "/jwks":
            self.jwks_fetches += 1
            return json_response({"keys": self.jwks_keys})
        return json_response({}, 404)

    def visa(
        self,
        *,
        sub: str = "alice",
        type: str = "ControlledAccessGrants",
        value: str = DATASET,
        source: str = SOURCE,
        by: str | None = "dac",
        conditions: Any = None,
        exp_in: float = 3600,
        claims: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        key: SigningKey | None = None,
    ) -> str:
        now = time.time()
        visa: dict[str, Any] = {
            "type": type,
            "asserted": now - 100,
            "value": value,
            "source": source,
        }
        if by is not None:
            visa["by"] = by
        if conditions is not None:
            visa["conditions"] = conditions
        payload = {
            "iss": self.issuer,
            "sub": sub,
            "iat": now - 10,
            "exp": now + exp_in,
            "jti": uuid.uuid4().hex,
            "ga4gh_visa_v1": visa,
            **(claims or {}),
        }
        payload = {k: v for k, v in payload.items() if v is not None}
        head = {"typ": "vnd.ga4gh.visa+jwt", "jku": self.jku, **(headers or {})}
        head = {k: v for k, v in head.items() if v is not None}
        return (key or self.key).sign(payload, head)


@dataclass
class _Grant:
    sub: str
    nonce: str
    challenge: str
    scope: str


class FakeBroker:
    """An AAI 1.2 Broker: discovery, JWKS, token (code, refresh, exchange) and UserInfo."""

    def __init__(self, network: FakeNetwork, issuer: str = BROKER):
        self.issuer = issuer
        self.key = SigningKey("RS256")
        self.jwks_keys = [self.key.jwk]
        self.visas: dict[str, list[str]] = {}
        self.supports_token_exchange = True
        self.advertise_grants = True
        self.granted_scope: str | None = None
        self.access_token_ttl = 600
        self.issue_refresh_tokens = True
        self.userinfo_as_jwt = False
        self.passport_audience: Any = None
        self._codes: dict[str, _Grant] = {}
        self._refresh: dict[str, _Grant] = {}
        self.metadata_overrides: dict[str, Any] = {}
        network.handlers[urlsplit(issuer).netloc] = self._handle

    # -- helpers used by tests ----------------------------------------------

    def authorize(self, authorization_url: str, sub: str = "alice") -> str:
        """Play the user's browser: return the redirect URL the client would receive."""
        params = dict(parse_qsl(urlsplit(authorization_url).query))
        assert params["response_type"] == "code"
        assert params["code_challenge_method"] == "S256"
        code = uuid.uuid4().hex
        self._codes[code] = _Grant(
            sub, params["nonce"], params["code_challenge"], self.granted_scope or params["scope"]
        )
        return f"{params['redirect_uri']}?code={code}&state={params['state']}"

    def access_token(self, sub: str = "alice", scope: str = "openid ga4gh_passport_v1", **over):
        now = time.time()
        claims = {
            "iss": self.issuer,
            "sub": sub,
            "iat": now,
            "exp": now + self.access_token_ttl,
            "scope": scope,
            "jti": uuid.uuid4().hex,
            **over,
        }
        return self.key.sign(claims, {"typ": "at+jwt"})

    def passport(self, sub: str = "alice", visas: list[str] | None = None, **over) -> str:
        now = time.time()
        claims = {
            "iss": self.issuer,
            "sub": sub,
            "iat": now,
            "exp": now + 300,
            "jti": uuid.uuid4().hex,
            "ga4gh_passport_v1": self.visas.get(sub, []) if visas is None else visas,
            **over,
        }
        claims = {k: v for k, v in claims.items() if v is not None}
        headers = over.pop("_headers", None) or {"typ": "vnd.ga4gh.passport+jwt"}
        claims.pop("_headers", None)
        return self.key.sign(claims, headers)

    # -- endpoints -----------------------------------------------------------

    def _handle(self, request: Request, path: str) -> HttpResponse:
        base = urlsplit(self.issuer).path
        route = path[len(base) :]
        if route == "/.well-known/openid-configuration":
            metadata = {
                "issuer": self.issuer,
                "authorization_endpoint": self.issuer + "/authorize",
                "token_endpoint": self.issuer + "/token",
                "userinfo_endpoint": self.issuer + "/userinfo",
                "jwks_uri": self.issuer + "/jwks",
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["openid", "ga4gh_passport_v1"],
            }
            if self.advertise_grants:
                grants = ["authorization_code", "refresh_token"]
                if self.supports_token_exchange:
                    grants.append("urn:ietf:params:oauth:grant-type:token-exchange")
                metadata["grant_types_supported"] = grants
            metadata.update(self.metadata_overrides)
            return json_response(metadata)
        if route == "/jwks":
            return json_response({"keys": self.jwks_keys})
        if route == "/token":
            return self._token(request)
        if route == "/userinfo":
            return self._userinfo(request)
        return json_response({}, 404)

    def _client_ok(self, request: Request) -> bool:
        expected = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        return request.headers.get("Authorization") == f"Basic {expected}"

    def _tokens(self, grant: _Grant, with_id_token: bool) -> HttpResponse:
        now = time.time()
        body: dict[str, Any] = {
            "access_token": self.access_token(grant.sub, grant.scope),
            "token_type": "Bearer",
            "expires_in": self.access_token_ttl,
            "scope": grant.scope,
        }
        if self.issue_refresh_tokens:
            refresh = uuid.uuid4().hex
            self._refresh[refresh] = grant
            body["refresh_token"] = refresh
        if with_id_token:
            body["id_token"] = self.key.sign(
                {
                    "iss": self.issuer,
                    "sub": grant.sub,
                    "aud": CLIENT_ID,
                    "iat": now,
                    "exp": now + 300,
                    "nonce": grant.nonce,
                }
            )
        return json_response(body)

    def _token(self, request: Request) -> HttpResponse:
        form = request.form or {}
        if not self._client_ok(request):
            return json_response({"error": "invalid_client"}, 401)
        grant_type = form.get("grant_type")
        if grant_type == "authorization_code":
            grant = self._codes.pop(form.get("code", ""), None)
            verifier = form.get("code_verifier", "")
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            if grant is None or challenge != grant.challenge:
                return json_response({"error": "invalid_grant"}, 400)
            return self._tokens(grant, with_id_token=True)
        if grant_type == "refresh_token":
            grant = self._refresh.pop(form.get("refresh_token", ""), None)
            if grant is None:
                return json_response({"error": "invalid_grant"}, 400)
            return self._tokens(grant, with_id_token=False)
        if grant_type == "urn:ietf:params:oauth:grant-type:token-exchange":
            if not self.supports_token_exchange:
                return json_response({"error": "unsupported_grant_type"}, 400)
            try:
                claims = jwt.decode(
                    form["subject_token"],
                    self.key.private.public_key(),
                    algorithms=["RS256"],
                    options={"verify_aud": False},
                )
            except Exception:
                return json_response({"error": "invalid_grant"}, 400)
            aud = self.passport_audience or form.get("resource")
            return json_response(
                {
                    "access_token": self.passport(claims["sub"], aud=aud),
                    "issued_token_type": "urn:ga4gh:params:oauth:token-type:passport",
                    "token_type": "Bearer",
                }
            )
        return json_response({"error": "unsupported_grant_type"}, 400)

    def _userinfo(self, request: Request) -> HttpResponse:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        try:
            claims = jwt.decode(
                token,
                self.key.private.public_key(),
                algorithms=["RS256"],
                options={"verify_aud": False},
            )
        except Exception:
            return HttpResponse(401, {"www-authenticate": 'Bearer error="invalid_token"'}, b"")
        body: dict[str, Any] = {"sub": claims["sub"]}
        if "ga4gh_passport_v1" in claims["scope"].split():
            body["ga4gh_passport_v1"] = self.visas.get(claims["sub"], [])
        if self.userinfo_as_jwt:
            signed = self.key.sign({"iss": self.issuer, **body})
            return HttpResponse(200, {"content-type": "application/jwt"}, signed.encode())
        return json_response(body)


@dataclass
class Env:
    network: FakeNetwork
    broker: FakeBroker
    issuer: FakeVisaIssuer
    extra: dict[str, Any] = field(default_factory=dict)
    # With a loop, client() and clearinghouse() build the asyncio classes behind Blocking.
    loop: asyncio.AbstractEventLoop | None = None

    def trust(self, **issuer_overrides: Any) -> TrustPolicy:
        options: dict[str, Any] = {"jku": [self.issuer.jku], "trusted_sources": [SOURCE]}
        options.update(issuer_overrides)
        return TrustPolicy(
            brokers=[TrustedBroker(issuer=self.broker.issuer)],
            visa_issuers=[TrustedVisaIssuer(issuer=self.issuer.issuer, **options)],
        )

    def clearinghouse(self, trust: TrustPolicy | None = None, **kwargs: Any) -> Any:
        kwargs.setdefault("audiences", [DRS])
        if self.loop is None:
            return Clearinghouse(trust or self.trust(), transport=self.network, **kwargs)
        return Blocking(
            AsyncClearinghouse(
                trust or self.trust(), transport=AsyncFakeNetwork(self.network), **kwargs
            ),
            self.loop,
        )

    def client(self, **kwargs: Any) -> Any:
        options: dict[str, Any] = {
            "issuer": self.broker.issuer,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "redirect_uri": REDIRECT,
        }
        options.update(kwargs)
        if self.loop is None:
            return AAIClient(transport=self.network, **options)
        return Blocking(
            AsyncAAIClient(transport=AsyncFakeNetwork(self.network), **options), self.loop
        )

    def signed_in_client(self, sub: str = "alice", **kwargs: Any) -> Any:
        client = self.client(**kwargs)
        request = client.begin_authorization()
        client.complete_authorization(request, self.broker.authorize(request.url, sub))
        return client
