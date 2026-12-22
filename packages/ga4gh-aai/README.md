# ga4gh-aai

A Python SDK for the [GA4GH AAI OIDC Profile](https://ga4gh.github.io/aai/) and
GA4GH Passports. It is a library, not an identity provider, broker or data service.

It covers two roles and keeps them apart:

| Role | Class | What it does |
| --- | --- | --- |
| Client (portal, CLI, workflow engine) | `AAIClient` | Authenticates a researcher at a Broker; obtains Visas (UserInfo) or a Passport (token exchange) |
| Passport Clearinghouse (data service) | `Clearinghouse` | Validates Passports and Visas against an explicit trust policy and returns evidence |

A valid Visa is **evidence**, not an access grant. The SDK never decides access; your
policy does, and it does not replace a data access committee's approval process.

Status: alpha (0.1.0). See [docs/compatibility.md](docs/compatibility.md) for exactly
what is implemented and tested. This SDK does not claim GA4GH conformance; the AAI and
Passport specifications in [ga4gh/aai](https://github.com/ga4gh/aai) are the source of
truth.

## Install

Requires Python 3.10+. Dependencies: `httpx`, `PyJWT[crypto]`, `pydantic` (v2).

```sh
uv add ga4gh-aai        # inside this monorepo: uv sync
```

## Client

```python
from ga4gh_aai import AAIClient, errors

client = AAIClient(
    issuer="https://broker.example.org/oidc",  # exactly as the Broker publishes it
    client_id="my-portal",
    client_secret=SECRET,  # omit for a public client (PKCE only)
    redirect_uri="https://portal.example.org/callback",
)

request = client.begin_authorization()  # keep `request` in the user's server-side session
# ... redirect the user to request.url; the Broker redirects back to redirect_uri ...
client.complete_authorization(request, callback_url)  # checks state, PKCE, ID token, nonce

# AAI 1.2: exchange for a Passport bound to the service it will be sent to
try:
    passport = client.exchange_for_passport(["https://drs.example.org/ga4gh/drs/v1"])
    headers = passport.bearer_for("https://drs.example.org/ga4gh/drs/v1/objects/abc")
except errors.UnsupportedFeatureError:
    # The Broker has no token exchange. Falling back is your explicit decision:
    visas = client.fetch_visas()  # legacy UserInfo flow; unverified Visa JWTs
```

Three tokens, three audiences:

- The **Passport-Scoped Access Token** (`client.tokens().access_token`) is for the Broker
  only. The SDK sends it to the Broker's UserInfo and token endpoints and nowhere else.
  Do not forward it to data services.
- The **Passport** from token exchange goes to the services named when it was requested.
  `PassportToken.bearer_for(url)` raises `TokenAudienceError` for any other URL.
- The **ID token** is validated and kept by the client; it is never sent anywhere.

Expired access tokens are refreshed when a refresh token exists; otherwise
`TokenExpiredError` is raised. Tokens are kept in memory unless you pass a `token_store`.
A store that persists them uses `TokenSet.to_storage()` and `TokenSet.from_storage()`;
`model_dump()` and `repr` always redact the token values.

Runnable version: [examples/client_example.py](examples/client_example.py).

## With the GA4GH SDK (TES, WES, DRS, TRS)

The [GA4GH SDK](https://github.com/ga4gh/ga4gh-sdk) Python bindings call the data and
compute services and send whatever bearer token they are given. `ga4gh_aai.sdk` supplies
that token: a Passport, exchanged for the one service the request goes to.

```sh
uv add "ga4gh-aai[sdk]"     # adds ga4gh-sdk; needs Python 3.11+
```

```python
from ga4gh_sdk import Configuration, DRS
from ga4gh_aai.sdk import use_passports

config = Configuration("https://drs.example/ga4gh/drs/v1")
use_passports(config, client)  # client: a signed-in AAIClient
drs = DRS(config)  # every request now carries a Passport for this API root
```

- The Passport is requested for the configuration's API root (or the `audience` you
  pass) and for nothing else. A request for any other audience raises
  `TokenAudienceError` before anything is exchanged.
- The API root must pass the client's `UrlPolicy`: HTTPS, no embedded credentials.
- The bindings reuse a Passport until 30 seconds before its `exp` (`reuse_margin`), then
  ask again. An expired access token is refreshed first.
- Call `use_passports` after `config.from_file()`, which replaces all settings, and
  before building the service client.
- If the adapter raises (not signed in, refresh refused, no token exchange), the
  bindings raise `RuntimeError` without the cause and do not send the request. Call
  `client.exchange_for_passport([api_root])` yourself to see the typed error.
- For several services behind one provider object, build
  `PassportProvider(client, destinations=[...])` and pass it to each configuration's
  `set_token_provider()`.

## Clearinghouse

```python
from ga4gh_aai import Clearinghouse, TrustPolicy, TrustedBroker, TrustedVisaIssuer, errors

clearinghouse = Clearinghouse(
    TrustPolicy(
        brokers=[TrustedBroker(issuer="https://broker.example.org/oidc")],
        visa_issuers=[
            TrustedVisaIssuer(
                issuer="https://visas.example.org",
                jku=["https://visas.example.org/jwks"],
                trusted_sources=["https://dac.example.org"],
            )
        ],
    ),
    audiences=["https://drs.example.org/ga4gh/drs/v1"],
)

try:
    evidence = clearinghouse.validate_passport(bearer_token)
except errors.ValidationError:
    ...  # respond 401

grants = evidence.find(
    "ControlledAccessGrants",
    value="https://dac.example.org/datasets/710",
    source="https://dac.example.org",
    by="dac",
)
allowed = bool(grants)  # <- this line is YOUR policy, not the SDK's
```

`evidence.visas` holds only Visas that passed every check. Visas that failed are listed
in `evidence.rejected` with a typed reason and never count. Trust configuration is
described in [docs/trust.md](docs/trust.md); a runnable example is in
[examples/clearinghouse_example.py](examples/clearinghouse_example.py).

## Security defaults

- HTTPS only. Plain HTTP needs `UrlPolicy(allow_insecure_hosts={"localhost"})`.
- Only `RS256` and `ES256` (AAI 1.2) or `RS256` (AAI 1.0). `none` and HMAC are refused.
- The SDK fetches metadata and keys only from configured issuers and `jku` URLs. A `jku`
  is checked against the trust policy before any request. Redirects are not followed.
- Metadata and JWKS are cached for one hour; an unknown `kid` triggers a rate-limited
  refetch so key rotation works.
- Token values are wrapped in `SecretToken` (redacted `repr`) and never appear in logs
  or exception messages. The `ga4gh_aai` logger emits no claim values.
- Decoding is not validating: `decode_unverified()` returns `UnverifiedJwt`, and
  `ValidatedVisa` / `ValidatedPassport` can only be created by the validators.
- Data from providers (discovery metadata, token responses, Visa claims) is parsed by
  strict pydantic models: no type coercion, and a failure is one of the SDK's typed
  errors whose message names the field and never contains the value.
- There is no fallback that accepts a credential that failed a check.

## Limitations

- Synchronous API only.
- Access Token Polling is not implemented. Legacy Visa Access Tokens older than one hour
  are therefore rejected (`StaleVisaError`).
- Token revocation beyond `exp` / `asserted` checks is not implemented; re-validate on
  each request or bound your sessions with `access_expiry()`.
- No Broker, Passport Issuer or Visa Issuer building blocks.
- The GA4GH SDK adapter sends Passports only. It does not forward the Broker's access
  token to services (the AAI 1.0 pattern), and a Broker without token exchange makes
  every call fail with `UnsupportedFeatureError` raised inside the bindings' provider.
  It is tested against `ga4gh-sdk` 0.1.0 and a local HTTP server, not a real TES, WES,
  DRS or TRS deployment.
- Tested against the in-process interoperability environment in `tests/conftest.py`.
  The only test against a real provider is the opt-in discovery/JWKS smoke test
  (`GA4GH_AAI_LIVE_ISSUER=<issuer> uv run pytest -m live`), which passes against
  LS Login (`https://login.aai.lifescience-ri.eu/oidc/`). No login, UserInfo or token
  exchange has been run against a real Broker yet.

## Layout

```
client.py         AAIClient facade
clearinghouse.py  Clearinghouse facade and expiry helpers
oidc.py           one function per protocol step (authorization, token, exchange, UserInfo)
validation.py     VisaValidator, PassportValidator, identity binding
conditions.py     Visa `conditions` matching
sdk.py            Passport token provider for the GA4GH SDK bindings (optional)
trust.py          TrustPolicy
http.py discovery.py keys.py storage.py   ports and adapters
models.py errors.py profile.py            value objects, typed errors, version profiles
_model.py                                 shared pydantic base (typed errors, no values in messages)
```
