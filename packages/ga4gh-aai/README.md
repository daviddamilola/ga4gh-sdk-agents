# ga4gh-aai

`ga4gh-aai` is a Python library for working with the [GA4GH AAI OIDC Profile](https://ga4gh.github.io/aai/) and GA4GH Passports.

If you're building a portal, CLI or workflow engine, use [`AAIClient`](#sign-in-a-researcher) to sign a researcher in through a Broker and get a Passport for the service they want to use.

If you run a data service, use [`Clearinghouse`](#validate-a-passport) to check incoming Passports and Visas against your trust policy. **Your service decides whether to grant access.** For example, a valid Visa for one dataset may say nothing about the dataset the researcher requested. Your access rules and your data access committee's approval process still apply.

**Version 0.1.0 is in alpha.** See [compatibility and test coverage](docs/compatibility.md) for what works today. The SDK makes no claim of GA4GH conformance. The [AAI and Passport specifications](https://github.com/ga4gh/aai) are authoritative.

## Install

You'll need Python 3.10 or later. The package depends on `httpx`, `PyJWT[crypto]` and Pydantic v2.

```sh
uv add ga4gh-aai
```

If you're working inside this monorepo, run `uv sync` instead.

## Sign in a researcher

Use the issuer URL exactly as the Broker publishes it. For a public client, omit `client_secret` and use PKCE.

```python
from ga4gh_aai import AAIClient, errors

client = AAIClient(
    issuer="https://broker.example.org/oidc",
    client_id="my-portal",
    client_secret=SECRET,
    redirect_uri="https://portal.example.org/callback",
)

request = client.begin_authorization()
# Save request in the user's server-side session and redirect them to request.url.
```

When the Broker redirects the researcher back to your app, retrieve the saved
`request` and pass in the full callback URL. The client checks the state, PKCE,
ID token and nonce.

```python
client.complete_authorization(request, callback_url)
```

With AAI 1.2 token exchange, you can now request a Passport for a specific service.
Here we prepare headers for a DRS object request.

```python
api_root = "https://drs.example.org/ga4gh/drs/v1"
passport = client.exchange_for_passport([api_root])
headers = passport.bearer_for(f"{api_root}/objects/abc")
```

If the Broker doesn't support token exchange, the client raises
`errors.UnsupportedFeatureError`. If your application supports the legacy UserInfo
flow, you can handle that error explicitly.

```python
try:
    passport = client.exchange_for_passport([api_root])
except errors.UnsupportedFeatureError:
    visas = client.fetch_visas()  # These Visa JWTs still need validation.
```

See the [runnable client example](examples/client_example.py) for the full flow.

### Which token goes where?

| Token | Where to use it |
| --- | --- |
| Passport-Scoped Access Token (`client.tokens().access_token`) | The SDK sends it only to the Broker's UserInfo and token endpoints. Never forward it to a data service. |
| Passport | Send it only to the services you named during token exchange. `bearer_for(url)` raises `TokenAudienceError` if the URL falls outside that audience. |
| ID token | The client validates it and keeps it locally. It never sends it on. |

The client refreshes an expired access token if it has a refresh token. Otherwise,
it raises `TokenExpiredError`.

Tokens stay in memory by default. To keep them across sessions, pass a
`token_store` that uses `TokenSet.to_storage()` and `TokenSet.from_storage()`.
Both `model_dump()` and `repr` redact token values.

## Use Passports with the GA4GH SDK

The [GA4GH SDK](https://github.com/ga4gh/ga4gh-sdk) Python bindings send the bearer
token you give them. For TES, WES, DRS and TRS, you can use `use_passports()` to
supply a Passport for the API you're calling.

The optional integration requires Python 3.11 or later and installs `ga4gh-sdk`.

```sh
uv add "ga4gh-aai[sdk]"
```

Start with a signed-in `AAIClient`. If you load settings with `config.from_file()`,
do that first because it replaces all settings. Then call `use_passports()` before
creating the service client.

```python
from ga4gh_sdk import Configuration, DRS
from ga4gh_aai.sdk import use_passports

config = Configuration("https://drs.example.org/ga4gh/drs/v1")
use_passports(config, client)
drs = DRS(config)
```

The adapter requests a Passport for the configured API root or the `audience` you
supply. The root must pass the client's `UrlPolicy`, which requires HTTPS and
disallows embedded credentials by default. If a request targets another audience,
the adapter raises `TokenAudienceError` before exchanging any tokens.

By default, the adapter reuses a Passport until 30 seconds before it expires.
You can change that window with `reuse_margin`. If the access token has expired,
the client refreshes it before requesting another Passport.

To share a provider across services, create
`PassportProvider(client, destinations=[...])` and pass it to each configuration's
`set_token_provider()`.

### Troubleshoot a failed request

If you're signed out, the Broker refuses a refresh or token exchange is unavailable,
the bindings stop before sending the request. They raise `RuntimeError` without
the underlying cause. Call `client.exchange_for_passport([api_root])` directly to
see the specific SDK error.

The adapter requires token exchange. With a Broker that lacks it, every call fails
because the provider raises `UnsupportedFeatureError`. The adapter never forwards
the Broker's access token to a service, as in the AAI 1.0 flow.

## Validate a Passport

Start by telling the Clearinghouse which Brokers, Visa issuers and sources you
trust, and which audiences your service accepts.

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
```

Suppose your service allows access to dataset 710 only when the researcher has a
matching grant from the specified data access committee. Your handler should return
HTTP 401 if Passport validation fails and check for the grant only after validation succeeds.

```python
try:
    evidence = clearinghouse.validate_passport(bearer_token)
except errors.ValidationError:
    ...  # Stop here and return HTTP 401 from your request handler.
else:
    grants = evidence.find(
        "ControlledAccessGrants",
        value="https://dac.example.org/datasets/710",
        source="https://dac.example.org",
        by="dac",
    )
    allowed = bool(grants)  # This is the service's access rule.
```

Only Visas that pass every check appear in `evidence.visas`. You can inspect
`evidence.rejected` for the typed reason each rejected Visa failed. Rejected
Visas never count towards a grant.

See the [trust configuration guide](docs/trust.md) and the
[runnable Clearinghouse example](examples/clearinghouse_example.py).

## Use asyncio

In an asyncio application such as a FastAPI service, use `AsyncAAIClient` and
`AsyncClearinghouse`. They take the same arguments as `AAIClient` and `Clearinghouse`,
raise the same errors and run the same checks. Every method that can reach the
network or the token store is a coroutine, including `begin_authorization()`.

```python
from ga4gh_aai import AsyncClearinghouse, errors

clearinghouse = AsyncClearinghouse(trust_policy, audiences=[api_root])


async def handler(bearer_token: str) -> bool:
    try:
        evidence = await clearinghouse.validate_passport(bearer_token)
    except errors.ValidationError:
        return False  # Return HTTP 401 from your request handler.
    return bool(evidence.find("ControlledAccessGrants", value=dataset, source=dac))
```

Create one `AsyncClearinghouse` when your service starts and share it across
requests, so they reuse its cached keys and metadata.

The client works the same way.

```python
from ga4gh_aai import AsyncAAIClient

async with AsyncAAIClient(
    issuer="https://broker.example.org/oidc",
    client_id="my-portal",
    client_secret=SECRET,
    redirect_uri="https://portal.example.org/callback",
) as client:
    request = await client.begin_authorization()
    ...  # Redirect the researcher, then handle the callback.
    await client.complete_authorization(request, callback_url)
    passport = await client.exchange_for_passport([api_root])
```

You can call one `AsyncAAIClient` from several tasks at once. If the access token
has expired, the client refreshes it once and every waiting task uses the new
token. Token exchange and UserInfo requests then run in parallel.

Both classes use `httpx.AsyncClient` by default. Close them with `aclose()` or an
`async with` block. To use your own HTTP stack, pass a `transport` that implements
`AsyncHttpTransport`; the SDK leaves a transport you supply open.

`AsyncAAIClient` accepts a `token_store` with either plain or `async` methods.
Implement `AsyncTokenStore` if your store does I/O, such as a database or cache.

`use_passports()` and `PassportProvider` need the blocking `AAIClient`, because the
GA4GH SDK calls its token provider from a worker thread.

## Security defaults

- **Connections.** The SDK requires HTTPS by default. To allow HTTP on localhost,
  use `UrlPolicy(allow_insecure_hosts={"localhost"})`.
- **Signatures.** AAI 1.2 accepts `RS256` and `ES256`. AAI 1.0 accepts only
  `RS256`. The SDK rejects `none` and HMAC algorithms.
- **Key discovery.** The SDK fetches metadata and keys only from configured issuers
  and approved `jku` URLs. It checks each `jku` against your trust policy before
  making a request and never follows redirects.
- **Key rotation.** The SDK caches metadata and JWKS for one hour. An unknown
  key ID (`kid`) triggers a rate-limited refresh.
- **Logging.** `SecretToken` redacts token values in `repr`. Token values stay out
  of logs and exceptions, and the `ga4gh_aai` logger omits claim values.
- **Validation.** `decode_unverified()` returns an `UnverifiedJwt`. Only validators
  can create a `ValidatedVisa` or `ValidatedPassport`. The SDK never accepts a
  failed credential through a fallback.
- **Provider responses.** Strict Pydantic models check discovery metadata, token
  responses and Visa claims without converting types. Typed errors identify the
  field that failed and omit its value.

## Limitations and test coverage

The library doesn't provide an identity provider, Broker, data service or tools
for building Passport or Visa issuers.

The asyncio API has no adapter for the GA4GH SDK and hasn't been run against a live
Broker.

Access Token Polling isn't implemented yet. The SDK therefore rejects legacy Visa
Access Tokens older than one hour with `StaleVisaError`.

The SDK checks `exp` and `asserted` but doesn't otherwise check for revocation.
Revalidate credentials on each request or use `access_expiry()` to limit session
length.

Most tests use the in-process environment in `tests/conftest.py`. The client and
Clearinghouse tests run twice, once against the blocking classes and once against
the asyncio classes. The adapter has
been tested with `ga4gh-sdk` 0.1.0 and a local HTTP server. Testing against live
TES, WES, DRS and TRS deployments is still outstanding.

The only live provider test covers discovery and JWKS retrieval. It has passed
against [LS Login](https://login.aai.lifescience-ri.eu/oidc/). To run it yourself,
set the issuer to the provider you want to test.

```sh
GA4GH_AAI_LIVE_ISSUER=https://login.aai.lifescience-ri.eu/oidc/ uv run pytest -m live
```

Login, UserInfo and token exchange haven't been tested against a live Broker yet.

## Where to find the code

| Module | What it covers |
| --- | --- |
| `client.py` | Public `AAIClient` and `AsyncAAIClient` APIs |
| `clearinghouse.py` | Public `Clearinghouse` and `AsyncClearinghouse` APIs, and expiry helpers |
| `oidc.py` | Authorization, token requests, token exchange and UserInfo |
| `validation.py` | Visa and Passport validation, including identity binding |
| `conditions.py` | Matching Visa `conditions` |
| `sdk.py` | Optional Passport provider for the GA4GH SDK |
| `trust.py` | `TrustPolicy` |
| `http.py`, `discovery.py`, `keys.py`, `storage.py` | Interfaces and adapters for HTTP, discovery, keys and storage |
| `models.py`, `errors.py`, `profile.py` | Value objects, typed errors and version profiles |
| `_model.py` | Shared Pydantic base that keeps field values out of errors |
| `_flow.py` | Runs each protocol step with blocking or asyncio I/O, so both APIs share one implementation |
