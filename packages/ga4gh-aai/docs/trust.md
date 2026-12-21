# Trust configuration

A Passport Clearinghouse must trust the Broker, the Visa Issuer and the Visa Assertion
Source before a Visa counts. `TrustPolicy` lists all three. Anything not listed is
rejected, and the SDK makes no network request on its behalf.

## Loading from a file

The trust models are pydantic models, so a policy can live in a JSON or YAML file:

```python
import json
from ga4gh_aai import TrustPolicy

policy = TrustPolicy.parse(json.load(open("trust.json")))
```

```json
{
  "brokers": [{"issuer": "https://broker.example.org/oidc"}],
  "visa_issuers": [
    {
      "issuer": "https://visas.example.org",
      "jku": ["https://visas.example.org/jwks"],
      "trusted_sources": ["https://dac.example.org"]
    }
  ]
}
```

Unknown keys, duplicate issuers and incomplete entries raise `ConfigurationError`.
`TrustPolicy.model_json_schema()` gives the JSON Schema for the file.

## Brokers

```python
TrustedBroker(issuer="https://broker.example.org/oidc")
```

`issuer` must equal the `iss` claim byte for byte, including any trailing slash.
Keys are taken from, in order: `static_jwks`, `jwks_uri`, or the `jwks_uri` in the
issuer's discovery document.

## Visa Issuers

```python
TrustedVisaIssuer(
    issuer="https://visas.example.org",
    jku=["https://visas.example.org/jwks"],
    trusted_sources=["https://dac.example.org"],
)
```

| Field | Meaning |
| --- | --- |
| `jku` | The only `jku` header values accepted for this `iss`. Checked before fetching. |
| `static_jwks` | Keys received out of band. Takes precedence; `jku` is then never fetched. |
| `trusted_sources` | Visa `source` URLs accepted from this issuer (case-sensitive, full string). |
| `trust_any_source` | Accept every source this issuer signs for. Use only if the issuer vets sources. |
| `allow_access_token_visas` | Accept legacy Visa Access Tokens (no `jku`; keys via the issuer's discovery). Off by default. |

A Broker that also issues Visas needs both a `TrustedBroker` and a `TrustedVisaIssuer`
entry.

## Audience

`Clearinghouse(audiences=[...])` lists the values that name this service in `aud`. A
Passport or Visa whose `aud` names none of them is rejected. Use whatever your Broker
puts there: the specification leaves the content of a Passport's `aud` open, and its
example shows client IDs. `aud` is optional, so a Passport without it is accepted unless
`require_audience=True`.

Access tokens are different. The `aud` of a Passport-Scoped Access Token, when present,
holds the OAuth client ID of the relying party, so `audiences` is not applied to
`evidence_from_access_token()`. To accept access tokens only from particular clients,
set `access_token_client_ids=[...]`; tokens without a matching `aud` are then rejected.

## Identity binding

A Passport's `sub` can differ from the `sub` of the Visas in it. `identity_binding`
decides what then counts:

| Mode | A Visa counts when |
| --- | --- |
| `"strict"` (default) | its `{sub, iss}` equals the Passport's, or is connected to it by LinkedIdentities Visas from trusted issuers and sources |
| `"broker"` | as above, or the trusted Broker merely bundled it |

Each accepted Visa reports how it was bound in `visa.binding` (`SAME`, `LINKED`,
`BROKER_ASSERTED`), so a policy can still treat them differently.

Many deployed Brokers bundle Visas from other issuers without LinkedIdentities Visas. With
such a Broker, `"strict"` rejects those Visas (`IdentityMismatchError` in `rejected`), and
`"broker"` is the setting that accepts them. Choosing it means you rely on the Broker to
have matched the identities. Note that the AAI profile says a Broker passes on Visas from
other issuers "as is", with no added assurance.

## Visa types

The five standard types are accepted. Custom types are ignored unless listed in
`supported_custom_visa_types`, as the Passport specification requires.

## Conditions

A Visa with `conditions` is accepted only if they are met by other accepted Visas in the
same Passport that have no conditions themselves. `const:`, `pattern:` and
`split_pattern:` are implemented. An unknown prefix or claim name fails the clause.

## What the SDK adds beyond the specifications

These checks are stricter than the text of the specifications and are deliberate:

- `asserted` in the future is rejected.
- A Visa with an `aud` that does not name this clearinghouse is rejected (RFC 7519).
- `by` outside the defined vocabulary is rejected.
- Legacy Visa Access Tokens older than one hour are rejected, because Access Token
  Polling is not implemented.
