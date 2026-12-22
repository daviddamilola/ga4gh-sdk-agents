# Feature and version matrix

Sources, all from the active specification repository
[ga4gh/aai](https://github.com/ga4gh/aai) (published at <https://ga4gh.github.io/aai/>):

- [AAI OIDC Profile 1.2.1](https://ga4gh.github.io/aai/aai-openid-connect-profile)
  (`AAI/AAIConnectProfile.md`; 1.2.1 made no normative changes to 1.2)
- [GA4GH Passport 1.2](https://ga4gh.github.io/aai/ga4gh-passport) (`AAI/ga4gh_passport_v1.md`)
- [Changes between 1.0 and 1.2](https://ga4gh.github.io/aai/changes-1_2)
- [Custom Visa Type Registry](https://ga4gh.github.io/aai/ga4gh-custom-visas)
- AAI 1.0: the `AAIv1.0` tag

The specifications govern; this table records what the SDK does and where it is tested.
The SDK does not claim full compatibility with any version.

Status: **yes** = implemented and tested; **partial** = see note; **no** = not implemented.
Tests are in `tests/`; `C` = `test_client.py`, `H` = `test_clearinghouse.py`, `U` = `test_units.py`,
`A` = `test_sdk_adapter.py`.

Every row applies to the asyncio classes (`AsyncAAIClient`, `AsyncClearinghouse`) as
well as the blocking ones. Both run the same implementation of each step, and
`test_client.py` and `test_clearinghouse.py` run every case against both. What only
the asyncio API has (one refresh under concurrent calls, async transport and token
store, closing) is tested in `test_async.py`.

## Client role

| Requirement | Spec | 1.0 profile | 1.2 profile | Tests |
| --- | --- | --- | --- | --- |
| Authorization Code flow | AAI, Conformance for Clients 1 | yes | yes | C `test_code_flow_*` |
| PKCE (S256), always sent | AAI, Clients 1; RFC 7636 | yes | yes | C `test_authorization_request_*` |
| `state`, `nonce`, ID token validation | OIDC Core 3.1.3.7 | yes | yes | C `test_state_mismatch_*`, `test_id_token_*` |
| Requests `openid ga4gh_passport_v1` | AAI, Passport-Scoped Access Token | yes | yes | C |
| Visas from UserInfo (`application/json`) | AAI, Visas provided by a Broker via UserInfo | yes | yes | C `test_userinfo_flow_*` |
| Visas from UserInfo (`application/jwt`) | same | yes | yes | C `test_signed_userinfo_*` |
| Token exchange for a Passport | AAI, Conformance for Passport Issuers 3; RFC 8693 | explicit `UnsupportedFeatureError` | yes | C `test_token_exchange_*` |
| Broker without token exchange | AAI (exchange is optional for Brokers) | n/a | explicit `UnsupportedFeatureError` | C `test_token_exchange_unsupported_*` |
| Refresh tokens | RFC 6749 6 | yes | yes | C `test_expired_token_*`, `test_failed_refresh_*` |
| Access token sent only to the Broker | AAI, flow description | yes | yes | C `test_access_token_only_ever_reaches_the_broker` |
| Passport sent only to named destinations | SDK safeguard | n/a | yes | C `test_passport_is_bound_to_its_destinations` |
| Passport as bearer for GA4GH SDK clients (`ga4gh_aai.sdk`, `ga4gh-sdk` 0.1.0) | SDK integration | n/a | yes | A `test_real_bindings_*`, `test_audience_outside_*` |
| Encrypted channels | AAI, Clients 2 | yes | yes | C `test_http_issuer_*`, U |
| Client authentication `client_secret_basic` / `client_secret_post` / none | RFC 6749 2.3 | partial: `basic` and public tested | same | C |
| `private_key_jwt`, mTLS, DPoP, PAR | n/a | no | no | |

## Clearinghouse role

| Requirement | Spec | 1.0 profile | 1.2 profile | Tests |
| --- | --- | --- | --- | --- |
| Trust at least one Broker, explicitly | AAI, Clearinghouses 1 | yes | yes | H `test_untrusted_broker` |
| Passport JWT: `typ`, signature, `iss`, `sub`, `iat`, `exp`, `aud` | AAI, Passport Format | n/a (`UnsupportedFeatureError`) | yes | H |
| Signing algorithms | AAI, Signing Algorithms | RS256 | RS256, ES256 | H `test_es256_*`, `test_disallowed_algorithms` |
| Visa Document Token (`jku`) | AAI, Visa Issuers 1.1 | yes | yes | H |
| `jku` trusted for `iss`, checked before fetch | AAI, Clearinghouses 5 | yes | yes | H `test_untrusted_jku_*` |
| Keys received out of band | AAI, Clearinghouses 5 | yes | yes | H `test_static_jwks_*` |
| No `openid` scope in a Document Token | AAI, Visa Issuers 1.1 | yes | yes | H `test_invalid_visa_claims` |
| Visa Access Token (legacy) | AAI 1.0, Embedded Access Token | opt-in per issuer | opt-in per issuer | H `test_visa_access_token_*` |
| Visa Access Token older than 1 h | AAI, Clearinghouses 5 | rejected (no polling) | rejected (no polling) | H `test_visa_access_token_rules` |
| Access Token Polling | AAI, Clearinghouses 6 | no | no | |
| Access token resolved at Broker UserInfo | AAI, Clearinghouses 2 | yes | yes | H `test_evidence_from_access_token_*` |
| Access token `aud` holds client IDs; optional allow-list | AAI, Passport-Scoped Access Token | yes | yes | H `test_access_token_aud_*` |
| Visa claims `iss`, `sub`, `iat`, `exp` | Passport, Visa Format | yes | yes | H |
| Visa Object `type`, `asserted`, `value`, `source`, `by` | Passport, Visa Object Claims | yes | yes | H `test_invalid_visa_claims` |
| URL claims: opaque, case-sensitive, 255 chars, never fetched | Passport, URL Claims | yes | yes | H |
| `by` required for AcceptedTermsAndPolicies, ControlledAccessGrants | Passport, standard types | yes | yes | H |
| Unsupported custom types ignored | Passport, Custom Visa Types | yes | yes | H `test_unknown_custom_visa_types_*` |
| `conditions` (`const`, `pattern`, `split_pattern`) | Passport, conditions | yes | yes | H `test_condition_*`, U |
| LinkedIdentities | Passport, LinkedIdentities; General Requirements 8.4 | yes | yes | H `test_linked_identities_*` |
| Trust in Broker, Issuer and Source | Passport, General Requirements 8 | yes | yes | H `test_untrusted_*` |
| Visa expiry (minimum across Visas, optional max assertion age) | Passport, Visa Expiry | yes (`access_expiry`, `require_ttl`) | same | H `test_expiry_helpers` |
| Revocation beyond `exp`/`asserted` | Passport, Token Revocation | no | no | |

## Not in this release

| Item | Note |
| --- | --- |
| Broker / Visa Issuer building blocks | Later, if needed. |
| TypeScript SDK | Later, if needed. |
| GA4GH SDK adapter for the asyncio client | The bindings call their token provider from a worker thread; use the blocking `AAIClient` there. |
| Interoperability run against a real Broker with a real login | Only discovery/JWKS is covered by the opt-in live test. |

# Version and migration guide

Select a profile with `profile=AAI_1_2` (default) or `profile=AAI_1_0` on `AAIClient`
and `Clearinghouse`.

| | AAI 1.0 | AAI 1.2 / 1.2.1 |
| --- | --- | --- |
| Terms | Embedded Token, Claim Clearinghouse, Claim Source | Visa, Passport Clearinghouse, Visa Assertion Source |
| Getting Visas | UserInfo | Token exchange (recommended) or UserInfo |
| Passport JWT | does not exist | `typ: vnd.ga4gh.passport+jwt` |
| Algorithms | RS256 | RS256, ES256 |
| Visa Access Token | defined ("Embedded Access Token") | still permitted, proposed for removal |

Moving a client from UserInfo to token exchange:

1. Keep `AAI_1_2`. Replace `client.fetch_visas()` with
   `client.exchange_for_passport([service_url])`.
2. Send `passport.bearer_for(url)` to the service instead of forwarding the access token.
3. Handle `UnsupportedFeatureError` for Brokers without token exchange. The SDK does not
   fall back by itself.

Moving a clearinghouse:

1. Replace `evidence_from_access_token(token)` with `validate_passport(token)`.
2. Configure `audiences`, and `require_audience=True` once your Broker sets `aud`.
3. Turn off `allow_access_token_visas` once your Visa Issuers emit Document Tokens.

Both paths return the same `ValidatedPassport` type; `evidence.origin` says which one
produced it. A UserInfo result has no signed Passport, so its link to the subject rests
on the TLS connection to the trusted Broker.
