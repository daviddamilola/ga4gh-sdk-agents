"""The pydantic-backed models: typed errors, no input values in messages, strictness."""

from __future__ import annotations

import json
import time

import pydantic
import pytest

from aai_fakes import BROKER, SOURCE, VISA_ISSUER, Env
from ga4gh_aai import TokenSet, TrustedBroker, TrustedVisaIssuer, TrustPolicy, VisaObject, errors

POLICY = {
    "brokers": [{"issuer": BROKER}],
    "visa_issuers": [
        {"issuer": VISA_ISSUER, "jku": [VISA_ISSUER + "/jwks"], "trusted_sources": [SOURCE]}
    ],
}


def test_trust_policy_loads_from_decoded_json():
    policy = TrustPolicy.parse(json.loads(json.dumps(POLICY)))
    assert policy.broker(BROKER) == TrustedBroker(issuer=BROKER)
    issuer = policy.visa_issuer(VISA_ISSUER)
    assert issuer is not None and issuer.jku == frozenset({VISA_ISSUER + "/jwks"})
    assert policy.visa_issuer("https://unknown.example") is None


def test_loaded_policy_validates_like_a_python_one(env: Env):
    policy = TrustPolicy.parse(
        {
            "brokers": [{"issuer": env.broker.issuer}],
            "visa_issuers": [
                {"issuer": env.issuer.issuer, "jku": [env.issuer.jku], "trusted_sources": [SOURCE]}
            ],
        }
    )
    assert env.clearinghouse(policy).validate_visa(env.issuer.visa()).source == SOURCE


@pytest.mark.parametrize(
    "broken",
    [
        {"brokers": [{"issuer": BROKER}, {"issuer": BROKER}]},  # listed twice
        {"brokers": [{"issuer": BROKER, "jwks_url": "https://typo.example"}]},  # unknown key
        {"brokers": [{}]},
        {"visa_issuers": [{"issuer": VISA_ISSUER, "jku": VISA_ISSUER, "trust_any_source": True}]},
        {"visa_issuers": [{"issuer": VISA_ISSUER, "jku": [VISA_ISSUER]}]},  # no sources
        {"visa_issuers": [{"issuer": VISA_ISSUER, "trusted_sources": [SOURCE]}]},  # no keys
        {"brokers": "nope"},
        "nope",
    ],
)
def test_invalid_configuration_is_a_configuration_error(broken):
    with pytest.raises(errors.ConfigurationError):
        TrustPolicy.parse(broken)


def test_constructors_raise_sdk_errors_not_pydantic_errors():
    with pytest.raises(errors.ConfigurationError) as caught:
        TrustedVisaIssuer(issuer=VISA_ISSUER, jku=[VISA_ISSUER + "/jwks"])
    assert not isinstance(caught.value, pydantic.ValidationError)
    assert "trusted_sources" in str(caught.value)


def test_models_are_immutable():
    broker = TrustedBroker(issuer=BROKER)
    with pytest.raises(pydantic.ValidationError):
        broker.issuer = "https://other.example"  # type: ignore[misc]


def test_trust_policy_has_a_json_schema():
    schema = TrustPolicy.model_json_schema()
    assert set(schema["properties"]) == {"brokers", "visa_issuers"}
    assert "TrustedVisaIssuer" in schema["$defs"]


# --- TokenSet ------------------------------------------------------------------


def test_token_set_dump_is_redacted_and_storage_round_trips(env: Env):
    tokens = env.signed_in_client().tokens()
    secrets = [tokens.access_token.reveal(), tokens.refresh_token.reveal()]
    for rendering in (repr(tokens), str(tokens.model_dump()), tokens.model_dump_json()):
        assert not any(secret in rendering for secret in secrets)

    stored = json.loads(json.dumps(tokens.to_storage()))  # what a real store would persist
    assert stored["access_token"] == secrets[0]
    assert TokenSet.from_storage(stored) == tokens
    assert TokenSet.model_json_schema()["properties"]["access_token"]["writeOnly"] is True


def test_token_set_from_bad_storage():
    with pytest.raises(errors.ConfigurationError):
        TokenSet.from_storage({"issuer": BROKER, "access_token": ""})


# --- data from providers is parsed strictly ------------------------------------


def good_visa() -> dict:
    return {
        "type": "ControlledAccessGrants",
        "asserted": time.time(),
        "value": "https://dac.example/datasets/710",
        "source": SOURCE,
        "by": "dac",
    }


def test_visa_object_parses_and_keeps_unknown_claims():
    visa = VisaObject.parse({**good_visa(), "x-note": "kept"})
    assert (visa.type, visa.by, visa.conditions) == ("ControlledAccessGrants", "dac", ())
    assert visa.extra == {"x-note": "kept"}


@pytest.mark.parametrize(
    "change",
    [
        {"asserted": "1700000000"},  # no string-to-number coercion
        {"asserted": True},
        {"value": 5},
        {"source": None},
        {"type": ""},
        {"by": "DAC"},
    ],
)
def test_visa_object_is_strict(change):
    with pytest.raises(errors.InvalidClaimsError) as caught:
        VisaObject.parse({**good_visa(), **change})
    assert not isinstance(caught.value, pydantic.ValidationError)


def test_validation_messages_never_contain_the_input():
    secret_value = "https://dac.example/datasets/SECRET-COHORT-" + "x" * 300
    with pytest.raises(errors.InvalidClaimsError) as caught:
        VisaObject.parse({**good_visa(), "value": secret_value, "by": "SECRET-BY"})
    assert "SECRET" not in str(caught.value)
    assert "visa object" in str(caught.value)


@pytest.mark.parametrize(
    "override",
    [{"expires_in": "600"}, {"token_type": "mac"}, {"access_token": ""}, {"refresh_token": 5}],
)
def test_token_response_is_strict(env: Env, monkeypatch, override):
    client = env.client()
    request = client.begin_authorization()
    callback = env.broker.authorize(request.url)
    original = env.broker._token

    def tampered(http_request):
        response = original(http_request)
        body = {**json.loads(response.body), **override}
        return type(response)(200, response.headers, json.dumps(body).encode())

    monkeypatch.setattr(env.broker, "_token", tampered)
    with pytest.raises(errors.ProtocolError):
        client.complete_authorization(request, callback)


@pytest.mark.parametrize(
    "override",
    [{"scopes_supported": "openid"}, {"jwks_uri": 5}, {"grant_types_supported": [1, 2]}],
)
def test_discovery_metadata_is_strict(env: Env, override):
    env.broker.metadata_overrides.update(override)
    with pytest.raises(errors.DiscoveryError):
        env.client().metadata()


def test_discovery_metadata_keeps_the_raw_document(env: Env):
    env.broker.metadata_overrides["x_custom"] = {"a": 1}
    metadata = env.client().metadata()
    assert metadata.raw["x_custom"] == {"a": 1}
    assert metadata.scopes_supported == ("openid", "ga4gh_passport_v1")
