from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from aai_fakes import (
    BROKER,
    DATASET,
    DRS,
    SOURCE,
    VISA_ISSUER,
    Env,
    FakeBroker,
    FakeVisaIssuer,
    SigningKey,
)
from ga4gh_aai import (
    AAI_1_0,
    IdentityBinding,
    PassportOrigin,
    TrustedBroker,
    TrustedVisaIssuer,
    TrustPolicy,
    ValidatedVisa,
    VisaFormat,
    access_expiry,
    decode_unverified,
    errors,
    require_ttl,
)


@pytest.fixture
def env(both_apis: Env) -> Env:
    return both_apis


def reasons(evidence) -> list[type]:
    return [type(r.error) for r in evidence.rejected]


# --- happy paths ---------------------------------------------------------------


def test_valid_passport_yields_evidence(env: Env):
    passport = env.broker.passport(visas=[env.issuer.visa()], aud=DRS)
    # The visa issuer is not the broker, so the visa counts only in "broker" binding mode.
    evidence = env.clearinghouse(identity_binding="broker").validate_passport(passport)
    assert evidence.origin is PassportOrigin.PASSPORT_JWT
    assert (evidence.issuer, evidence.subject, evidence.audience) == (BROKER, "alice", (DRS,))
    (visa,) = evidence.find("ControlledAccessGrants", value=DATASET, source=SOURCE, by="dac")
    assert visa.format is VisaFormat.DOCUMENT_TOKEN
    assert visa.binding is IdentityBinding.BROKER_ASSERTED
    assert evidence.rejected == ()


def test_es256_visa_is_accepted_under_1_2_and_rejected_under_1_0(env: Env):
    issuer = FakeVisaIssuer(env.network, "https://es.example", alg="ES256")
    trust = TrustPolicy(
        brokers=[TrustedBroker(issuer=BROKER)],
        visa_issuers=[
            TrustedVisaIssuer(issuer=issuer.issuer, jku=[issuer.jku], trusted_sources=[SOURCE])
        ],
    )
    visa = issuer.visa()
    assert env.clearinghouse(trust).validate_visa(visa).issuer == issuer.issuer
    with pytest.raises(errors.UnsupportedAlgorithmError):
        env.clearinghouse(trust, profile=AAI_1_0).validate_visa(visa)


def test_static_jwks_means_jku_is_never_fetched(env: Env):
    trust = env.trust(jku=[], static_jwks={"keys": [env.issuer.key.jwk]})
    env.clearinghouse(trust).validate_visa(env.issuer.visa())
    assert env.issuer.jwks_fetches == 0


def test_decoding_is_not_validating(env: Env):
    forged = SigningKey().sign({"iss": VISA_ISSUER, "sub": "mallory"})
    unverified = decode_unverified(forged)
    assert unverified.claims["sub"] == "mallory"  # readable, but it is not evidence
    with pytest.raises(TypeError):
        ValidatedVisa(  # cannot be constructed outside the validators
            issuer=VISA_ISSUER,
            subject="mallory",
            issued_at=0,
            expires_at=0,
            jti=None,
            visa=None,
            format=VisaFormat.DOCUMENT_TOKEN,
            token=None,  # type: ignore[arg-type]
        )


# --- rejection: signature, algorithm, keys -------------------------------------


def test_invalid_signature(env: Env):
    visa = env.issuer.visa(key=SigningKey(kid=env.issuer.key.kid))
    with pytest.raises(errors.InvalidSignatureError):
        env.clearinghouse().validate_visa(visa)


def test_tampered_payload(env: Env):
    head, payload, signature = env.issuer.visa().split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["ga4gh_visa_v1"]["value"] = "https://dac.example/datasets/everything"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(errors.InvalidSignatureError):
        env.clearinghouse().validate_visa(f"{head}.{forged}.{signature}")


@pytest.mark.parametrize("alg", ["none", "HS256", "RS512"])
def test_disallowed_algorithms(env: Env, alg: str):
    claims = {"iss": VISA_ISSUER, "sub": "alice", "iat": time.time(), "exp": time.time() + 60}
    headers = {"jku": env.issuer.jku, "kid": env.issuer.key.kid}
    if alg == "none":
        token = jwt.encode(claims, None, algorithm="none", headers=headers)
    elif alg == "HS256":
        # classic confusion attack: HMAC keyed with the issuer's public key
        pem = env.issuer.key.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        signing_input = ".".join(
            base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode()
            for part in ({"alg": "HS256", **headers}, claims)
        )
        mac = hmac.new(pem, signing_input.encode(), hashlib.sha256).digest()
        token = signing_input + "." + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    else:
        token = jwt.encode(claims, env.issuer.key.private, algorithm=alg, headers=headers)
    with pytest.raises(errors.ValidationError) as caught:
        env.clearinghouse().validate_visa(token)
    assert isinstance(caught.value, (errors.UnsupportedAlgorithmError, errors.MalformedTokenError))
    assert env.issuer.jwks_fetches == 0


def test_key_rotation_is_picked_up(env: Env):
    now = [time.time()]
    clearinghouse = env.clearinghouse(clock=lambda: now[0])
    clearinghouse.validate_visa(env.issuer.visa())
    new_key = SigningKey()
    env.issuer.jwks_keys = [new_key.jwk]
    rotated = env.issuer.visa(key=new_key)
    with pytest.raises(errors.KeyNotFoundError):  # refetch is rate limited
        clearinghouse.validate_visa(rotated)
    now[0] += 61
    assert clearinghouse.validate_visa(rotated).subject == "alice"
    assert env.issuer.jwks_fetches == 2


# --- rejection: trust ----------------------------------------------------------


def test_untrusted_visa_issuer_is_never_contacted(env: Env):
    rogue = FakeVisaIssuer(env.network, "https://rogue.example")
    with pytest.raises(errors.UntrustedIssuerError):
        env.clearinghouse().validate_visa(rogue.visa())
    assert rogue.jwks_fetches == 0


def test_untrusted_jku_is_rejected_before_any_fetch(env: Env):
    rogue = FakeVisaIssuer(env.network, "https://rogue.example")
    # Signed by the attacker, claiming the trusted issuer, pointing at the attacker's keys.
    visa = env.issuer.visa(key=rogue.key, headers={"jku": rogue.jku, "kid": rogue.key.kid})
    with pytest.raises(errors.UntrustedKeySourceError):
        env.clearinghouse().validate_visa(visa)
    assert rogue.jwks_fetches == 0
    assert not any("rogue.example" in url for url in env.network.urls())


def test_untrusted_assertion_source(env: Env):
    with pytest.raises(errors.UntrustedSourceError):
        env.clearinghouse().validate_visa(env.issuer.visa(source="https://unknown.example"))
    any_source = env.trust(trusted_sources=[], trust_any_source=True)
    env.clearinghouse(any_source).validate_visa(env.issuer.visa(source="https://unknown.example"))


def test_trust_configuration_must_be_explicit():
    with pytest.raises(errors.ConfigurationError):
        TrustedVisaIssuer(issuer=VISA_ISSUER, jku=[VISA_ISSUER + "/jwks"])  # no sources
    with pytest.raises(errors.ConfigurationError):
        TrustedVisaIssuer(issuer=VISA_ISSUER, trusted_sources=[SOURCE])  # no keys


def test_untrusted_broker(env: Env):
    rogue = FakeBroker(env.network, "https://rogue-broker.example")
    with pytest.raises(errors.UntrustedIssuerError):
        env.clearinghouse().validate_passport(rogue.passport(visas=[]))
    assert not any("rogue-broker" in url for url in env.network.urls())


def test_passport_signed_by_wrong_key(env: Env):
    rogue = FakeBroker(env.network, "https://rogue-broker.example")
    rogue.issuer = BROKER
    rogue.key.kid = env.broker.key.kid
    with pytest.raises(errors.InvalidSignatureError):
        env.clearinghouse().validate_passport(rogue.passport(visas=[]))


# --- rejection: time and audience ----------------------------------------------


def test_expired_visa(env: Env):
    with pytest.raises(errors.ExpiredTokenError):
        env.clearinghouse().validate_visa(env.issuer.visa(exp_in=-120))


def test_expired_passport(env: Env):
    passport = env.broker.passport(visas=[], exp=time.time() - 120)
    with pytest.raises(errors.ExpiredTokenError):
        env.clearinghouse().validate_passport(passport)


def test_visa_issued_in_the_future(env: Env):
    with pytest.raises(errors.NotYetValidError):
        env.clearinghouse().validate_visa(env.issuer.visa(claims={"iat": time.time() + 600}))


def test_passport_for_another_audience(env: Env):
    passport = env.broker.passport(visas=[], aud="https://other-service.example")
    with pytest.raises(errors.InvalidAudienceError):
        env.clearinghouse().validate_passport(passport)


def test_passport_without_audience_is_configurable(env: Env):
    passport = env.broker.passport(visas=[])
    assert env.clearinghouse().validate_passport(passport).audience == ()
    with pytest.raises(errors.InvalidAudienceError):
        env.clearinghouse(require_audience=True).validate_passport(passport)


def test_visa_for_another_audience(env: Env):
    with pytest.raises(errors.InvalidAudienceError):
        env.clearinghouse().validate_visa(env.issuer.visa(claims={"aud": "https://elsewhere"}))


# --- rejection: shape ----------------------------------------------------------


def test_passport_requires_typ_header(env: Env):
    passport = env.broker.passport(visas=[], _headers={"typ": "JWT"})
    with pytest.raises(errors.MalformedTokenError):
        env.clearinghouse().validate_passport(passport)


def test_a_visa_is_not_a_passport(env: Env):
    with pytest.raises(errors.ValidationError):
        env.clearinghouse().validate_passport(env.issuer.visa())


@pytest.mark.parametrize("garbage", ["", "abc", "a.b.c", "a.b", 5])
def test_malformed_tokens(env: Env, garbage):
    with pytest.raises(errors.MalformedTokenError):
        env.clearinghouse().validate_visa(garbage)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"by": None},  # ControlledAccessGrants MUST include 'by'
        {"by": "boss"},
        {"type": "AffiliationAndRole", "value": "faculty"},
        {"type": "LinkedIdentities", "value": "nonsense"},
        {"source": "https://dac.example/" + "x" * 255},
        {"claims": {"scope": "openid"}},  # document token must not carry openid
        {"claims": {"sub": None}},
        {"conditions": "nope"},
        {"conditions": [[{"type": "AffiliationAndRole", "asserted": "const:1"}]]},
    ],
)
def test_invalid_visa_claims(env: Env, kwargs):
    with pytest.raises(errors.InvalidClaimsError):
        env.clearinghouse(env.trust(trust_any_source=True)).validate_visa(env.issuer.visa(**kwargs))


def test_unknown_custom_visa_types_are_ignored_unless_supported(env: Env):
    custom = "https://example.org/passportVisaTypes/researcherStudies"
    passport = env.broker.passport(visas=[env.issuer.visa(type=custom, by=None)])
    evidence = env.clearinghouse().validate_passport(passport)
    assert evidence.visas == () and reasons(evidence) == [errors.UnsupportedVisaTypeError]
    assert evidence.rejected[0].unverified_type == custom
    supported = env.clearinghouse(
        supported_custom_visa_types=[custom], identity_binding="broker"
    ).validate_passport(passport)
    assert len(supported.find(custom)) == 1


def test_one_bad_visa_does_not_hide_or_taint_the_others(env: Env):
    passport = env.broker.passport(visas=[env.issuer.visa(), env.issuer.visa(exp_in=-500), "junk"])
    evidence = env.clearinghouse(identity_binding="broker").validate_passport(passport)
    assert len(evidence.visas) == 1
    assert reasons(evidence) == [errors.ExpiredTokenError, errors.MalformedTokenError]


# --- legacy Visa Access Tokens -------------------------------------------------


def legacy_visa(env: Env, **claims) -> str:
    """AAI 1.0 Embedded Access Token: no jku, scope contains openid, keys via discovery."""
    now = time.time()
    payload = {
        "iss": BROKER,
        "sub": "alice",
        "iat": now,
        "exp": now + 3600,
        "scope": "openid",
        "ga4gh_visa_v1": {
            "type": "ResearcherStatus",
            "asserted": now - 5,
            "source": SOURCE,
            "value": "https://doi.org/10.1038/s41431-018-0219-y",
            "by": "so",
        },
        **claims,
    }
    return env.broker.key.sign(payload, {"typ": "JWT"})


def legacy_trust(env: Env, allow: bool) -> TrustPolicy:
    return TrustPolicy(
        brokers=[TrustedBroker(issuer=BROKER)],
        visa_issuers=[
            TrustedVisaIssuer(
                issuer=BROKER,
                jku=[BROKER + "/jwks"],
                trusted_sources=[SOURCE],
                allow_access_token_visas=allow,
            )
        ],
    )


def test_visa_access_token_is_off_by_default(env: Env):
    with pytest.raises(errors.LegacyVisaFormatError):
        env.clearinghouse(legacy_trust(env, False)).validate_visa(legacy_visa(env))


def test_visa_access_token_when_enabled(env: Env):
    visa = env.clearinghouse(legacy_trust(env, True), profile=AAI_1_0).validate_visa(
        legacy_visa(env)
    )
    assert visa.format is VisaFormat.ACCESS_TOKEN
    assert BROKER + "/jwks" in env.network.urls()


def test_visa_access_token_rules(env: Env):
    clearinghouse = env.clearinghouse(legacy_trust(env, True))
    with pytest.raises(errors.InvalidClaimsError):
        clearinghouse.validate_visa(legacy_visa(env, aud="anything"))
    with pytest.raises(errors.InvalidClaimsError):
        clearinghouse.validate_visa(legacy_visa(env, scope="profile"))
    with pytest.raises(errors.StaleVisaError):  # > 1h old and polling is not implemented
        clearinghouse.validate_visa(legacy_visa(env, iat=time.time() - 3700))


# --- identity binding ----------------------------------------------------------


def other_issuer(env: Env) -> tuple[FakeVisaIssuer, TrustPolicy]:
    """A second visa issuer that knows the user under a different subject."""
    ega = FakeVisaIssuer(env.network, "https://ega.example")
    trust = TrustPolicy(
        brokers=[TrustedBroker(issuer=BROKER)],
        visa_issuers=[
            TrustedVisaIssuer(issuer=BROKER, jku=[BROKER + "/jwks"], trusted_sources=[BROKER]),
            TrustedVisaIssuer(issuer=ega.issuer, jku=[ega.jku], trusted_sources=[SOURCE]),
        ],
    )
    return ega, trust


def broker_visa(env: Env, **visa) -> str:
    now = time.time()
    body = {"asserted": now - 5, "source": BROKER, **visa}
    return env.broker.key.sign(
        {"iss": BROKER, "sub": "alice", "iat": now, "exp": now + 3600, "ga4gh_visa_v1": body},
        {"jku": BROKER + "/jwks"},
    )


def test_visa_for_another_identity_is_rejected_by_default(env: Env):
    ega, trust = other_issuer(env)
    passport = env.broker.passport(visas=[ega.visa(sub="ega-777")])
    evidence = env.clearinghouse(trust).validate_passport(passport)
    assert evidence.visas == () and reasons(evidence) == [errors.IdentityMismatchError]


def test_linked_identities_bind_the_visa(env: Env):
    ega, trust = other_issuer(env)
    link = broker_visa(
        env, type="LinkedIdentities", value="ega-777,https%3A%2F%2Fega.example", by="system"
    )
    passport = env.broker.passport(visas=[ega.visa(sub="ega-777"), link])
    evidence = env.clearinghouse(trust).validate_passport(passport)
    (grant,) = evidence.find("ControlledAccessGrants")
    assert grant.binding is IdentityBinding.LINKED
    (linking,) = evidence.find("LinkedIdentities")
    assert linking.binding is IdentityBinding.SAME


def test_link_to_a_different_subject_does_not_bind(env: Env):
    ega, trust = other_issuer(env)
    link = broker_visa(env, type="LinkedIdentities", value="ega-999,https%3A%2F%2Fega.example")
    passport = env.broker.passport(visas=[ega.visa(sub="ega-777"), link])
    evidence = env.clearinghouse(trust).validate_passport(passport)
    assert evidence.find("ControlledAccessGrants") == ()


def test_broker_binding_mode_is_explicit_and_labelled(env: Env):
    ega, trust = other_issuer(env)
    passport = env.broker.passport(visas=[ega.visa(sub="ega-777")])
    evidence = env.clearinghouse(trust, identity_binding="broker").validate_passport(passport)
    assert evidence.visas[0].binding is IdentityBinding.BROKER_ASSERTED


# --- conditions ----------------------------------------------------------------


def passport_with_condition(env: Env, conditions, *others: str) -> str:
    conditional = broker_visa(
        env, type="ControlledAccessGrants", value=DATASET, by="dac", conditions=conditions
    )
    return env.broker.passport(visas=[conditional, *others])


def broker_trust(env: Env) -> TrustPolicy:
    return other_issuer(env)[1]


def test_condition_met_by_another_visa(env: Env):
    conditions = [
        [{"type": "AffiliationAndRole", "value": "const:faculty@uni.example", "by": "const:so"}],
        [{"type": "AffiliationAndRole", "value": "pattern:faculty@*.example"}],
    ]
    affiliation = broker_visa(env, type="AffiliationAndRole", value="faculty@med.example")
    evidence = env.clearinghouse(broker_trust(env)).validate_passport(
        passport_with_condition(env, conditions, affiliation)
    )
    assert len(evidence.find("ControlledAccessGrants")) == 1


def test_condition_not_met_rejects_the_visa(env: Env):
    conditions = [[{"type": "AffiliationAndRole", "value": "const:faculty@uni.example"}]]
    student = broker_visa(env, type="AffiliationAndRole", value="student@uni.example")
    evidence = env.clearinghouse(broker_trust(env)).validate_passport(
        passport_with_condition(env, conditions, student)
    )
    assert evidence.find("ControlledAccessGrants") == ()
    assert reasons(evidence) == [errors.ConditionsNotMetError]


def test_condition_cannot_be_met_by_an_invalid_visa(env: Env):
    conditions = [[{"type": "AffiliationAndRole", "value": "const:faculty@uni.example"}]]
    forged = SigningKey(kid=env.broker.key.kid).sign(
        decode_unverified(
            broker_visa(env, type="AffiliationAndRole", value="faculty@uni.example")
        ).claims,
        {"jku": BROKER + "/jwks"},
    )
    evidence = env.clearinghouse(broker_trust(env)).validate_passport(
        passport_with_condition(env, conditions, forged)
    )
    assert evidence.visas == ()


def test_unknown_condition_prefix_fails_closed(env: Env):
    conditions = [[{"type": "AffiliationAndRole", "value": "regex:.*"}]]
    affiliation = broker_visa(env, type="AffiliationAndRole", value="faculty@uni.example")
    evidence = env.clearinghouse(broker_trust(env)).validate_passport(
        passport_with_condition(env, conditions, affiliation)
    )
    assert evidence.find("ControlledAccessGrants") == ()


def test_split_pattern_condition(env: Env):
    conditions = [[{"type": "LinkedIdentities", "value": "split_pattern:ega-???,https%3A*"}]]
    link = broker_visa(
        env,
        type="LinkedIdentities",
        value="x,https%3A%2F%2Fa.example;ega-777,https%3A%2F%2Fega.example",
    )
    evidence = env.clearinghouse(broker_trust(env)).validate_passport(
        passport_with_condition(env, conditions, link)
    )
    assert len(evidence.find("ControlledAccessGrants")) == 1


# --- UserInfo and access-token evidence ----------------------------------------


def test_client_userinfo_visas_validate(env: Env):
    env.broker.visas["alice"] = [env.issuer.visa()]
    fetched = env.signed_in_client().fetch_visas()
    evidence = env.clearinghouse(identity_binding="broker").validate_userinfo_visas(
        fetched.visas, subject=fetched.subject, broker_issuer=fetched.issuer
    )
    assert evidence.origin is PassportOrigin.USERINFO
    assert len(evidence.visas) == 1


def test_userinfo_visas_from_untrusted_broker(env: Env):
    with pytest.raises(errors.UntrustedIssuerError):
        env.clearinghouse().validate_userinfo_visas(
            [], subject="alice", broker_issuer="https://rogue.example"
        )


def test_evidence_from_access_token_calls_only_the_trusted_broker(env: Env):
    env.broker.visas["alice"] = [broker_visa(env, type="AffiliationAndRole", value="faculty@x.org")]
    token = env.broker.access_token()
    evidence = env.clearinghouse(broker_trust(env)).evidence_from_access_token(token)
    assert [v.value for v in evidence.visas] == ["faculty@x.org"]
    assert {r.url for r in env.network.requests_carrying(token)} == {BROKER + "/userinfo"}


def test_access_token_from_untrusted_broker_is_not_forwarded(env: Env):
    rogue = FakeBroker(env.network, "https://rogue-broker.example")
    token = rogue.access_token()
    with pytest.raises(errors.UntrustedIssuerError):
        env.clearinghouse().evidence_from_access_token(token)
    assert env.network.requests_carrying(token) == []


def test_access_token_aud_holds_client_ids_not_this_service(env: Env):
    token = env.broker.access_token(aud=["portal"])
    env.clearinghouse().evidence_from_access_token(token)  # audiences=[DRS] does not apply
    env.clearinghouse(access_token_client_ids=["portal"]).evidence_from_access_token(token)
    for other in (env.broker.access_token(aud=["someone-else"]), env.broker.access_token()):
        with pytest.raises(errors.InvalidAudienceError):
            env.clearinghouse(access_token_client_ids=["portal"]).evidence_from_access_token(other)
        assert env.network.requests_carrying(other) == []


def test_access_token_without_passport_scope(env: Env):
    with pytest.raises(errors.InvalidClaimsError):
        env.clearinghouse().evidence_from_access_token(env.broker.access_token(scope="openid"))


def test_expired_access_token(env: Env):
    token = env.broker.access_token(exp=time.time() - 300)
    with pytest.raises(errors.ExpiredTokenError):
        env.clearinghouse().evidence_from_access_token(token)
    assert env.network.requests_carrying(token) == []


# --- policy helpers ------------------------------------------------------------


def test_expiry_helpers(env: Env):
    passport = env.broker.passport(
        visas=[env.issuer.visa(sub="alice", exp_in=1000), env.issuer.visa(exp_in=5000)]
    )
    evidence = env.clearinghouse(identity_binding="broker").validate_passport(passport)
    now = time.time()
    assert access_expiry(evidence.visas) == pytest.approx(now + 1000, abs=5)
    assert access_expiry(evidence.visas, passport=evidence) == pytest.approx(now + 300, abs=5)
    assert access_expiry(evidence.visas, max_assertion_age=500) == pytest.approx(now + 400, abs=5)
    require_ttl(evidence.visas, 600)
    with pytest.raises(errors.PolicyError):
        require_ttl(evidence.visas, 2000)
    with pytest.raises(errors.PolicyError):
        access_expiry([])
