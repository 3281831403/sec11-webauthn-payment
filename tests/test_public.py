"""Public smoke tests for WebAuthn payment confirmation."""

from __future__ import annotations

import hashlib

import pytest

from webauthnpay import (
    STAGES,
    check_authenticator,
    check_client,
    check_payment,
    parse_assertion,
    payment_challenge,
    profile,
    run_payment,
    settle,
)

PAYMENT = {"total": "12.34", "currency": "USD", "payee": "shop.example"}
CREDENTIAL = "cred-1"
RP = "shop.example"
CREDENTIALS = {CREDENTIAL: {"rpId": RP, "signCount": 7}}


def local_challenge(payment=None):
    value = PAYMENT if payment is None else payment
    return hashlib.sha256(
        (value["total"] + "|" + value["currency"] + "|" + value["payee"]).encode()
    ).hexdigest()


def document(payment=None, client=None, auth=None):
    value = PAYMENT if payment is None else payment
    client_data = {
        "type": "webauthn.get",
        "challenge": local_challenge(value),
        "origin": "https://shop.example",
        "crossOrigin": False,
    }
    auth_data = {
        "rpIdHash": hashlib.sha256(RP.encode()).hexdigest(),
        "flags": 0x05,
        "signCount": 8,
        "credentialId": CREDENTIAL,
    }
    if client:
        client_data.update(client)
    if auth:
        auth_data.update(auth)
    return {"client": client_data, "auth": auth_data, "payment": value}


def parsed(value=None):
    return parse_assertion(document() if value is None else value)


def client(value=None):
    return check_client(parsed(value))


def authenticated(value=None):
    return check_authenticator(client(value), CREDENTIALS)


def test_profile_and_payment_challenge():
    front = profile()
    assert front["client_type"] == "webauthn.get"
    assert front["origins"] == ["https://shop.example"]
    assert front["currencies"] == ["CNY", "EUR", "USD"]
    assert front["required_flags"] == 0x05
    assert front["stages"] == list(STAGES)
    assert payment_challenge(PAYMENT) == local_challenge()
    with pytest.raises(ValueError):
        payment_challenge(dict(PAYMENT, total="12.3"))
    with pytest.raises(ValueError):
        profile("loose")


def test_parse_checks_payment_and_authenticator_shapes():
    assert parsed()["state"] == "parsed"
    for bad in ("12.3", "012.34", "12,34", "1.234", "-1.00"):
        broken = dict(PAYMENT, total=bad)
        with pytest.raises(ValueError):
            parse_assertion(document(payment=broken))
    with pytest.raises(ValueError):
        parse_assertion(document(payment=dict(PAYMENT, currency="usd")))
    with pytest.raises(ValueError):
        parse_assertion(document(auth={"flags": 0x05, "signCount": 8, "credentialId": "nope",
                                       "rpIdHash": "a" * 64}))
    with pytest.raises(ValueError):
        parse_assertion(document(client={"challenge": "A" * 64}))


def test_client_checks_ceremony_origin_and_challenge():
    with pytest.raises(ValueError):
        client(document(client={"type": "webauthn.create"}))
    with pytest.raises(ValueError):
        client(document(client={"origin": "https://shop.example.evil"}))
    with pytest.raises(ValueError):
        client(document(client={"origin": "http://shop.example"}))
    with pytest.raises(ValueError):
        client(document(client={"crossOrigin": True}))
    with pytest.raises(ValueError):
        check_payment(authenticated(document(client={"challenge": "0" * 64})))
    assert client()["state"] == "client"


def test_authenticator_checks_flags_hash_and_counter():
    with pytest.raises(ValueError):
        check_authenticator(client(document(auth={"flags": 0x01})), CREDENTIALS)
    with pytest.raises(ValueError):
        check_authenticator(client(document(auth={"rpIdHash": "0" * 64})), CREDENTIALS)
    with pytest.raises(ValueError):
        check_authenticator(client(document(auth={"signCount": 7})), CREDENTIALS)
    with pytest.raises(ValueError):
        check_authenticator(client(document(auth={"signCount": 6})), CREDENTIALS)
    with pytest.raises(ValueError):
        check_authenticator(client(document(auth={"credentialId": "cred-9"})), CREDENTIALS)
    assert authenticated()["state"] == "authenticated"


def test_payment_binding_and_settlement():
    verified = check_payment(authenticated())
    assert verified["state"] == "verified"
    settled = settle(verified)
    assert settled["signCount"] == 9 and settled["state"] == "settled"
    assert settle(verified)["signCount"] == 9
    out = run_payment(document(), CREDENTIALS)
    assert out["state"] == "paid" and out["stages"] == list(STAGES)
    assert out["signCount"] == 9 and out["total"] == "12.34"
    tampered = document()
    tampered["payment"] = dict(PAYMENT, total="99.00")
    assert run_payment(tampered, CREDENTIALS)["stage"] == "payment"
