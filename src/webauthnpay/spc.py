"""WebAuthn payment confirmation: client data, authenticator flags and settlement."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid payment assertion"
STAGES = ("parse", "client", "authenticator", "payment", "settle")
CLIENT_TYPE = "webauthn.get"
ALLOWED_ORIGINS = ("https://shop.example",)
RP_ID = "shop.example"
CURRENCIES = ("CNY", "EUR", "USD")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
FLAG_UP = 0x01
FLAG_UV = 0x04
ALLOWED_FLAGS = 0x01 | 0x04 | 0x40 | 0x80
TOTAL_PATTERN = re.compile(r"(0|[1-9][0-9]{0,5})\.[0-9]{2}")
CRED_PATTERN = re.compile(r"cred-[0-9a-z]{1,12}")
HEX_CHARS = frozenset("0123456789abcdef")
MAX_TEXT = 64


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, size=64):
    if not isinstance(value, str) or len(value) != size:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "signCount": 0,
        "credentialId": "",
        "total": "",
    }


def profile(policy=DEFAULT_POLICY):
    """Report the accepted origin, flags and payment vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "client_type": CLIENT_TYPE,
        "origins": list(ALLOWED_ORIGINS),
        "rp_id": RP_ID,
        "currencies": list(CURRENCIES),
        "required_flags": FLAG_UP | FLAG_UV,
        "stages": list(STAGES),
    }


def _total(value):
    if not isinstance(value, str) or not TOTAL_PATTERN.fullmatch(value):
        raise ValueError(ERROR)
    return value


def _currency(value):
    if not isinstance(value, str) or value not in CURRENCIES:
        raise ValueError(ERROR)
    return value


def payment_challenge(payment):
    """Bind the payment total, currency and payee into the challenge."""
    if not isinstance(payment, dict) or set(payment) != {"total", "currency", "payee"}:
        raise ValueError(ERROR)
    total = _total(payment["total"])
    currency = _currency(payment["currency"])
    payee = _text(payment["payee"])
    return hashlib.sha256((total + "|" + currency + "|" + payee).encode("ascii")).hexdigest()


def parse_assertion(document):
    """Read client data, authenticator data and the payment summary."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"client", "auth", "payment"}:
        raise ValueError(ERROR)
    client = document["client"]
    auth = document["auth"]
    if not isinstance(client, dict) or set(client) != {
        "type",
        "challenge",
        "origin",
        "crossOrigin",
    }:
        raise ValueError(ERROR)
    if not isinstance(auth, dict) or set(auth) != {
        "rpIdHash",
        "flags",
        "signCount",
        "credentialId",
    }:
        raise ValueError(ERROR)
    flavour = _text(client["type"])
    challenge = _hex(client["challenge"])
    origin = _text(client["origin"], 128)
    cross = client["crossOrigin"]
    if not isinstance(cross, bool):
        raise ValueError(ERROR)
    rp_id_hash = _hex(auth["rpIdHash"])
    flags = auth["flags"]
    if not isinstance(flags, int) or isinstance(flags, bool):
        raise ValueError(ERROR)
    if not 0 <= flags <= 0xFF:
        raise ValueError(ERROR)
    if flags & ~ALLOWED_FLAGS:
        raise ValueError(ERROR)
    sign_count = auth["signCount"]
    if not isinstance(sign_count, int) or isinstance(sign_count, bool):
        raise ValueError(ERROR)
    if not 0 <= sign_count <= 1 << 31:
        raise ValueError(ERROR)
    credential = auth["credentialId"]
    if not isinstance(credential, str) or not CRED_PATTERN.fullmatch(credential):
        raise ValueError(ERROR)
    payment = document["payment"]
    if not isinstance(payment, dict) or set(payment) != {"total", "currency", "payee"}:
        raise ValueError(ERROR)
    total = _total(payment["total"])
    currency = _currency(payment["currency"])
    payee = _text(payment["payee"])
    state = {
        "state": "parsed",
        "type": flavour,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": cross,
        "rpIdHash": rp_id_hash,
        "flags": flags,
        "signCount": sign_count,
        "credentialId": credential,
        "payment": {"total": total, "currency": currency, "payee": payee},
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def check_client(state):
    """Check ceremony type, origin and cross origin posture."""
    if state.get("state") != "parsed":
        return state
    if state["type"] != CLIENT_TYPE:
        raise ValueError(ERROR)
    if state["origin"] not in ALLOWED_ORIGINS:
        raise ValueError(ERROR)
    if state["crossOrigin"] is not False:
        raise ValueError(ERROR)
    state = dict(state)
    state["state"] = "client"
    state["stage"] = "client"
    state["stages"] = list(STAGES[:2])
    return state


def check_authenticator(state, credentials):
    """Check relying party hash, user verification and the signature counter."""
    if state.get("state") != "client":
        return state
    if not isinstance(credentials, dict):
        raise ValueError(ERROR)
    record = credentials.get(state["credentialId"])
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    expected = hashlib.sha256(record["rpId"].encode("ascii")).hexdigest()
    if state["rpIdHash"] != expected:
        raise ValueError(ERROR)
    if state["flags"] & FLAG_UP == 0:
        raise ValueError(ERROR)
    if state["flags"] & FLAG_UV == 0:
        raise ValueError(ERROR)
    if state["signCount"] <= record["signCount"]:
        raise ValueError(ERROR)
    state = dict(state)
    state["state"] = "authenticated"
    state["stage"] = "authenticator"
    state["stages"] = list(STAGES[:3])
    return state


def check_payment(state):
    """Check the challenge that binds the displayed payment summary."""
    if state.get("state") != "authenticated":
        return state
    expected = payment_challenge(state["payment"])
    if state["challenge"] != expected:
        raise ValueError(ERROR)
    state = dict(state)
    state["state"] = "verified"
    state["stage"] = "payment"
    state["stages"] = list(STAGES[:4])
    return state


def settle(state):
    """Advance the signature counter of an accepted assertion."""
    if state.get("state") != "verified":
        return state
    state = dict(state)
    state["signCount"] = state["signCount"] + 1
    state["state"] = "settled"
    state["stage"] = "settle"
    state["stages"] = list(STAGES)
    return state


def run_payment(document, credentials, policy=DEFAULT_POLICY):
    """Walk parse, client, authenticator, payment and settle over one assertion."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_assertion(document)
    except ValueError:
        return _reject("parse", "malformed_assertion")
    try:
        client = check_client(parsed)
    except ValueError:
        return _reject("client", "client_mismatch")
    try:
        authenticated = check_authenticator(client, credentials)
    except ValueError:
        return _reject("authenticator", "authenticator_refused")
    try:
        verified = check_payment(authenticated)
    except ValueError:
        return _reject("payment", "payment_mismatch")
    settled = settle(verified)
    return {
        "state": "paid",
        "stage": "settle",
        "reason": "",
        "stages": list(STAGES),
        "signCount": settled["signCount"],
        "credentialId": settled["credentialId"],
        "total": settled["payment"]["total"],
        "currency": settled["payment"]["currency"],
        "policy": policy,
    }