import os
import struct
import uuid
import pytest

from core.crypto import (
    b64url_decode,
    b64url_encode,
    generate_keypair,
    pubkey_from_bytes,
    pubkey_to_bytes,
    token_hash,
)
from core.protocol import (
    BUNDLE_SIZE,
    CERT_SIZE,
    TOKEN_PAYLOAD_SIZE,
    decode_cert,
    encode_cert_body,
    utc_now_ts,
)
from core.verify import (
    create_token_bundle,
    issue_certificate,
    verify_token_bundle,
)


@pytest.fixture
def env():
    bank_priv, bank_pub = generate_keypair()
    payer_priv, payer_pub = generate_keypair()
    attacker_priv, _ = generate_keypair()

    payer_id = uuid.uuid4().bytes
    merchant_id = uuid.uuid4().bytes
    nonce = os.urandom(16)
    now = utc_now_ts()

    cert = issue_certificate(
        bank_private_key=bank_priv,
        device_pubkey=pubkey_to_bytes(payer_pub),
        payer_id=payer_id,
        cap_paise=200_000,  # Rs 2,000
        expiry_ts=now + 7 * 86400,
    )
    bundle = create_token_bundle(
        payer_private_key=payer_priv,
        cert_bytes=cert,
        merchant_id=merchant_id,
        amount_paise=50_000,  # Rs 500
        counter=1,
        nonce=nonce,
        timestamp=now,
    )
    return {
        "bank_priv": bank_priv,
        "bank_pub": bank_pub,
        "payer_priv": payer_priv,
        "payer_pub": payer_pub,
        "attacker_priv": attacker_priv,
        "payer_id": payer_id,
        "merchant_id": merchant_id,
        "nonce": nonce,
        "now": now,
        "cert": cert,
        "bundle": bundle,
    }


def test_pubkey_roundtrip(env):
    raw = pubkey_to_bytes(env["payer_pub"])
    assert len(raw) == 32
    assert pubkey_to_bytes(pubkey_from_bytes(raw)) == raw


def test_wire_sizes_and_base64_roundtrip(env):
    assert len(env["cert"]) == CERT_SIZE == 144
    assert len(env["bundle"]) == BUNDLE_SIZE == 280
    encoded = b64url_encode(env["bundle"])
    assert len(encoded) == 376
    assert b64url_decode(encoded) == env["bundle"]
    with pytest.raises(ValueError):
        b64url_decode("bad!base64$$")


def test_valid_bundle_passes(env):
    res = verify_token_bundle(
        env["bundle"],
        env["bank_pub"],
        now_ts=env["now"] + 60,
        expected_merchant_id=env["merchant_id"],
        expected_nonce=env["nonce"],
    )
    assert res.valid is True
    assert res.reason == "OK"
    assert res.bundle is not None
    assert res.bundle.payload.amount_paise == 50_000


def test_tampered_amount_rejected(env):
    # amount_paise occupies bytes [32:40] in payload (16B payer_id + 16B merchant_id).
    tampered = env["bundle"][:32] + struct.pack(">Q", 150_000) + env["bundle"][40:]
    res = verify_token_bundle(tampered, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "INVALID_PAYER_SIGNATURE"


def test_tampered_cert_cap_rejected(env):
    # cap_paise sits at [48:56] inside cert; cert starts at offset 72 in bundle.
    tampered_cert = env["cert"][:48] + struct.pack(">Q", 999_999) + env["cert"][56:]
    tampered_bundle = (
        env["bundle"][:TOKEN_PAYLOAD_SIZE]
        + tampered_cert
        + env["bundle"][TOKEN_PAYLOAD_SIZE + CERT_SIZE :]
    )
    res = verify_token_bundle(tampered_bundle, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "INVALID_BANK_SIGNATURE"


def test_forged_payer_signature_rejected(env):
    forged = create_token_bundle(
        payer_private_key=env["attacker_priv"],
        cert_bytes=env["cert"],
        merchant_id=env["merchant_id"],
        amount_paise=50_000,
        counter=1,
        nonce=env["nonce"],
        timestamp=env["now"],
    )
    res = verify_token_bundle(forged, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "INVALID_PAYER_SIGNATURE"


def test_forged_bank_certificate_rejected(env):
    fake_cert = issue_certificate(
        bank_private_key=env["attacker_priv"],
        device_pubkey=pubkey_to_bytes(env["payer_pub"]),
        payer_id=env["payer_id"],
        cap_paise=200_000,
        expiry_ts=env["now"] + 3600,
    )
    bundle = create_token_bundle(
        payer_private_key=env["payer_priv"],
        cert_bytes=fake_cert,
        merchant_id=env["merchant_id"],
        amount_paise=10_000,
        counter=1,
        nonce=env["nonce"],
        timestamp=env["now"],
    )
    res = verify_token_bundle(bundle, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "INVALID_BANK_SIGNATURE"


def test_swapped_certificate_rejected(env):
    second_cert = issue_certificate(
        bank_private_key=env["bank_priv"],
        device_pubkey=pubkey_to_bytes(env["payer_pub"]),
        payer_id=env["payer_id"],
        cap_paise=500_000,
        expiry_ts=env["now"] + 14 * 86400,
    )
    swapped = (
        env["bundle"][:TOKEN_PAYLOAD_SIZE]
        + second_cert
        + env["bundle"][TOKEN_PAYLOAD_SIZE + CERT_SIZE :]
    )
    res = verify_token_bundle(swapped, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "INVALID_PAYER_SIGNATURE"


def test_payer_id_mismatch_rejected(env):
    other_payer_id = uuid.uuid4().bytes
    bundle = create_token_bundle(
        payer_private_key=env["payer_priv"],
        cert_bytes=env["cert"],
        merchant_id=env["merchant_id"],
        amount_paise=10_000,
        counter=1,
        nonce=env["nonce"],
        timestamp=env["now"],
        payer_id=other_payer_id,
    )
    res = verify_token_bundle(bundle, env["bank_pub"])
    assert res.valid is False
    assert res.reason == "PAYER_MISMATCH"


def test_amount_bounds_rejected(env):
    zero = create_token_bundle(
        payer_private_key=env["payer_priv"],
        cert_bytes=env["cert"],
        merchant_id=env["merchant_id"],
        amount_paise=0,
        counter=1,
        nonce=env["nonce"],
        timestamp=env["now"],
    )
    over = create_token_bundle(
        payer_private_key=env["payer_priv"],
        cert_bytes=env["cert"],
        merchant_id=env["merchant_id"],
        amount_paise=250_000,
        counter=2,
        nonce=os.urandom(16),
        timestamp=env["now"],
    )
    assert verify_token_bundle(zero, env["bank_pub"]).reason == "INVALID_AMOUNT"
    assert verify_token_bundle(over, env["bank_pub"]).reason == "EXCEEDS_CAP"


def test_expiry_and_grace_window(env):
    cert = decode_cert(env["cert"])
    # Token signed after expiry fails unconditionally.
    late_signed = create_token_bundle(
        payer_private_key=env["payer_priv"],
        cert_bytes=env["cert"],
        merchant_id=env["merchant_id"],
        amount_paise=10_000,
        counter=1,
        nonce=env["nonce"],
        timestamp=cert.expiry_ts + 1,
    )
    assert verify_token_bundle(late_signed, env["bank_pub"]).reason == "CERT_EXPIRED"

    # Validly signed token settles inside +24h grace window, rejected afterward.
    in_grace = verify_token_bundle(
        env["bundle"],
        env["bank_pub"],
        now_ts=cert.expiry_ts + 3600,
        grace_seconds=86400,
    )
    after_grace = verify_token_bundle(
        env["bundle"],
        env["bank_pub"],
        now_ts=cert.expiry_ts + 86401,
        grace_seconds=86400,
    )
    assert in_grace.valid is True
    assert after_grace.valid is False
    assert after_grace.reason == "CERT_EXPIRED"


def test_merchant_and_nonce_binding(env):
    wrong_merchant = verify_token_bundle(
        env["bundle"], env["bank_pub"], expected_merchant_id=uuid.uuid4().bytes
    )
    wrong_nonce = verify_token_bundle(
        env["bundle"], env["bank_pub"], expected_nonce=os.urandom(16)
    )
    assert wrong_merchant.reason == "MERCHANT_MISMATCH"
    assert wrong_nonce.reason == "NONCE_MISMATCH"


def test_revoked_cert_rejected(env):
    cert = decode_cert(env["cert"])
    res = verify_token_bundle(
        env["bundle"], env["bank_pub"], revoked_cert_ids={cert.cert_id}
    )
    assert res.valid is False
    assert res.reason == "CERT_REVOKED"


def test_length_guards_and_token_hash(env):
    assert verify_token_bundle(env["bundle"][:-1], env["bank_pub"]).reason == "INVALID_LENGTH"
    h1 = token_hash(env["bundle"])
    flipped = bytes([env["bundle"][0] ^ 1]) + env["bundle"][1:]
    h2 = token_hash(flipped)
    assert len(h1) == 32
    assert h1 != h2
    with pytest.raises(ValueError):
        encode_cert_body(b"short", env["payer_id"], 100, env["now"], uuid.uuid4().bytes)
