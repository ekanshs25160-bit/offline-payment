from dataclasses import dataclass
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from core.crypto import pubkey_from_bytes, sign_bytes, verify_signature
from core.protocol import (
    BUNDLE_SIZE,
    CERT_BODY_SIZE,
    TokenBundle,
    TokenPayload,
    decode_cert,
    encode_cert_body,
    encode_token_payload,
    pack_bundle,
    unpack_bundle,
)


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str
    bundle: TokenBundle | None = None


def issue_certificate(
    bank_private_key: Ed25519PrivateKey,
    device_pubkey: bytes,
    payer_id: bytes,
    cap_paise: int,
    expiry_ts: int,
    cert_id: bytes | None = None,
) -> bytes:
    """Bank creates and signs a 144-byte device certificate."""
    cid = cert_id if cert_id is not None else uuid.uuid4().bytes
    body = encode_cert_body(device_pubkey, payer_id, cap_paise, expiry_ts, cid)
    bank_sig = sign_bytes(bank_private_key, body)
    return body + bank_sig


def create_token_bundle(
    payer_private_key: Ed25519PrivateKey,
    cert_bytes: bytes,
    merchant_id: bytes,
    amount_paise: int,
    counter: int,
    nonce: bytes,
    timestamp: int,
    payer_id: bytes | None = None,
) -> bytes:
    """Payer builds and signs a 280-byte payment token bundle for QR transfer."""
    cert = decode_cert(cert_bytes)
    pid = payer_id if payer_id is not None else cert.payer_id
    payload = TokenPayload(
        payer_id=pid,
        merchant_id=merchant_id,
        amount_paise=amount_paise,
        counter=counter,
        nonce=nonce,
        timestamp=timestamp,
    )
    payload_bytes = encode_token_payload(payload)
    # Signing payload + cert prevents swapping certs for the same keypair.
    payer_sig = sign_bytes(payer_private_key, payload_bytes + cert_bytes)
    return pack_bundle(payload_bytes, cert_bytes, payer_sig)


def verify_token_bundle(
    raw_bundle: bytes,
    bank_public_key: Ed25519PublicKey,
    *,
    now_ts: int | None = None,
    grace_seconds: int = 0,
    expected_merchant_id: bytes | None = None,
    expected_nonce: bytes | None = None,
    revoked_cert_ids: set[bytes] | None = None,
) -> VerificationResult:
    # 1. Structural length check
    if not isinstance(raw_bundle, bytes) or len(raw_bundle) != BUNDLE_SIZE:
        return VerificationResult(False, "INVALID_LENGTH")

    bundle = unpack_bundle(raw_bundle)
    cert_body = bundle.cert_bytes[:CERT_BODY_SIZE]

    # 2. Verify bank's signature on the certificate before trusting any cert fields
    if not verify_signature(bank_public_key, cert_body, bundle.cert.bank_sig):
        return VerificationResult(False, "INVALID_BANK_SIGNATURE")

    # 3. Verify payer's signature over payload + cert bytes
    device_pubkey = pubkey_from_bytes(bundle.cert.device_pubkey)
    signed_message = bundle.payload_bytes + bundle.cert_bytes
    if not verify_signature(device_pubkey, signed_message, bundle.payer_sig):
        return VerificationResult(False, "INVALID_PAYER_SIGNATURE")

    # 4. Revocation check (local CRL on merchant, live CRL on bank server)
    if revoked_cert_ids is not None and bundle.cert.cert_id in revoked_cert_ids:
        return VerificationResult(False, "CERT_REVOKED")

    # 5. Identity binding
    if bundle.payload.payer_id != bundle.cert.payer_id:
        return VerificationResult(False, "PAYER_MISMATCH")

    # 6. Amount & cap bounds
    if bundle.payload.amount_paise <= 0:
        return VerificationResult(False, "INVALID_AMOUNT")
    if bundle.payload.amount_paise > bundle.cert.cap_paise:
        return VerificationResult(False, "EXCEEDS_CAP")

    # 7. Certificate expiry & settlement grace window
    if bundle.payload.timestamp > bundle.cert.expiry_ts:
        return VerificationResult(False, "CERT_EXPIRED")
    if now_ts is not None and now_ts > bundle.cert.expiry_ts + grace_seconds:
        return VerificationResult(False, "CERT_EXPIRED")

    # 8. Merchant & request nonce binding
    if expected_merchant_id is not None and bundle.payload.merchant_id != expected_merchant_id:
        return VerificationResult(False, "MERCHANT_MISMATCH")
    if expected_nonce is not None and bundle.payload.nonce != expected_nonce:
        return VerificationResult(False, "NONCE_MISMATCH")

    return VerificationResult(True, "OK", bundle=bundle)
