from dataclasses import dataclass
from datetime import datetime, timezone
import struct

from core.crypto import RAW_PUBKEY_SIZE, SIGNATURE_SIZE

# Unsigned certificate body: device_pubkey(32) + payer_id(16) + cap_paise(8) + expiry_ts(8) + cert_id(16) = 80 bytes
CERT_BODY_FORMAT = ">32s16sQQ16s"
CERT_BODY_SIZE = struct.calcsize(CERT_BODY_FORMAT)  # 80
CERT_SIZE = CERT_BODY_SIZE + SIGNATURE_SIZE         # 144

# Token payload: payer_id(16) + merchant_id(16) + amount_paise(8) + counter(8) + nonce(16) + timestamp(8) = 72 bytes
TOKEN_PAYLOAD_FORMAT = ">16s16sQQ16sQ"
TOKEN_PAYLOAD_SIZE = struct.calcsize(TOKEN_PAYLOAD_FORMAT)  # 72

# Full QR bundle: payload(72) + cert(144) + payer_sig(64) = 280 bytes (376 Base64url chars)
BUNDLE_SIZE = TOKEN_PAYLOAD_SIZE + CERT_SIZE + SIGNATURE_SIZE  # 280

ID_SIZE = 16
NONCE_SIZE = 16


def utc_now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def _require_bytes(value: bytes, expected_len: int, field_name: str) -> None:
    if not isinstance(value, bytes) or len(value) != expected_len:
        raise ValueError(f"{field_name} must be exactly {expected_len} bytes")


@dataclass(frozen=True)
class DeviceCertificate:
    device_pubkey: bytes  # 32B raw Ed25519 public key
    payer_id: bytes       # 16B UUID bytes
    cap_paise: int
    expiry_ts: int        # UTC Unix seconds
    cert_id: bytes        # 16B UUID bytes
    bank_sig: bytes       # 64B Ed25519 signature over the 80B body


@dataclass(frozen=True)
class TokenPayload:
    payer_id: bytes       # 16B UUID bytes
    merchant_id: bytes    # 16B UUID bytes
    amount_paise: int
    counter: int
    nonce: bytes          # 16B random merchant challenge
    timestamp: int        # UTC Unix seconds


@dataclass(frozen=True)
class TokenBundle:
    payload_bytes: bytes
    payload: TokenPayload
    cert_bytes: bytes
    cert: DeviceCertificate
    payer_sig: bytes


def encode_cert_body(
    device_pubkey: bytes,
    payer_id: bytes,
    cap_paise: int,
    expiry_ts: int,
    cert_id: bytes,
) -> bytes:
    _require_bytes(device_pubkey, RAW_PUBKEY_SIZE, "device_pubkey")
    _require_bytes(payer_id, ID_SIZE, "payer_id")
    _require_bytes(cert_id, ID_SIZE, "cert_id")
    if cap_paise <= 0:
        raise ValueError("cap_paise must be positive")
    return struct.pack(
        CERT_BODY_FORMAT, device_pubkey, payer_id, cap_paise, expiry_ts, cert_id
    )


def decode_cert(raw_cert: bytes) -> DeviceCertificate:
    _require_bytes(raw_cert, CERT_SIZE, "raw_cert")
    body = raw_cert[:CERT_BODY_SIZE]
    bank_sig = raw_cert[CERT_BODY_SIZE:]
    device_pubkey, payer_id, cap_paise, expiry_ts, cert_id = struct.unpack(
        CERT_BODY_FORMAT, body
    )
    return DeviceCertificate(
        device_pubkey=device_pubkey,
        payer_id=payer_id,
        cap_paise=cap_paise,
        expiry_ts=expiry_ts,
        cert_id=cert_id,
        bank_sig=bank_sig,
    )


def encode_token_payload(payload: TokenPayload) -> bytes:
    _require_bytes(payload.payer_id, ID_SIZE, "payer_id")
    _require_bytes(payload.merchant_id, ID_SIZE, "merchant_id")
    _require_bytes(payload.nonce, NONCE_SIZE, "nonce")
    return struct.pack(
        TOKEN_PAYLOAD_FORMAT,
        payload.payer_id,
        payload.merchant_id,
        payload.amount_paise,
        payload.counter,
        payload.nonce,
        payload.timestamp,
    )


def decode_token_payload(raw_payload: bytes) -> TokenPayload:
    _require_bytes(raw_payload, TOKEN_PAYLOAD_SIZE, "raw_payload")
    payer_id, merchant_id, amount_paise, counter, nonce, timestamp = struct.unpack(
        TOKEN_PAYLOAD_FORMAT, raw_payload
    )
    return TokenPayload(
        payer_id=payer_id,
        merchant_id=merchant_id,
        amount_paise=amount_paise,
        counter=counter,
        nonce=nonce,
        timestamp=timestamp,
    )


def pack_bundle(payload_bytes: bytes, cert_bytes: bytes, payer_sig: bytes) -> bytes:
    _require_bytes(payload_bytes, TOKEN_PAYLOAD_SIZE, "payload_bytes")
    _require_bytes(cert_bytes, CERT_SIZE, "cert_bytes")
    _require_bytes(payer_sig, SIGNATURE_SIZE, "payer_sig")
    return payload_bytes + cert_bytes + payer_sig


def unpack_bundle(raw_bundle: bytes) -> TokenBundle:
    _require_bytes(raw_bundle, BUNDLE_SIZE, "raw_bundle")
    split_cert = TOKEN_PAYLOAD_SIZE
    split_sig = TOKEN_PAYLOAD_SIZE + CERT_SIZE

    payload_bytes = raw_bundle[:split_cert]
    cert_bytes = raw_bundle[split_cert:split_sig]
    payer_sig = raw_bundle[split_sig:]

    return TokenBundle(
        payload_bytes=payload_bytes,
        payload=decode_token_payload(payload_bytes),
        cert_bytes=cert_bytes,
        cert=decode_cert(cert_bytes),
        payer_sig=payer_sig,
    )
