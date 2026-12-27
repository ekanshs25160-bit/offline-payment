import base64
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RAW_PUBKEY_SIZE = 32
SIGNATURE_SIZE = 64


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def pubkey_to_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def pubkey_from_bytes(raw: bytes) -> Ed25519PublicKey:
    if not isinstance(raw, bytes) or len(raw) != RAW_PUBKEY_SIZE:
        raise ValueError(f"Ed25519 public key must be {RAW_PUBKEY_SIZE} bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    return private_key.sign(data)


def verify_signature(
    public_key: Ed25519PublicKey, data: bytes, signature: bytes
) -> bool:
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_SIZE:
        return False
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def token_hash(raw_bundle: bytes) -> bytes:
    """SHA-256 fingerprint used as the idempotency primary key in PostgreSQL."""
    return hashlib.sha256(raw_bundle).digest()


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    # validate=True rejects whitespace and non-Base64url characters instead of skipping them.
    return base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
