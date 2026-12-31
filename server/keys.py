import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dotenv import load_dotenv

from core.crypto import b64url_decode, b64url_encode, pubkey_to_bytes

load_dotenv()


def load_bank_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Load the bank's 32-byte Ed25519 private key (Base64url) from BANK_PRIVATE_KEY."""
    raw_b64 = os.environ.get("BANK_PRIVATE_KEY", "").strip()
    if not raw_b64:
        raise RuntimeError(
            "BANK_PRIVATE_KEY is not set in .env (expected Base64url-encoded 32-byte Ed25519 key)"
        )
    raw_bytes = b64url_decode(raw_b64)
    if len(raw_bytes) != 32:
        raise RuntimeError(
            f"BANK_PRIVATE_KEY must decode to 32 bytes, got {len(raw_bytes)}"
        )
    private_key = Ed25519PrivateKey.from_private_bytes(raw_bytes)
    return private_key, private_key.public_key()


def get_bank_pubkey_b64(public_key: Ed25519PublicKey) -> str:
    return b64url_encode(pubkey_to_bytes(public_key))
