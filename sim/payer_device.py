import json
import os
from pathlib import Path
import tempfile
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.crypto import (
    b64url_decode,
    b64url_encode,
    generate_keypair,
    pubkey_to_bytes,
)
from core.protocol import NONCE_SIZE, decode_cert, utc_now_ts
from core.verify import create_token_bundle


def _post_json(
    url: str,
    body: dict[str, Any],
    bearer_token: str | None = None,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if bearer_token is not None:
        headers["Authorization"] = f"Bearer {bearer_token}"

    req = urllib_request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} failed ({exc.code}): {detail}") from exc


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON via temp file + os.replace so a crash never leaves a half-written counter."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class PayerDevice:
    """Simulated payer phone persisting keypair, certificate, counter, and local escrow."""

    def __init__(
        self,
        state_path: str | Path,
        server_url: str = "http://localhost:8000",
    ) -> None:
        self.state_path = Path(state_path)
        self.server_url = server_url.rstrip("/")
        self.state: dict[str, Any] = self._load_state()

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {}
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _save_state(self) -> None:
        _atomic_write_json(self.state_path, self.state)

    def _private_key(self) -> Ed25519PrivateKey:
        raw = b64url_decode(self.state["private_key_b64"])
        return Ed25519PrivateKey.from_private_bytes(raw)

    @property
    def is_loaded(self) -> bool:
        return "private_key_b64" in self.state and "cert_b64" in self.state

    @property
    def counter(self) -> int:
        return int(self.state.get("counter", 0))

    @property
    def local_escrow_remaining(self) -> int:
        return int(self.state.get("local_escrow_remaining", 0))

    def load_wallet(
        self,
        access_token: str,
        amount_paise: int,
        validity_days: int = 7,
    ) -> dict[str, Any]:
        """Online setup: generate keypair, lock escrow via bank API, and persist cert."""
        priv_key, pub_key = generate_keypair()
        priv_raw = priv_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        device_pubkey_b64 = b64url_encode(pubkey_to_bytes(pub_key))

        resp = _post_json(
            f"{self.server_url}/v1/wallet/load",
            body={
                "amount_paise": amount_paise,
                "device_pubkey_b64": device_pubkey_b64,
                "validity_days": validity_days,
            },
            bearer_token=access_token,
        )

        # Decode once to validate wire format and read the certified cap_paise.
        cert_bytes = b64url_decode(resp["cert_b64"])
        cert = decode_cert(cert_bytes)

        self.state = {
            "private_key_b64": b64url_encode(priv_raw),
            "cert_b64": resp["cert_b64"],
            "cert_id": resp["cert_id"],
            "expires_at": resp["expires_at"],
            "grace_until": resp["grace_until"],
            "counter": 0,
            "local_escrow_remaining": cert.cap_paise,
        }
        self._save_state()
        return resp

    def pay_offline(self, request_qr: str, now_ts: int | None = None) -> str:
        """Offline payment: parse merchant QR, advance counter, sign 280B bundle, return b64url."""
        if not self.is_loaded:
            raise RuntimeError("Wallet is not loaded; call load_wallet() first")

        req = json.loads(request_qr)
        merchant_id = UUID(req["merchant_id"]).bytes
        amount_paise = int(req["amount_paise"])
        nonce = b64url_decode(req["nonce_b64"])
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"nonce must be {NONCE_SIZE} bytes")
        if amount_paise <= 0:
            raise ValueError("amount_paise must be positive")

        ts = now_ts if now_ts is not None else utc_now_ts()
        cert_bytes = b64url_decode(self.state["cert_b64"])
        cert = decode_cert(cert_bytes)
        if ts > cert.expiry_ts:
            raise ValueError("Device certificate has expired")
        if self.local_escrow_remaining < amount_paise:
            raise ValueError("Insufficient local escrow balance")

        next_counter = self.counter + 1
        bundle = create_token_bundle(
            payer_private_key=self._private_key(),
            cert_bytes=cert_bytes,
            merchant_id=merchant_id,
            amount_paise=amount_paise,
            counter=next_counter,
            nonce=nonce,
            timestamp=ts,
        )

        # Persist counter and remaining escrow BEFORE returning the QR payload.
        self.state["counter"] = next_counter
        self.state["local_escrow_remaining"] = self.local_escrow_remaining - amount_paise
        self._save_state()

        return b64url_encode(bundle)
