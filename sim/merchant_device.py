import json
import os
from pathlib import Path
import tempfile
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.crypto import b64url_decode, b64url_encode, pubkey_from_bytes
from core.protocol import NONCE_SIZE, utc_now_ts
from core.verify import VerificationResult, verify_token_bundle


def _get_json(url: str) -> dict[str, Any]:
    req = urllib_request.Request(url, method="GET")
    try:
        with urllib_request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GET {url} failed ({exc.code}): {detail}") from exc


def _atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON via temp file + os.replace so a crash never corrupts the token queue."""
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


class MerchantDevice:
    """Simulated merchant phone with pinned bank public key and local unsettled token queue."""

    def __init__(
        self,
        merchant_id: str | UUID,
        state_path: str | Path,
        queue_path: str | Path | None = None,
        server_url: str = "http://localhost:8000",
    ) -> None:
        self.merchant_uuid = (
            merchant_id if isinstance(merchant_id, UUID) else UUID(merchant_id)
        )
        self.merchant_id = self.merchant_uuid.bytes
        self.state_path = Path(state_path)
        self.queue_path = (
            Path(queue_path)
            if queue_path is not None
            else self.state_path.parent / "unsettled_tokens.json"
        )
        self.server_url = server_url.rstrip("/")
        self.state: dict[str, Any] = self._load_json(self.state_path, default={})
        self.last_verification: VerificationResult | None = None

    @staticmethod
    def _load_json(path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        return json.loads(path.read_text(encoding="utf-8"))

    def _save_state(self) -> None:
        _atomic_write_json(self.state_path, self.state)

    def _bank_pubkey(self) -> Ed25519PublicKey:
        if "bank_pubkey_b64" not in self.state:
            raise RuntimeError("Bank public key not pinned; call setup() first")
        return pubkey_from_bytes(b64url_decode(self.state["bank_pubkey_b64"]))

    def _revoked_cert_ids(self) -> set[bytes]:
        return {UUID(cid).bytes for cid in self.state.get("revoked_cert_ids", [])}

    @property
    def unsettled_tokens(self) -> list[str]:
        return self._load_json(self.queue_path, default=[])

    def setup(self) -> str:
        """Online setup: fetch and pin the bank's 32-byte Ed25519 public key locally."""
        resp = _get_json(f"{self.server_url}/v1/bank/pubkey")
        pubkey_b64 = resp["pubkey_b64"]
        # Validate length/encoding before pinning.
        pubkey_from_bytes(b64url_decode(pubkey_b64))
        self.state["merchant_id"] = str(self.merchant_uuid)
        self.state["bank_pubkey_b64"] = pubkey_b64
        self.state.setdefault("revoked_cert_ids", [])
        self._save_state()
        return pubkey_b64

    def create_request(self, amount_paise: int) -> str:
        """Offline request: generate a fresh 16-byte nonce and return compact QR JSON."""
        if amount_paise <= 0:
            raise ValueError("amount_paise must be positive")
        nonce = os.urandom(NONCE_SIZE)
        payload = {
            "merchant_id": str(self.merchant_uuid),
            "amount_paise": amount_paise,
            "nonce_b64": b64url_encode(nonce),
        }
        return json.dumps(payload, separators=(",", ":"))

    def receive_payment(
        self,
        token_b64: str,
        expected_nonce: bytes,
        now_ts: int | None = None,
    ) -> bool:
        """Offline verify: check signatures, merchant/nonce binding, expiry, and CRL; queue if valid."""
        bank_pub = self._bank_pubkey()
        try:
            raw_bundle = b64url_decode(token_b64)
        except (ValueError, UnicodeEncodeError):
            self.last_verification = VerificationResult(False, "INVALID_BASE64")
            return False

        ts = now_ts if now_ts is not None else utc_now_ts()
        result = verify_token_bundle(
            raw_bundle=raw_bundle,
            bank_public_key=bank_pub,
            now_ts=ts,
            expected_merchant_id=self.merchant_id,
            expected_nonce=expected_nonce,
            revoked_cert_ids=self._revoked_cert_ids(),
        )
        self.last_verification = result
        if not result.valid:
            return False

        queue = self.unsettled_tokens
        queue.append(token_b64)
        _atomic_write_json(self.queue_path, queue)
        return True
