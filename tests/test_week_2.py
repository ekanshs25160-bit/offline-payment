import json
import os
import socket
import struct
import threading
import time
from urllib import request as urllib_request
from uuid import UUID

import psycopg
import pytest
import uvicorn

from core.crypto import b64url_decode, b64url_encode
from server.db import DATABASE_URL
from server.main import app
from sim.merchant_device import MerchantDevice
from sim.payer_device import PayerDevice


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _post_json(url: str, body: dict) -> dict:
    req = urllib_request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib_request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


@pytest.fixture(scope="module")
def live_server_url():
    """Spin up the real FastAPI app on an ephemeral localhost port for urllib-based device clients."""
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with urllib_request.urlopen(f"{url}/v1/bank/pubkey", timeout=1):
                break
        except Exception:
            time.sleep(0.05)
    else:
        server.should_exit = True
        raise RuntimeError("Timed out waiting for ephemeral uvicorn server")

    yield url

    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture
def week2_env(live_server_url, tmp_path):
    """Register a fresh payer and merchant in Postgres, load ₹2,000 escrow, and clean up after."""
    suffix = str(int(time.time() * 1000))[-8:]
    payer_phone = f"+9199{suffix}"
    merchant_phone = f"+9188{suffix}"

    payer_reg = _post_json(
        f"{live_server_url}/v1/auth/register",
        {
            "phone_number": payer_phone,
            "role": "PAYER",
            "pin": "1234",
            "initial_balance_paise": 500_000,
        },
    )
    merchant_reg = _post_json(
        f"{live_server_url}/v1/auth/register",
        {
            "phone_number": merchant_phone,
            "role": "MERCHANT",
            "pin": "5678",
            "initial_balance_paise": 0,
        },
    )

    payer_id = UUID(payer_reg["account_id"])
    merchant_id = UUID(merchant_reg["account_id"])

    payer_dev = PayerDevice(tmp_path / "payer.json", server_url=live_server_url)
    load_resp = payer_dev.load_wallet(
        access_token=payer_reg["access_token"],
        amount_paise=200_000,
        validity_days=7,
    )

    merchant_dev = MerchantDevice(
        merchant_id=merchant_id,
        state_path=tmp_path / "merchant.json",
        queue_path=tmp_path / "unsettled_tokens.json",
        server_url=live_server_url,
    )
    merchant_dev.setup()

    yield {
        "payer_id": payer_id,
        "merchant_id": merchant_id,
        "payer_dev": payer_dev,
        "merchant_dev": merchant_dev,
        "load_resp": load_resp,
        "tmp_path": tmp_path,
        "server_url": live_server_url,
    }

    with psycopg.connect(DATABASE_URL) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM certificates WHERE payer_id = %s",
                    (payer_id,),
                )
                cur.execute(
                    "DELETE FROM ledger_entries WHERE account_id = ANY(%s)",
                    ([payer_id, merchant_id],),
                )
                cur.execute(
                    "DELETE FROM accounts WHERE account_id = ANY(%s)",
                    ([payer_id, merchant_id],),
                )


def test_register_load_escrow_and_db_state(week2_env):
    payer_id = week2_env["payer_id"]
    with psycopg.connect(DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT available_paise, escrow_paise FROM accounts WHERE account_id = %s",
                (payer_id,),
            )
            available_paise, escrow_paise = cur.fetchone()
            assert available_paise == 300_000
            assert escrow_paise == 200_000

            cur.execute(
                "SELECT cap_paise, status FROM certificates WHERE payer_id = %s",
                (payer_id,),
            )
            certs = cur.fetchall()
            assert len(certs) == 1
            assert certs[0] == (200_000, "ACTIVE")

            cur.execute(
                """
                SELECT bucket, delta_paise
                FROM ledger_entries
                WHERE account_id = %s AND entry_type = 'ESCROW_LOCK'
                """,
                (payer_id,),
            )
            lock_rows = dict(cur.fetchall())
            assert lock_rows == {"AVAILABLE": -200_000, "ESCROW": 200_000}


def test_offline_payment_end_to_end(week2_env):
    payer = week2_env["payer_dev"]
    merchant = week2_env["merchant_dev"]
    # Point devices at an unreachable URL to prove zero server calls happen offline.
    payer.server_url = "http://127.0.0.1:1"
    merchant.server_url = "http://127.0.0.1:1"

    req_qr = merchant.create_request(50_000)
    expected_nonce = b64url_decode(json.loads(req_qr)["nonce_b64"])

    token_b64 = payer.pay_offline(req_qr)
    assert len(token_b64) == 376

    assert merchant.receive_payment(token_b64, expected_nonce=expected_nonce) is True
    assert merchant.last_verification is not None
    assert merchant.last_verification.reason == "OK"

    # Reload merchant from disk to confirm the unsettled queue persisted.
    reloaded = MerchantDevice(
        merchant_id=week2_env["merchant_id"],
        state_path=week2_env["tmp_path"] / "merchant.json",
        queue_path=week2_env["tmp_path"] / "unsettled_tokens.json",
    )
    assert reloaded.unsettled_tokens == [token_b64]


def test_counter_increments_and_local_escrow_enforced(week2_env):
    payer = week2_env["payer_dev"]
    merchant = week2_env["merchant_dev"]

    qr1 = merchant.create_request(50_000)
    payer.pay_offline(qr1)
    assert payer.counter == 1
    assert payer.local_escrow_remaining == 150_000

    qr2 = merchant.create_request(50_000)
    payer.pay_offline(qr2)
    assert payer.counter == 2
    assert payer.local_escrow_remaining == 100_000

    # Third payment exceeds remaining local escrow (100_000).
    qr3 = merchant.create_request(150_000)
    with pytest.raises(ValueError, match="Insufficient local escrow"):
        payer.pay_offline(qr3)

    assert payer.counter == 2
    assert payer.local_escrow_remaining == 100_000


def test_merchant_rejects_tampered_and_mismatched_nonce_offline(week2_env):
    payer = week2_env["payer_dev"]
    merchant = week2_env["merchant_dev"]
    merchant.server_url = "http://127.0.0.1:1"

    req_qr = merchant.create_request(50_000)
    expected_nonce = b64url_decode(json.loads(req_qr)["nonce_b64"])
    token_b64 = payer.pay_offline(req_qr)

    # Tamper amount_paise at bytes [32:40] in the 280B bundle.
    raw = b64url_decode(token_b64)
    tampered = raw[:32] + struct.pack(">Q", 190_000) + raw[40:]
    assert merchant.receive_payment(b64url_encode(tampered), expected_nonce=expected_nonce) is False
    assert merchant.last_verification.reason == "INVALID_PAYER_SIGNATURE"

    # Valid token submitted with a different expected nonce.
    assert merchant.receive_payment(token_b64, expected_nonce=os.urandom(16)) is False
    assert merchant.last_verification.reason == "NONCE_MISMATCH"

    assert merchant.unsettled_tokens == []
