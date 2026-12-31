from contextlib import asynccontextmanager
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, status
import psycopg
from pydantic import BaseModel, Field

from core.crypto import b64url_decode, b64url_encode
from server.auth import (
    create_access_token,
    get_current_account,
    hash_pin,
    verify_pin,
)
from server.db import get_conn, pool
from server.keys import get_bank_pubkey_b64, load_bank_keypair
from server.ledger import (
    AccountNotFoundError,
    InsufficientFundsError,
    InvalidTransferError,
    lock_escrow_and_issue_cert,
    online_transfer,
    seed_account,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="OfflinePay Bank Server", version="0.1.0", lifespan=lifespan)


# --- Pydantic Request / Response Models ---


class RegisterRequest(BaseModel):
    phone_number: str = Field(min_length=10, max_length=20)
    role: Literal["PAYER", "MERCHANT"]
    pin: str = Field(min_length=4, max_length=12)
    initial_balance_paise: int = Field(default=0, ge=0)


class RegisterResponse(BaseModel):
    account_id: UUID
    vpa_mock: str
    role: Literal["PAYER", "MERCHANT"]
    available_paise: int
    escrow_paise: int
    access_token: str


class LoginRequest(BaseModel):
    phone_number: str
    pin: str


class LoginResponse(BaseModel):
    account_id: UUID
    vpa_mock: str
    role: Literal["PAYER", "MERCHANT"]
    access_token: str


class LedgerEntryOut(BaseModel):
    transfer_id: UUID
    delta_paise: int
    bucket: str
    entry_type: str
    created_at: datetime


class AccountMeResponse(BaseModel):
    account_id: UUID
    vpa_mock: str
    role: Literal["PAYER", "MERCHANT"]
    available_paise: int
    escrow_paise: int
    recent_transactions: list[LedgerEntryOut]


class TransferRequest(BaseModel):
    recipient_id: UUID
    amount_paise: int = Field(gt=0)


class TransferResponse(BaseModel):
    transfer_id: UUID
    sender_id: UUID
    recipient_id: UUID
    amount_paise: int
    sender_available_paise: int


class BankPubKeyResponse(BaseModel):
    pubkey_b64: str


class WalletLoadRequest(BaseModel):
    amount_paise: int = Field(gt=0)
    device_pubkey_b64: str
    validity_days: int = Field(default=7, gt=0, le=30)


class WalletLoadResponse(BaseModel):
    cert_id: UUID
    cert_b64: str
    expires_at: datetime
    grace_until: datetime


# --- Helpers ---


def _make_vpa(phone_number: str) -> str:
    digits = "".join(ch for ch in phone_number if ch.isdigit())
    return f"{digits[-10:]}@offlinepay"


# --- Routes ---


@app.post(
    "/v1/auth/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    req: RegisterRequest,
    conn: psycopg.Connection = Depends(get_conn),
) -> RegisterResponse:
    account_id = uuid4()
    vpa_mock = _make_vpa(req.phone_number)
    pin_hash = hash_pin(req.pin)
    available_paise = 0

    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO accounts (account_id, phone_number, vpa_mock, role, pin_hash)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (account_id, req.phone_number, vpa_mock, req.role, pin_hash),
                )
            if req.initial_balance_paise > 0:
                _, available_paise = seed_account(
                    conn, account_id, req.initial_balance_paise
                )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Phone number or VPA already registered",
        )

    return RegisterResponse(
        account_id=account_id,
        vpa_mock=vpa_mock,
        role=req.role,
        available_paise=available_paise,
        escrow_paise=0,
        access_token=create_access_token(account_id),
    )


@app.post("/v1/auth/login", response_model=LoginResponse)
def login(
    req: LoginRequest,
    conn: psycopg.Connection = Depends(get_conn),
) -> LoginResponse:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, vpa_mock, role, pin_hash
            FROM accounts
            WHERE phone_number = %s
            """,
            (req.phone_number,),
        )
        row = cur.fetchone()

    if row is None or not verify_pin(req.pin, row[3]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid phone number or PIN",
        )

    account_id, vpa_mock, role, _ = row
    return LoginResponse(
        account_id=account_id,
        vpa_mock=vpa_mock,
        role=role,
        access_token=create_access_token(account_id),
    )


@app.get("/v1/accounts/me", response_model=AccountMeResponse)
def get_me(
    account_id: UUID = Depends(get_current_account),
    conn: psycopg.Connection = Depends(get_conn),
) -> AccountMeResponse:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT account_id, vpa_mock, role, available_paise, escrow_paise
            FROM accounts
            WHERE account_id = %s
            """,
            (account_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Account not found",
            )

        cur.execute(
            """
            SELECT transfer_id, delta_paise, bucket, entry_type, created_at
            FROM ledger_entries
            WHERE account_id = %s
            ORDER BY created_at DESC
            LIMIT 20
            """,
            (account_id,),
        )
        entries = [
            LedgerEntryOut(
                transfer_id=r[0],
                delta_paise=r[1],
                bucket=r[2],
                entry_type=r[3],
                created_at=r[4],
            )
            for r in cur.fetchall()
        ]

    return AccountMeResponse(
        account_id=row[0],
        vpa_mock=row[1],
        role=row[2],
        available_paise=row[3],
        escrow_paise=row[4],
        recent_transactions=entries,
    )


@app.post("/v1/transfers", response_model=TransferResponse)
def create_transfer(
    req: TransferRequest,
    sender_id: UUID = Depends(get_current_account),
    conn: psycopg.Connection = Depends(get_conn),
) -> TransferResponse:
    try:
        transfer_id, new_sender_balance = online_transfer(
            conn, sender_id, req.recipient_id, req.amount_paise
        )
    except InvalidTransferError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except AccountNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except InsufficientFundsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    return TransferResponse(
        transfer_id=transfer_id,
        sender_id=sender_id,
        recipient_id=req.recipient_id,
        amount_paise=req.amount_paise,
        sender_available_paise=new_sender_balance,
    )

@app.get("/v1/bank/pubkey", response_model=BankPubKeyResponse)
def get_bank_pubkey() -> BankPubKeyResponse:
    _, bank_pub = load_bank_keypair()
    return BankPubKeyResponse(pubkey_b64=get_bank_pubkey_b64(bank_pub))


@app.post(
    "/v1/wallet/load",
    response_model=WalletLoadResponse,
    status_code=status.HTTP_201_CREATED,
)
def load_wallet(
    req: WalletLoadRequest,
    payer_id: UUID = Depends(get_current_account),
    conn: psycopg.Connection = Depends(get_conn),
) -> WalletLoadResponse:
    try:
        device_pubkey = b64url_decode(req.device_pubkey_b64)
    except (ValueError, UnicodeEncodeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Base64url device_pubkey_b64",
        )

    bank_priv, _ = load_bank_keypair()
    try:
        cert_id, cert_bytes, expires_at, grace_until = lock_escrow_and_issue_cert(
            conn=conn,
            bank_private_key=bank_priv,
            payer_id=payer_id,
            amount_paise=req.amount_paise,
            device_pubkey=device_pubkey,
            validity_days=req.validity_days,
        )
    except InvalidTransferError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except AccountNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except InsufficientFundsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    return WalletLoadResponse(
        cert_id=cert_id,
        cert_b64=b64url_encode(cert_bytes),
        expires_at=expires_at,
        grace_until=grace_until,
    )