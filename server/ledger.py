from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from core.crypto import RAW_PUBKEY_SIZE
from core.verify import issue_certificate


class LedgerError(Exception):
    pass


class InvalidTransferError(LedgerError):
    pass


class AccountNotFoundError(LedgerError):
    pass


class InsufficientFundsError(LedgerError):
    pass


def seed_account(
    conn: psycopg.Connection,
    account_id: UUID,
    amount_paise: int,
) -> tuple[UUID, int]:
    """Credit starting funds into available_paise and record a SEED ledger entry."""
    if amount_paise <= 0:
        raise InvalidTransferError("amount_paise must be positive")

    transfer_id = uuid4()
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE accounts
                SET available_paise = available_paise + %s
                WHERE account_id = %s
                RETURNING available_paise
                """,
                (amount_paise, account_id),
            )
            row = cur.fetchone()
            if row is None:
                raise AccountNotFoundError(f"Account not found: {account_id}")
            new_balance = row[0]

            cur.execute(
                """
                INSERT INTO ledger_entries
                    (transfer_id, account_id, delta_paise, bucket, entry_type)
                VALUES (%s, %s, %s, 'AVAILABLE', 'SEED')
                """,
                (transfer_id, account_id, amount_paise),
            )

    return transfer_id, new_balance


def online_transfer(
    conn: psycopg.Connection,
    sender_id: UUID,
    recipient_id: UUID,
    amount_paise: int,
) -> tuple[UUID, int]:
    """Atomically move funds between two accounts with deadlock-safe row locking."""
    if amount_paise <= 0:
        raise InvalidTransferError("amount_paise must be positive")
    if sender_id == recipient_id:
        raise InvalidTransferError("sender_id and recipient_id must differ")

    transfer_id = uuid4()
    with conn.transaction():
        with conn.cursor() as cur:
            # Lock both rows in sorted UUID order to prevent A->B / B->A deadlocks.
            cur.execute(
                """
                SELECT account_id
                FROM accounts
                WHERE account_id = ANY(%s)
                ORDER BY account_id
                FOR UPDATE
                """,
                ([sender_id, recipient_id],),
            )
            locked_ids = {row[0] for row in cur.fetchall()}
            if sender_id not in locked_ids:
                raise AccountNotFoundError(f"Sender not found: {sender_id}")
            if recipient_id not in locked_ids:
                raise AccountNotFoundError(f"Recipient not found: {recipient_id}")

            cur.execute(
                """
                UPDATE accounts
                SET available_paise = available_paise - %s
                WHERE account_id = %s AND available_paise >= %s
                RETURNING available_paise
                """,
                (amount_paise, sender_id, amount_paise),
            )
            debit_row = cur.fetchone()
            if debit_row is None:
                raise InsufficientFundsError(f"Insufficient balance for {sender_id}")
            new_sender_balance = debit_row[0]

            cur.execute(
                """
                UPDATE accounts
                SET available_paise = available_paise + %s
                WHERE account_id = %s
                """,
                (amount_paise, recipient_id),
            )

            cur.execute(
                """
                INSERT INTO ledger_entries
                    (transfer_id, account_id, delta_paise, bucket, entry_type)
                VALUES
                    (%s, %s, %s, 'AVAILABLE', 'ONLINE_TRANSFER'),
                    (%s, %s, %s, 'AVAILABLE', 'ONLINE_TRANSFER')
                """,
                (
                    transfer_id,
                    sender_id,
                    -amount_paise,
                    transfer_id,
                    recipient_id,
                    amount_paise,
                ),
            )

    return transfer_id, new_sender_balance


def lock_escrow_and_issue_cert(
    conn: psycopg.Connection,
    bank_private_key: Ed25519PrivateKey,
    payer_id: UUID,
    amount_paise: int,
    device_pubkey: bytes,
    validity_days: int,
    grace_hours: int = 24,
) -> tuple[UUID, bytes, datetime, datetime]:
    """Atomically lock escrow, write ESCROW_LOCK ledger pair, and issue a signed 144B cert."""
    if amount_paise <= 0:
        raise InvalidTransferError("amount_paise must be positive")
    if validity_days <= 0:
        raise InvalidTransferError("validity_days must be positive")
    if not isinstance(device_pubkey, bytes) or len(device_pubkey) != RAW_PUBKEY_SIZE:
        raise InvalidTransferError(f"device_pubkey must be {RAW_PUBKEY_SIZE} bytes")

    transfer_id = uuid4()
    cert_id = uuid4()
    # Whole-second UTC timestamps match the uint64 Unix seconds inside the binary certificate.
    issued_at = datetime.now(timezone.utc).replace(microsecond=0)
    expires_at = issued_at + timedelta(days=validity_days)
    grace_until = expires_at + timedelta(hours=grace_hours)

    with conn.transaction():
        with conn.cursor() as cur:
            # 1. Lock payer row and check existence
            cur.execute(
                """
                SELECT available_paise
                FROM accounts
                WHERE account_id = %s
                FOR UPDATE
                """,
                (payer_id,),
            )
            if cur.fetchone() is None:
                raise AccountNotFoundError(f"Account not found: {payer_id}")

            # 2. Move funds atomically from AVAILABLE -> ESCROW
            cur.execute(
                """
                UPDATE accounts
                SET available_paise = available_paise - %s,
                    escrow_paise = escrow_paise + %s
                WHERE account_id = %s AND available_paise >= %s
                """,
                (amount_paise, amount_paise, payer_id, amount_paise),
            )
            if cur.rowcount != 1:
                raise InsufficientFundsError(f"Insufficient balance for {payer_id}")

            # 3. Record balanced ESCROW_LOCK ledger pair
            cur.execute(
                """
                INSERT INTO ledger_entries
                    (transfer_id, account_id, delta_paise, bucket, entry_type)
                VALUES
                    (%s, %s, %s, 'AVAILABLE', 'ESCROW_LOCK'),
                    (%s, %s, %s, 'ESCROW', 'ESCROW_LOCK')
                """,
                (
                    transfer_id,
                    payer_id,
                    -amount_paise,
                    transfer_id,
                    payer_id,
                    amount_paise,
                ),
            )

            # 4. Sign the 144-byte binary certificate
            cert_bytes = issue_certificate(
                bank_private_key=bank_private_key,
                device_pubkey=device_pubkey,
                payer_id=payer_id.bytes,
                cap_paise=amount_paise,
                expiry_ts=int(expires_at.timestamp()),
                cert_id=cert_id.bytes,
            )

            # 5. Persist certificate metadata
            cur.execute(
                """
                INSERT INTO certificates
                    (cert_id, payer_id, device_pubkey, cap_paise, issued_at, expires_at, grace_until)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    cert_id,
                    payer_id,
                    device_pubkey,
                    amount_paise,
                    issued_at,
                    expires_at,
                    grace_until,
                ),
            )

    return cert_id, cert_bytes, expires_at, grace_until
