from uuid import UUID, uuid4
import psycopg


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