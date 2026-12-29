CREATE TABLE accounts (
    account_id       UUID PRIMARY KEY,
    phone_number     TEXT UNIQUE NOT NULL,
    vpa_mock         TEXT UNIQUE NOT NULL,
    role             TEXT NOT NULL CHECK (role IN ('PAYER', 'MERCHANT')),
    pin_hash         TEXT NOT NULL,
    available_paise  BIGINT NOT NULL DEFAULT 0 CHECK (available_paise >= 0),
    escrow_paise     BIGINT NOT NULL DEFAULT 0 CHECK (escrow_paise >= 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ledger_entries (
    entry_id         BIGSERIAL PRIMARY KEY,
    transfer_id      UUID NOT NULL,          -- groups the debit + credit pair
    account_id       UUID NOT NULL REFERENCES accounts(account_id),
    delta_paise      BIGINT NOT NULL CHECK (delta_paise <> 0),
    bucket           TEXT NOT NULL CHECK (bucket IN ('AVAILABLE', 'ESCROW')),
    entry_type       TEXT NOT NULL CHECK (entry_type IN ('SEED', 'ONLINE_TRANSFER', 'ESCROW_LOCK', 'OFFLINE_SETTLE')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ledger_account_time ON ledger_entries (account_id, created_at DESC);
