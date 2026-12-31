CREATE TABLE certificates (
    cert_id          UUID PRIMARY KEY,
    payer_id         UUID NOT NULL REFERENCES accounts(account_id),
    device_pubkey    BYTEA NOT NULL,           -- 32-byte raw Ed25519 public key
    cap_paise        BIGINT NOT NULL CHECK (cap_paise > 0),
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    grace_until      TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL DEFAULT 'ACTIVE'
                     CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED_REFUNDED')),
    revoked_at       TIMESTAMPTZ
);

CREATE INDEX idx_certs_payer ON certificates (payer_id, status);
