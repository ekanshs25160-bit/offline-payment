# Architecture & System Design
## Project: OfflinePay — Offline-First Payment Protocol

---

## 1. Online UPI vs. OfflinePay

In standard online UPI, every transaction passes synchronously through the payer's PSP server, the NPCI switch, and both banks for real-time mPIN and balance verification.

**OfflinePay removes the live switch from the payment path.** Live ledger checks are replaced by:
1. Pre-funded **escrow** locked while online.
2. A **bank-signed device certificate** binding a payer's Ed25519 public key to a spending cap and expiry.
3. **Local cryptographic verification** by the merchant using the bank's baked-in public key.
4. **Deferred, idempotent settlement** enforced by PostgreSQL constraints.

---

## 2. High-Level Architecture

```text
PHASE 1: ONLINE SETUP (Internet Required)
  [Payer Device] --(1. Auth + PubKey + Escrow Amt)--> [Bank Server (FastAPI)]
                                                        |-- Locks escrow in PostgreSQL
                                                        '-- Returns signed Device Certificate

PHASE 2: OFFLINE PAYMENT (Zero Internet — 0 Server RPS)
  [Merchant Device] --(2. Request QR: merchant_id, amount, nonce)--> [Payer Device]
  [Payer Device]    --(3. Response QR: 280B Signed Token + Cert)---> [Merchant Device]
  [Merchant Device]  --> Verifies offline (Bank PubKey + Local CRL)
                     --> Saves to Local Unsettled Queue

PHASE 3: ONLINE SETTLEMENT (Internet Restored)
  [Merchant Device] --(4. POST /v1/settle [batch])--> [Bank Server (FastAPI)]
                                                        |-- Imports Shared Crypto Core
                                                        |-- Stateless Signature Verification
                                                        |-- ACID DB Txn (PostgreSQL)
                                                        '-- Returns Receipt + Delta CRL
```

### Core Components
* **Shared Crypto Core (`core/`):** Pure Python package (`cryptography` + `struct`). Handles fixed-width binary serialization, Ed25519 signing/verification, and SHA-256 token hashing. Imported by both devices and the server so verification logic never drifts.
* **Bank Server (`server/`):** Stateless FastAPI service. Re-verifies every signature before opening a database transaction and delegates all double-spend protection to PostgreSQL.
* **PostgreSQL Ledger:** Single source of truth storing accounts (available + escrow buckets), certificates, settled tokens, and immutable double-entry ledger records.
* **Simulated Devices (`sim/`):** `PayerDevice` and `MerchantDevice` Python classes representing the two phones, keeping local state (private key, counter, certificate, unsettled queue, cached CRL).

---

## 3. Binary Protocol Layout (Why Not JSON?)
JSON field ordering, whitespace, and unicode escaping can break cryptographic signatures across languages and libraries. All signed payloads use **fixed-width, big-endian binary packing (`struct.pack(">...")`)**.

### Device Certificate (`144 bytes` raw)
| Field | Type / Size | Description |
| :--- | :--- | :--- |
| `device_pubkey` | `32 bytes` | Payer's Ed25519 public key |
| `payer_id` | `16 bytes` | UUID bytes of payer account |
| `cap_paise` | `uint64 (8B)` | Locked escrow cap for this certificate |
| `expiry_ts` | `uint64 (8B)` | Unix timestamp when spending stops |
| `cert_id` | `16 bytes` | UUID bytes of the certificate |
| `bank_sig` | `64 bytes` | Bank's Ed25519 signature over the first 80 bytes |

### Payment Token (`280 bytes` raw → `376 Base64 chars`)
| Field | Type / Size | Description |
| :--- | :--- | :--- |
| `payer_id` | `16 bytes` | UUID bytes of payer |
| `merchant_id` | `16 bytes` | UUID bytes of merchant |
| `amount_paise` | `uint64 (8B)` | Transaction amount in paise |
| `counter` | `uint64 (8B)` | Payer's monotonic transaction counter |
| `nonce` | `16 bytes` | Fresh random nonce from merchant's request QR |
| `timestamp` | `uint64 (8B)` | Unix timestamp when token was signed |
| `payer_sig` | `64 bytes` | Payer's Ed25519 signature over the 72-byte payload |
| `certificate` | `144 bytes` | Full bank-signed Device Certificate |

---

## 4. Database Schema (PostgreSQL)

Double-spend prevention and idempotency are enforced by **database constraints**, not application `if` checks.

```sql
CREATE TABLE accounts (
    account_id       UUID PRIMARY KEY,
    phone_number     TEXT UNIQUE NOT NULL,
    vpa_mock         TEXT UNIQUE NOT NULL,
    role             TEXT CHECK (role IN ('PAYER', 'MERCHANT')),
    pin_hash         TEXT NOT NULL,
    available_paise  BIGINT NOT NULL CHECK (available_paise >= 0),
    escrow_paise     BIGINT NOT NULL CHECK (escrow_paise >= 0),
    created_at       TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE certificates (
    cert_id          UUID PRIMARY KEY,
    payer_id         UUID NOT NULL REFERENCES accounts(account_id),
    device_pubkey    BYTEA NOT NULL,
    cap_paise        BIGINT NOT NULL CHECK (cap_paise > 0),
    issued_at        TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    grace_until      TIMESTAMPTZ NOT NULL,
    status           TEXT CHECK (status IN ('ACTIVE','REVOKED','EXPIRED_REFUNDED')),
    revoked_at       TIMESTAMPTZ
);

CREATE TABLE settled_tokens (
    token_hash       BYTEA PRIMARY KEY,        -- SHA-256 of raw 280B token (idempotency)
    cert_id          UUID NOT NULL REFERENCES certificates(cert_id),
    payer_id         UUID NOT NULL REFERENCES accounts(account_id),
    merchant_id      UUID NOT NULL REFERENCES accounts(account_id),
    counter          BIGINT NOT NULL,
    nonce            BYTEA NOT NULL,
    amount_paise     BIGINT NOT NULL CHECK (amount_paise > 0),
    token_ts         TIMESTAMPTZ NOT NULL,
    status           TEXT CHECK (status IN ('SETTLED','REJECTED_SHORTFALL','FRAUD_FLAGGED')),
    settled_at       TIMESTAMPTZ DEFAULT now(),
    UNIQUE (cert_id, counter),                 -- Blocks counter-reset double spending
    UNIQUE (nonce)                             -- Blocks cross-merchant replay attacks
);

CREATE TABLE ledger_entries (
    entry_id         BIGSERIAL PRIMARY KEY,
    token_hash       BYTEA REFERENCES settled_tokens(token_hash),
    account_id       UUID NOT NULL REFERENCES accounts(account_id),
    delta_paise      BIGINT NOT NULL,
    bucket           TEXT CHECK (bucket IN ('AVAILABLE','ESCROW')),
    created_at       TIMESTAMPTZ DEFAULT now()
);
```

### Atomic Settlement Flow (`POST /v1/settle`)
For each token in the uploaded batch:
1. **Stateless check:** Decode bytes, verify bank signature on certificate, verify payer signature on token, verify `token_ts <= expires_at` and `now() <= grace_until`.
2. **Idempotency check:** Check/insert `token_hash` inside a DB savepoint. If the exact same `token_hash` already exists, return `DUPLICATE_OK` with the original receipt.
3. **Uniqueness guard:** If `(cert_id, counter)` or `nonce` collides with a *different* `token_hash`, reject as `FRAUD_FLAGGED`.
4. **Atomic escrow debit:**
   ```sql
   UPDATE accounts
   SET escrow_paise = escrow_paise - :amount
   WHERE account_id = :payer_id AND escrow_paise >= :amount;
   ```
   If `0` rows are updated, reject as `ESCROW_EXHAUSTED`.
5. **Credit merchant & record ledger:** Add `amount` to merchant `available_paise` and insert balanced rows in `ledger_entries`.

---

## 5. Trust Boundaries & Threat Model

| Attack Vector | Description | Mitigation | Status |
| :--- | :--- | :--- | :--- |
| **Replay Attack** | Reusing a valid captured token at another shop or submitting it twice | Unique `nonce` (cross-merchant) + unique `token_hash` (idempotent settlement) | **Mitigated** |
| **Tampered Amount** | Altering `amount_paise` after payer signs | Ed25519 signature over exact 72-byte payload fails verification | **Mitigated** |
| **Forged Token** | Creating a token without the payer's private key | Ed25519 signature verification against certified `device_pubkey` fails | **Mitigated** |
| **Expired Certificate** | Spending with an old certificate | `token_ts <= expires_at` checked offline and re-verified on server | **Mitigated** |
| **Concurrent Race** | Two merchants settling from the same payer simultaneously | PostgreSQL row-level locking via atomic `UPDATE ... WHERE escrow_paise >= amount` | **Mitigated** |
| **Counter Reset (Offline)** | Rooted device rolls back counter and spends cap at multiple shops | Bounded by pre-loaded escrow cap; DB flags duplicate `(cert_id, counter)` on sync | **Partially Mitigated** (Full fix requires Secure Element) |
| **Stolen Device (Before Sync)** | Attacker spends offline before merchants download CRL | Short certificate expiry window + delta CRL sync | **Accepted Residual Risk** |
| **Merchant Phone Destroyed** | Unsettled tokens lost before upload | Treated like physical cash; payer escrow refunds after `grace_until` | **Accepted Residual Risk** |

---

## 6. Capacity & Scalability Notes (Interview Reference)
Assuming **500M transactions/day** as a design benchmark:
* **Offline payment path:** `0 RPS` hits the backend server. Verification is distributed across edge devices.
* **Raw storage:** `500M × ~1 KB/row ≈ 500 GB/day` (`~15 TB/month`).
* **Average settlement load:** `~5,787 tokens/sec` (`~579 HTTP req/s` at 10 tokens/batch).
* **Post-outage reconnect spikes:** Expect ~10× average burst (`~58,000 tokens/sec`), which at production scale would be buffered behind **Apache Kafka**, cached delta CRLs in **Redis**, and pooled PostgreSQL connections (**PgBouncer**).