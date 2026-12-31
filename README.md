# OfflinePay — Offline-First Payment Protocol

An offline-first payment protocol with a simulated bank backend built in **Python**, **FastAPI**, and **PostgreSQL**. Two devices can complete and cryptographically verify a payment over QR codes (or raw bytes) with **zero internet connectivity**, then settle idempotently once back online.

> **Honest Framing:** This is *not* real UPI and does not connect to NPCI or any bank. It is an open-source protocol prototype designed to implement and stress-test the core systems engineering problems behind offline payments: **double-spending, cryptographic signatures, escrow accounting, and idempotent settlement.**

---

## Current Progress (as of 2026-12-29)

- [x] **Week 1 — Crypto & Binary Protocol Core (`core/`)**
  - Ed25519 keygen, raw 32-byte pubkey / 64-byte signature helpers, SHA-256 `token_hash`, strict Base64url encoding (`core/crypto.py`).
  - Fixed-width big-endian binary wire format via `struct`: 144-byte `DeviceCertificate`, 72-byte `TokenPayload`, 280-byte `TokenBundle` → 376 Base64url chars (`core/protocol.py`).
  - Certificate issuance, token signing over `payload_bytes + cert_bytes` (prevents certificate swapping), and ordered 8-step stateless verification (`core/verify.py`).
  - Automated unit & attack tests covering wire sizes, tampering, forgery, cert swapping, expiry/grace window, merchant/nonce binding, and revocation (`tests/test_week_1.py`).
- [x] **Week 2 — Bank Server & Online Ledger (`migrations/`, `server/`)**
  - PostgreSQL 16 schema with `accounts` (`CHECK` constraints for non-negative `available_paise` / `escrow_paise`) and double-entry `ledger_entries` (`migrations/001_init_bank.sql`).
  - Pooled `psycopg` v3 connection management with FastAPI `lifespan` (`server/db.py`).
  - Argon2id PIN hashing (`pwdlib[argon2]`) and stateless HS256 JWT auth (`pyjwt`) (`server/auth.py`).
  - Pure ACID ledger functions with zero FastAPI imports: `seed_account` and deadlock-safe `online_transfer` using sorted-UUID `SELECT ... FOR UPDATE` (`server/ledger.py`).
  - FastAPI app with Pydantic models and 4 working routes (`server/main.py`):
    - `POST /v1/auth/register`
    - `POST /v1/auth/login`
    - `GET /v1/accounts/me`
    - `POST /v1/transfers`
- [ ] **Next — Escrow, Settlement & Simulation**
  - `POST /v1/wallet/load` (escrow lock + certificate issuance)
  - `POST /v1/certs/{cert_id}/revoke` & `GET /v1/crl` (delta CRL)
  - `POST /v1/settle` (idempotent batch settlement with `settled_tokens` constraints)
  - `sim/` simulated payer & merchant devices
  - Attack & concurrency test suite (double-spend, replay, settlement races)

---

## How It Works

1. **Load (Online):** The payer locks a capped amount (e.g., ₹2,000) in escrow and receives a **144-byte Ed25519-signed certificate** from the bank server binding their device's public key to that cap and expiry.
2. **Pay (Offline):** The merchant shows a request QR (`merchant_id`, `amount`, fresh `nonce`). The payer's device signs a **fixed binary payload + certificate** containing those fields plus a monotonic `counter` and returns the **280-byte token bundle**.
3. **Verify (Offline):** The merchant verifies both Ed25519 signatures locally using the bank's baked-in public key and a cached Certificate Revocation List (CRL). No network required.
4. **Settle (Online Later):** The merchant uploads queued tokens to `POST /v1/settle`. The bank re-verifies signatures and enforces double-spend protection directly via PostgreSQL unique constraints and atomic escrow debits.

---

## Documentation
* [Product Requirements (`product_requirements_document.md`)](./product_requirements_document.md) — Problem statement, functional/non-functional requirements, and scope.
* [Architecture & System Design (`system_architecture_design.md`)](./system_architecture_design.md) — Binary token layout, PostgreSQL schema, threat model, and capacity notes.
* [REST API Specification (`rest_api_specification.md`)](./rest_api_specification.md) — Endpoints, payloads, error codes, and idempotency semantics.

---

## Tech Stack
* **Crypto Core:** Python 3.11+, `cryptography` (Ed25519), `struct` (fixed big-endian binary layout)
* **Backend:** FastAPI, Pydantic, Uvicorn, PostgreSQL 16 (`psycopg` v3 + `psycopg_pool`)
* **Auth & Config:** `pwdlib[argon2]`, `pyjwt` (HS256), `python-dotenv`
* **Testing:** `pytest`

---

## Repository Structure

```text
OnlyFans-pay/
├── core/
│   ├── __init__.py
│   ├── crypto.py              # Ed25519 keygen, sign, verify, SHA-256 token_hash, Base64url
│   ├── protocol.py            # Fixed big-endian encode/decode for certs & token bundles
│   └── verify.py              # Cert issuance, bundle signing, 8-step stateless verifier
├── migrations/
│   └── 001_init_bank.sql      # accounts & double-entry ledger_entries schema
├── server/
│   ├── db.py                  # psycopg_pool ConnectionPool + FastAPI get_conn dependency
│   ├── auth.py                # Argon2id PIN hashing + HS256 JWT auth dependency
│   ├── ledger.py              # Atomic SQL for seed_account & online_transfer (no FastAPI)
│   └── main.py                # FastAPI app, lifespan, Pydantic schemas & 4 routes
├── tests/
│   └── test_week_1.py         # Unit & attack tests for core/
├── learning/                  # Architecture-first study logs
├── product_requirements_document.md
├── system_architecture_design.md
├── rest_api_specification.md
└── README.md
```

*Planned:* `server/settlement.py`, escrow/CRL migrations, `sim/payer_device.py`, `sim/merchant_device.py`, and settlement/attack test suites.

---

## Quickstart

### 1. Environment Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install cryptography pytest fastapi uvicorn "psycopg[binary,pool]" "pwdlib[argon2]" pyjwt python-dotenv
```

Create a `.env` file with:
```text
DATABASE_URL=postgresql://<user>:<password>@localhost:5432/offline_pay
JWT_SECRET=<your-secret-key>
```

### 2. Apply Database Migration (Docker Postgres)
```bash
docker exec -i offline-pay-db psql -U bank -d offline_pay < migrations/001_init_bank.sql
```

### 3. Run Tests & Bank Server
```bash
# Run Week 1 crypto/protocol tests
.venv/bin/pytest

# Start FastAPI server (interactive docs at http://localhost:8000/docs)
.venv/bin/uvicorn server.main:app --reload
```

---

## Security & Honest Limitations
* **No hardware Secure Element:** Because devices are simulated in software, a compromised payer app could roll back its monotonic counter offline. Escrow caps bound the maximum financial loss; real-world systems use a Secure Element or Android Keystore/StrongBox.
* **Asymmetric device loss:** If a payer's phone dies after paying, the merchant can still settle from escrow. If a *merchant's* phone dies before syncing, unsettled tokens behave like lost physical cash.
* **Stale CRL window:** Revoked certificates remain spendable offline until merchants reconnect and pull the delta CRL.
