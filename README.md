# OfflinePay — Offline-First Payment Protocol

An offline-first payment protocol with a simulated bank backend built in **Python**, **FastAPI**, and **PostgreSQL**. Two devices can complete and cryptographically verify a payment over QR codes (or raw bytes) with **zero internet connectivity**, then settle idempotently once back online.

> **Honest Framing:** This is *not* real UPI and does not connect to NPCI or any bank. It is an open-source protocol prototype designed to implement and stress-test the core systems engineering problems behind offline payments: **double-spending, cryptographic signatures, escrow accounting, and idempotent settlement.**

---

## How It Works

1. **Load (Online):** The payer locks a capped amount (e.g., ₹2,000) in escrow and receives a **144-byte Ed25519-signed certificate** from the bank server binding their device's public key to that cap and expiry.
2. **Pay (Offline):** The merchant shows a request QR (`merchant_id`, `amount`, fresh `nonce`). The payer's device signs a **fixed binary payload** containing those fields plus a monotonic `counter` and returns the **280-byte token + certificate**.
3. **Verify (Offline):** The merchant verifies both Ed25519 signatures locally using the bank's baked-in public key and a cached Certificate Revocation List (CRL). No network required.
4. **Settle (Online Later):** The merchant uploads queued tokens to `POST /v1/settle`. The bank re-verifies signatures and enforces double-spend protection directly via PostgreSQL unique constraints and atomic escrow debits.

---

## Documentation
* [Product Requirements (`prd.md`)](./prd.md) — Problem statement, functional/non-functional requirements, and scope.
* [Architecture & System Design (`architecture.md`)](./architecture.md) — Binary token layout, PostgreSQL schema, threat model, and capacity notes.
* [REST API Specification (`api.md`)](./api.md) — Endpoints, payloads, error codes, and idempotency semantics.

---

## Tech Stack
* **Crypto Core:** Python 3.11+, `cryptography` (Ed25519), `struct` (fixed big-endian binary layout)
* **Backend:** FastAPI, PostgreSQL (`psycopg` / SQLAlchemy)
* **Testing:** `pytest` (unit tests + automated attack simulation suite)

---

## Planned Repository Structure

```text
offline-pay/
├── core/
│   ├── protocol.py        # Fixed binary encode/decode for tokens & certificates
│   └── crypto.py          # Ed25519 keygen, sign, verify, SHA-256 hashing
├── server/
│   ├── main.py            # FastAPI routes
│   ├── settlement.py      # Stateless verification + ACID settlement logic
│   └── schema.sql         # PostgreSQL ledger, escrow & constraints
├── sim/
│   ├── payer_device.py    # Simulated payer phone
│   └── merchant_device.py # Simulated merchant phone + local queue
├── tests/
│   ├── test_token.py      # Unit tests for crypto core
│   └── test_attacks.py    # Replay, tamper, forge, double-spend & race tests
├── prd.md
├── architecture.md
├── api.md
└── readme.md
```

---

## Quickstart

```bash
git clone <your-repo-url>
cd offline-pay
python -m venv .venv && source .venv/bin/activate
pip install cryptography pytest fastapi uvicorn psycopg
pytest
```

---

## Security & Honest Limitations
* **No hardware Secure Element:** Because devices are simulated in software, a compromised payer app could roll back its monotonic counter offline. Escrow caps bound the maximum financial loss; real-world systems use a Secure Element or Android Keystore/StrongBox.
* **Asymmetric device loss:** If a payer's phone dies after paying, the merchant can still settle from escrow. If a *merchant's* phone dies before syncing, unsettled tokens behave like lost physical cash.
* **Stale CRL window:** Revoked certificates remain spendable offline until merchants reconnect and pull the delta CRL.