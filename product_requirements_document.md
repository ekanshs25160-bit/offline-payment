# Product Requirements Document (PRD)
## Project: OfflinePay — Offline-First Payment Protocol (Simulated Bank)

---

## 1. Overview & Problem Statement
Standard payment networks like UPI require a live internet connection on at least one or both sides to verify credentials, route through a central switch, and check account balances in real time. In low-connectivity rural areas, underground transit, disaster zones, or during flaky network outages, digital payments fail.

**OfflinePay** is a simulated, offline-first payment protocol that allows a payer and a merchant to complete and cryptographically verify a payment over QR codes with **zero internet connectivity**, settling funds idempotently against a central escrow-backed PostgreSQL ledger once connectivity returns.

> **Framing Note:** This project does *not* connect to NPCI or real banking rails. It is an open-source protocol implementation and simulated bank built to solve the core systems engineering problems of offline payments: double-spending, cryptographic verification, escrow accounting, and idempotent settlement.

---

## 2. Goals & Non-Goals

### Goals
1. **Zero-Network Payment Verification:** Enable a merchant device to verify a payment token locally using only a baked-in bank public key and a cached revocation list.
2. **Bounded Fraud Risk:** Protect the system from unlimited offline double-spending using pre-funded escrow balances and per-certificate spending caps.
3. **Strict Idempotency & Concurrency Safety:** Ensure that retrying settlement uploads or syncing conflicting tokens simultaneously never causes duplicate debits or negative escrow balances.
4. **Verifiable Security Model:** Ship an automated attack simulation suite proving the protocol catches replay attacks, forged signatures, tampered amounts, expired/revoked certificates, and counter-reset double spends.
5. **Clear System Design:** Document the architecture, trust boundaries, failure modes, and honest limitations for interview and portfolio review.

### Non-Goals
* Integrating with NPCI, real PSP banks, or UPI Lite/e₹ rails.
* Implementing BLE, NFC, or sound-wave transports (QR / raw byte transfer is the prototype transport).
* Building a native Android app or using hardware Secure Elements in the initial release (devices are simulated in Python).
* Supporting offline P2P multi-hop transfers (tokens are strictly payer-to-merchant).

---

## 3. Target Users & Personas
* **Payer:** Wants to buy goods when mobile data is unavailable by pre-loading a capped offline balance while online.
* **Merchant:** Wants to accept payments reliably during network outages with cryptographic assurance that valid tokens are backed by locked bank escrow.
* **Bank / Operator (Simulated):** Maintains the central ledger, issues device certificates, publishes Certificate Revocation Lists (CRLs), and reconciles settled tokens.

---

## 4. Functional Requirements

| ID | Feature | Requirement | Priority |
| :--- | :--- | :--- | :--- |
| **FR-1** | **Account Registration** | Users register with a phone number, role (`PAYER` or `MERCHANT`), and PIN to receive a mock VPA and initial balance. | P0 |
| **FR-2** | **Online Wallet Load** | Authenticated payers submit a device Ed25519 public key and an amount to lock in escrow. The server returns a signed device certificate with a cap, expiry, and grace period. | P0 |
| **FR-3** | **Offline Payment Request** | Merchants generate a payment request containing `merchant_id`, `amount_paise`, and a fresh cryptographic `nonce` (encoded as a QR payload). | P0 |
| **FR-4** | **Offline Token Signing** | Payers scan the request, increment their local monotonic `counter`, and sign a fixed binary payload containing the request fields, counter, timestamp, and certificate. | P0 |
| **FR-5** | **Offline Verification** | Merchants verify the bank's signature on the certificate, the payer's signature on the token, expiry window, amount vs. cap, and local CRL before accepting and queuing the token. | P0 |
| **FR-6** | **Idempotent Batch Settlement** | Merchants upload queued tokens to `POST /v1/settle`. The server supports partial batch success, deduplicating identical retries and rejecting invalid/double-spent tokens individually. | P0 |
| **FR-7** | **Certificate Revocation** | Payers can revoke a lost/stolen device certificate online. Merchants fetch delta CRL updates via `GET /v1/crl?since={ts}` during sync. | P1 |
| **FR-8** | **Escrow Expiry Refund** | A background job releases unused escrow back to a payer's available balance only after a certificate's `grace_until` window has passed. | P1 |

---

## 5. Non-Functional Requirements
* **Latency:** Local offline token signing and verification must complete in `< 50 ms` on commodity hardware with zero network calls.
* **Consistency:** Eventual consistency between devices and bank; **strict ACID consistency** during PostgreSQL settlement transactions.
* **Correctness:** Zero double-debits and zero negative balances enforced via PostgreSQL `CHECK` and `UNIQUE` constraints.
* **Payload Size:** Raw binary signed token + certificate must be `< 300 bytes` (`~376 Base64 chars`) to fit comfortably in a low-density QR code.
* **Testability:** 100% of attack vectors documented in the threat model must have an automated `pytest` test case.

---

## 6. Success Metrics
* All unit tests for the binary crypto core pass.
* All simulated attack tests (replay, tamper, forge, expired cert, revoked cert, counter reset, concurrent settlement race) pass and are caught at the expected layer.
* End-to-end simulation of `load -> offline pay -> sync -> settle -> verify balances` runs reproducibly from a single command.
* Documentation (`prd.md`, `architecture.md`, `api.md`, `readme.md`) is complete and internally consistent.

---

## 7. Key Risks & Honest Limitations
1. **Software Counter Reset:** Without hardware-backed secure storage (e.g., Android StrongBox or Secure Element), a compromised payer app can roll back its monotonic counter offline. *Mitigation:* Escrow caps bound the maximum financial loss.
2. **Asymmetric Device Loss:** If the payer's phone dies after paying, the merchant still settles from escrow. If the *merchant's* phone dies before syncing, unsettled tokens behave like lost cash.
3. **Stale CRL Window:** A revoked certificate can still transact offline until merchants reconnect and pull the updated CRL.