# REST API Specification
## Bank Server (`OfflinePay v1`)

Base URL (local dev): `http://localhost:8000/v1`  
Content-Type: `application/json`  
Authentication: Bearer JWT returned from `/v1/auth/register` or `/v1/auth/login` (sensitive wallet operations also require `pin`).

---

## Endpoints Summary

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/auth/register` | Public | Create a mock payer or merchant account |
| `POST` | `/v1/wallet/load` | Bearer + PIN | Lock escrow funds and issue a signed device certificate |
| `POST` | `/v1/certs/{cert_id}/revoke` | Bearer + PIN | Revoke a lost or stolen device certificate |
| `POST` | `/v1/settle` | Merchant Auth | Settle a batch of offline-signed tokens idempotently |
| `GET` | `/v1/crl` | Public / Merchant | Fetch delta Certificate Revocation List |
| `GET` | `/v1/accounts/me` | Bearer | Retrieve available balance, escrow balance, and history |

---

## 1. Register Account
`POST /v1/auth/register`

### Request Body
```json
{
  "phone_number": "+919876543210",
  "role": "PAYER",
  "pin": "1234",
  "initial_balance_paise": 500000
}
```

### Response `201 Created`
```json
{
  "account_id": "550e8400-e29b-41d4-a716-446655440000",
  "vpa_mock": "9876543210@offlinepay",
  "role": "PAYER",
  "available_paise": 500000,
  "escrow_paise": 0,
  "access_token": "<jwt>"
}
```

---

## 2. Load Offline Wallet (Issue Certificate)
`POST /v1/wallet/load`

Locks `amount_paise` from `available_paise` into `escrow_paise` and returns a 144-byte bank-signed certificate (Base64-encoded).

### Request Body
```json
{
  "amount_paise": 200000,
  "device_pubkey_b64": "<base64-encoded 32-byte Ed25519 public key>",
  "pin": "1234"
}
```

### Response `201 Created`
```json
{
  "cert_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "cert_b64": "<base64-encoded 144-byte signed certificate>",
  "cap_paise": 200000,
  "issued_at": "2026-12-23T17:00:00Z",
  "expires_at": "2026-12-30T17:00:00Z",
  "grace_until": "2026-12-31T17:00:00Z",
  "available_paise": 300000,
  "escrow_paise": 200000
}
```

### Errors
* `400 Bad Request` — Insufficient `available_paise` or invalid key length.
* `401 Unauthorized` — Invalid Bearer token or PIN.

---

## 3. Revoke Certificate
`POST /v1/certs/{cert_id}/revoke`

Immediately marks the certificate as `REVOKED` so future CRL syncs reject offline tokens from that device.

### Request Body
```json
{
  "pin": "1234",
  "reason": "DEVICE_LOST"
}
```

### Response `200 OK`
```json
{
  "cert_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "REVOKED",
  "revoked_at": "2026-12-23T18:10:00Z"
}
```

---

## 4. Settle Offline Tokens (Batch & Idempotent)
`POST /v1/settle`

Accepts a batch of raw Base64-encoded 280-byte tokens. **Partial batch success is supported:** one fraudulent or duplicate token will not abort valid tokens in the same request.

### Request Body
```json
{
  "tokens_b64": [
    "<base64-token-1>",
    "<base64-token-2>",
    "<base64-token-3>"
  ]
}
```

### Response `200 OK`
```json
{
  "results": [
    {
      "token_hash": "9f86d081884c7d659a2feaa0c55ad015...",
      "result": "SETTLED",
      "amount_paise": 50000,
      "reason": null
    },
    {
      "token_hash": "4e07408562bedb8b60ce05c1decfe3ad...",
      "result": "DUPLICATE_OK",
      "amount_paise": 25000,
      "reason": "Token already settled; returning original receipt"
    },
    {
      "token_hash": "6b86b273ff34fce19d6b804eff5a3f57...",
      "result": "REJECTED",
      "amount_paise": 50000,
      "reason": "DUPLICATE_COUNTER"
    }
  ],
  "merchant_available_paise": 75000,
  "crl_updated_at": "2026-12-23T18:10:00Z"
}
```

### Possible `reason` Codes on `REJECTED`
* `INVALID_BANK_SIGNATURE` — Certificate failed verification against bank public key.
* `INVALID_PAYER_SIGNATURE` — Token payload was tampered with or forged.
* `CERTIFICATE_EXPIRED` — `token_ts > expires_at` or `now() > grace_until`.
* `CERTIFICATE_REVOKED` — Certificate appears on CRL prior to token validity.
* `DUPLICATE_COUNTER` — Same `(cert_id, counter)` already settled with a different token hash.
* `DUPLICATE_NONCE` — Nonce already used in a previous token.
* `ESCROW_EXHAUSTED` — Payer's locked escrow balance is insufficient.

---

## 5. Fetch Delta CRL
`GET /v1/crl?since={ISO-8601-timestamp}`

Returns certificates revoked after the provided timestamp so merchants don't have to download the full revocation history on every sync.

### Response `200 OK`
```json
{
  "updated_at": "2026-12-23T18:10:00Z",
  "revoked_cert_ids": [
    "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
  ]
}
```

---

## 6. Get Account & Balances
`GET /v1/accounts/me`

### Response `200 OK`
```json
{
  "account_id": "550e8400-e29b-41d4-a716-446655440000",
  "vpa_mock": "9876543210@offlinepay",
  "available_paise": 300000,
  "escrow_paise": 150000,
  "active_cert_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "recent_transactions": [
    {
      "token_hash": "9f86d081884c7d659a2feaa0c55ad015...",
      "amount_paise": 50000,
      "status": "SETTLED",
      "settled_at": "2026-12-23T18:15:00Z"
    }
  ]
}
```