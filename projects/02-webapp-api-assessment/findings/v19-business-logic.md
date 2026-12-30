# V-19 — Business Logic Flaws in Transfers

| Field | Value |
|---|---|
| **Severity** | Critical |
| **CVSS 3.1** | 6.5 Medium (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`) |
| **Rating note** | Rated Critical, two bands above the score, because it lets one user corrupt the money ledger, and CVSS does not weigh financial loss. |
| **CWE** | CWE-840 — Business Logic Errors |
| **Endpoint** | `POST /api/v1/transfers` |
| **Component** | `target-app/src/money/transfers.js` |
| **Status** | Fixed on `main`. See [Status](#status). |

## Status

**Branch `main`:** fixed and retested. Amounts must be positive whole cents, both accounts must belong to the caller's tenant, and an `Idempotency-Key` header is required and unique per tenant. The database enforces the same rules. The balance lock in step 3 of the fix below is not applied, because LendStack never moves a balance; it is needed if settlement is ever built.

- **Code:** [`target-app/src/server.js`](../../../lendstack/target-app/src/server.js), [`target-app/src/money/transfers.js`](../../../lendstack/target-app/src/money/transfers.js), [`infra/migrations/007-fix-v19-transfers.sql`](../../../lendstack/infra/migrations/007-fix-v19-transfers.sql)
- **Tests** in [`target-app/test/webapp.test.js`](../../../lendstack/target-app/test/webapp.test.js): "V-19: the amount must be a positive whole number of cents"; "V-19: an idempotency key is required"; "V-19: repeating a request returns the first transfer"; "V-19: ten identical requests at once create one transfer"; "V-19: both accounts must be different and belong to the tenant"; "V-19: the database refuses the same bad rows on its own"

**Branch `vulnerable`:** still open. That branch keeps the code this finding describes.

The rest of this page describes the original code.

## Summary
The transfer creation endpoint suffers from two severe business logic flaws:
1. Negative Amounts: The API accepts negative amount_cents values. In a double-entry ledger, this reverses the flow of funds, effectively stealing money from the destination account.
2. No Idempotency: The API accepts duplicate requests. A double-click or network retry creates multiple distinct transfers for the same intent, resulting in double-spending.

## Evidence
1. Negative amount transfer:
   curl -s -X POST localhost:3000/api/v1/transfers -H "Authorization: Bearer $TOKEN_A" -H 'content-type: application/json' -d '{"from_account_id":"a0000001-0000-4000-8000-000000000201","to_account_id":"a0000001-0000-4000-8000-000000000202","amount_cents":-50000}'
   Response is 201 Created. (Reverses the ledger).

2. Double-spend via duplicate requests (fired twice with the same Idempotency-Key header):
   curl -s -X POST localhost:3000/api/v1/transfers -H "Authorization: Bearer $TOKEN_A" -H "Idempotency-Key: req-123" -H 'content-type: application/json' -d '{"from_account_id":"a0000001-0000-4000-8000-000000000201","to_account_id":"a0000001-0000-4000-8000-000000000202","amount_cents":100000}' | jq .transfer.id
   Response is two different UUIDs. Database shows two distinct 100000 cent transfers.

## Root Cause
The money/transfers.js file lacks validation and idempotency checks:
async function createTransfer(req, fromAccountId, toAccountId, amountCents) {
  // No idempotency check, no amount validation
  await client.query(`INSERT INTO transfers (...) VALUES (...)`, [...]);
}

## Fix
1. Add a DB constraint: CHECK (amount_cents > 0).
2. Add an idempotency_key column with a UNIQUE constraint. The API must require the Idempotency-Key header and return the existing transfer if the key is reused.
3. Use SELECT ... FOR UPDATE on the accounts to lock balances during transfer execution (prevents concurrent race conditions).
