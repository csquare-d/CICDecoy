# Payment Processing Flow

## Overview

PayGrid processes payments on behalf of merchants using Stripe Connect as the underlying payment rail. Each payment flows through validation, Stripe processing, and eventual settlement to the merchant's bank account.

## Flow diagram

```mermaid
sequenceDiagram
    participant M as Merchant App
    participant API as PayGrid API
    participant DB as PostgreSQL
    participant S as Stripe
    participant W as Celery Worker
    participant MH as Merchant Webhook

    M->>API: POST /v1/payments (API key + payload)
    API->>API: Validate API key (middleware)
    API->>DB: Look up merchant, verify active status
    DB-->>API: Merchant record

    alt Idempotency key provided
        API->>DB: Check for existing transaction with same key
        DB-->>API: Existing or null
        Note over API: If exists, return cached result
    end

    API->>DB: INSERT transaction (status=pending)
    DB-->>API: Transaction ID

    API->>S: Create PaymentIntent (connected account)
    S-->>API: PaymentIntent (id, status)

    alt Stripe succeeds
        API->>DB: UPDATE transaction (status=processing, stripe_pi_id)
        API-->>M: 201 Created (transaction object)
    else Stripe fails
        API->>DB: UPDATE transaction (status=failed, failure_code)
        API-->>M: 422 Unprocessable Entity
    end

    Note over S: Async: Stripe processes payment

    S->>API: Webhook: payment_intent.succeeded
    API->>API: Verify webhook signature
    API->>DB: UPDATE transaction (status=completed)
    API->>W: Enqueue merchant webhook delivery

    W->>MH: POST merchant_webhook_url (payment.completed event)
    MH-->>W: 200 OK

    alt Webhook delivery fails
        W->>W: Retry with exponential backoff (max 5 attempts)
        W->>DB: UPDATE webhook_event (attempts, last_attempt_at)
    end
```

## Settlement flow

```mermaid
flowchart TD
    A[Daily cron: 6am UTC] --> B[Query completed transactions not yet settled]
    B --> C{Transactions found?}
    C -->|No| D[Exit]
    C -->|Yes| E[Group by merchant_id]
    E --> F[For each merchant: sum amounts]
    F --> G{Sum >= $1.00?}
    G -->|No| H[Skip - below minimum]
    G -->|Yes| I[Create SettlementBatch record]
    I --> J[Stripe Transfer to connected account]
    J --> K{Transfer succeeded?}
    K -->|Yes| L[Update batch status=settled]
    K -->|No| M[Update batch status=failed]
    M --> N[Alert in #paygrid-oncall]
    L --> O[Link transactions to batch]
    O --> P[Enqueue settlement.completed webhook]
```

## Key design decisions

### Idempotency
Every payment creation accepts an optional `idempotency_key`. If a request is retried with the same key, we return the original transaction rather than creating a duplicate charge. The key is unique-constrained in PostgreSQL. Stripe also receives a derived idempotency key (`pg_{key}`) to prevent duplicate PaymentIntents.

### Two-phase status
Payments go through `pending` -> `processing` -> `completed` (or `failed`). The initial `pending` insert happens before the Stripe API call so we have a record even if the Stripe call times out. The Stripe webhook is the source of truth for final status.

### Connected accounts
We use Stripe Connect with destination charges. PayGrid is the platform account; each merchant has a connected account (`stripe_account_id` on the Merchant model). The `transfer_data.destination` parameter routes funds to the merchant.

### Settlement batching
Rather than instant payouts, we batch settlements daily at 6am UTC. This reduces Stripe transfer fees and gives us a window to catch fraud. The minimum payout threshold is $1.00 to avoid micro-transfers.

## Error handling

| Failure mode | Behavior | Recovery |
|---|---|---|
| Stripe API timeout | Transaction stays in `pending`, no charge created | Client retries with same idempotency key |
| Stripe card declined | Transaction marked `failed` with `failure_code` | Client uses different payment method |
| Webhook delivery timeout | Retry up to 5 times with exponential backoff | Manual re-trigger via admin API |
| Settlement transfer fails | Batch marked `failed`, alert fires | On-call investigates, manually retriggers |
| Database connection failure | Request returns 503 | Auto-recovers when pool connections free up |

## Related

- [On-call runbook](../runbook/payment-processing-oncall.md)
- Stripe Connect docs: https://stripe.com/docs/connect
- Internal API spec: https://api.paygrid.dev/docs (staging only)
