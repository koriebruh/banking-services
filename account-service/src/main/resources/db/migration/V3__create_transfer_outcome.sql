-- =============================================================================
-- V3__create_transfer_outcome.sql
--
-- One immutable row per transfer event: did the money move, and if not, why.
-- Written in the same transaction as the balances and the ledger.
--
-- Refusals have no ledger row, so without this table a redelivered refusal would
-- be decided again and could go through after it was already reported as FAILED.
--
-- Transfers booked before this migration have no row here. The consumer
-- recognises them by their ':credit' ledger entry, no backfill is needed.
-- =============================================================================

CREATE TABLE transfer_outcome
(
    id             UUID PRIMARY KEY      DEFAULT gen_random_uuid(),
    reference_id   VARCHAR(100) NOT NULL UNIQUE, -- idempotency key from transfer-service
    status         VARCHAR(20)  NOT NULL CHECK (status IN ('COMPLETED', 'FAILED')),
    failure_reason VARCHAR(50),                  -- NULL when COMPLETED
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
