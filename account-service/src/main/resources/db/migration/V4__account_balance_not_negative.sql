-- =============================================================================
-- V4__account_balance_not_negative.sql
--
-- Last line of defence: no write may leave a balance below zero.
--
-- Existing negative rows are NOT changed: what they should be is a decision for
-- reconciliation, not for a migration. NOT VALID lets the migration succeed with
-- such rows present. PostgreSQL still checks every later UPDATE of them, so until
-- the balance is corrected, a status change or a credit that leaves the row below
-- zero is rejected. Find them with:
--     SELECT account_number, balance FROM account WHERE balance < 0;
-- and when none are left:
--     ALTER TABLE account VALIDATE CONSTRAINT chk_account_balance_not_negative;
-- =============================================================================

ALTER TABLE account
    ADD CONSTRAINT chk_account_balance_not_negative CHECK (balance >= 0) NOT VALID;

DO
$$
    DECLARE
        negative_rows BIGINT;
    BEGIN
        SELECT COUNT(*) INTO negative_rows FROM account WHERE balance < 0;
        IF negative_rows = 0 THEN
            ALTER TABLE account VALIDATE CONSTRAINT chk_account_balance_not_negative;
        ELSE
            RAISE WARNING '% account(s) already have a negative balance and need reconciliation', negative_rows;
        END IF;
    END
$$;
