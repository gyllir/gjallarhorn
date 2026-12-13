ALTER TABLE audit_events
    ALTER COLUMN event DROP NOT NULL,
    ADD COLUMN receipt_hash bytea,
    ADD CONSTRAINT event_or_receipt CHECK (
        (event IS NOT NULL AND receipt_hash IS NULL)
        OR (event IS NULL AND receipt_hash IS NOT NULL AND octet_length(receipt_hash) = 32)
    );
