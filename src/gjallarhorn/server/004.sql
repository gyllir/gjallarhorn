ALTER TABLE device_reports
    ADD COLUMN signer text CHECK (signer ~ '^[0-9a-f]{64}$'),
    ADD COLUMN expires_at timestamptz;
