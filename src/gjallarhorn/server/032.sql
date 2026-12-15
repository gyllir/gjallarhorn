-- Existing credentials start their first measured lifetime at migration.
ALTER TABLE organizations
    ADD COLUMN retention_days integer NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 365000),
    ADD COLUMN device_token_days integer NOT NULL DEFAULT 0 CHECK (device_token_days BETWEEN 0 AND 365000);
ALTER TABLE principals ADD COLUMN credential_issued_at timestamptz NOT NULL DEFAULT now();
