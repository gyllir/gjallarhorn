ALTER TABLE principals
    ADD COLUMN credential_generation bigint NOT NULL DEFAULT 1
        CHECK (credential_generation > 0);
