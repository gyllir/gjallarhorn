-- Operator-only revocation fences survive delayed provisioning messages.
CREATE TABLE revoked_bindings (
    organization text NOT NULL REFERENCES organizations,
    binding bytea NOT NULL CHECK(octet_length(binding)=32),
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,binding)
);
