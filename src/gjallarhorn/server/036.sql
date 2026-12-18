-- Only report the ordered generations. Membership comes from device_layers.
ALTER TABLE device_reports ADD COLUMN peer_generations bigint[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(peer_generations) <= 8);
ALTER VIEW limited_revisions SET (security_invoker = true);
