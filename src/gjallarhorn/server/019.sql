-- Existing principals retain their explicit grants. Provision specialist accounts separately.
ALTER TABLE principals
    DROP CONSTRAINT principals_kind_check,
    DROP CONSTRAINT authentication_method,
    ADD CONSTRAINT principals_kind_check CHECK (kind IN ('admin','reader','device','policy','responder')),
    ADD CONSTRAINT authentication_method CHECK (
        (token_digest IS NOT NULL AND external_subject IS NULL)
        OR (token_digest IS NULL AND external_subject IS NOT NULL
            AND octet_length(external_subject) = 32 AND kind IN ('admin','reader','policy','responder'))
    );

CREATE INDEX audit_events_by_team_request ON audit_events (organization, team, request_id);
