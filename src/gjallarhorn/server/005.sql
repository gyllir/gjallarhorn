-- An identity authenticates either by a random local credential or by a
-- verified external subject. External grants can only be team admins.
ALTER TABLE principals
    ALTER COLUMN token_digest DROP NOT NULL,
    ADD COLUMN external_subject bytea,
    ADD CONSTRAINT authentication_method CHECK (
        (token_digest IS NOT NULL AND external_subject IS NULL)
        OR (token_digest IS NULL AND external_subject IS NOT NULL
            AND octet_length(external_subject) = 32 AND kind = 'admin')
    );

CREATE UNIQUE INDEX one_active_subject_per_team
    ON principals (organization, team, external_subject)
    WHERE active AND external_subject IS NOT NULL;
