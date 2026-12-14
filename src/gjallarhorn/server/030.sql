CREATE TABLE reviewer_owners (
    organization text NOT NULL REFERENCES organizations,
    reviewer text NOT NULL CHECK(reviewer ~ '^[0-9a-f]{64}$'),
    subject bytea NOT NULL CHECK(octet_length(subject)=32),
    PRIMARY KEY (organization,reviewer)
);
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON reviewer_owners
FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
CREATE VIEW assigned_reviewers AS
    SELECT d.organization,d.team,d.device,r.reviewer
    FROM report_subjects d JOIN reviewer_owners r USING (organization,subject)
    LEFT JOIN revoked_bindings b ON (b.organization,b.binding)=(d.organization,d.subject)
    WHERE b.binding IS NULL;
