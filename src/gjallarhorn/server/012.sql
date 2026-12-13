CREATE TABLE baseline_settings (
    organization text NOT NULL REFERENCES organizations,
    generation bigint NOT NULL CHECK (generation > 0),
    reviewers jsonb NOT NULL CHECK (jsonb_typeof(reviewers) = 'object'),
    configured_by text NOT NULL DEFAULT session_user,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, generation)
);

-- Generation zero denotes the original direct publication workflow.
-- Require writers to specify the setting after migration.
ALTER TABLE baselines
    ADD COLUMN review_generation bigint NOT NULL DEFAULT 0 CHECK (review_generation >= 0),
    ADD COLUMN approval_plan text CHECK (approval_plan ~ '^[0-9a-f]{64}$'),
    ADD COLUMN approvals jsonb CHECK (approvals IS NULL OR (jsonb_typeof(approvals) = 'array'
        AND jsonb_array_length(approvals) = 2 AND approval_plan IS NOT NULL)),
    ADD COLUMN publisher text;
ALTER TABLE baselines ALTER COLUMN review_generation DROP DEFAULT;
