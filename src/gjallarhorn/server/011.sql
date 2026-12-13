-- The candidate is a normal immutable revision. Until a decision, every
-- device outside the cohort stays on the immediately preceding generation.
ALTER TABLE policy_proposals ADD COLUMN canary jsonb;

CREATE TABLE canary_rollouts (
    organization text NOT NULL,
    team text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 1),
    id uuid NOT NULL UNIQUE,
    devices text[] NOT NULL CHECK (cardinality(devices) BETWEEN 1 AND 100),
    rollback_revision text NOT NULL,
    rollback_policy text NOT NULL,
    baseline_generation bigint NOT NULL,
    review_generation bigint NOT NULL,
    PRIMARY KEY (organization, team, generation),
    FOREIGN KEY (organization, team, generation) REFERENCES revisions
);

CREATE TABLE canary_decisions (
    organization text NOT NULL,
    team text NOT NULL,
    generation bigint NOT NULL,
    decision text NOT NULL CHECK (decision IN ('promoted','aborted')),
    actor text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, team, generation),
    FOREIGN KEY (organization, team, generation) REFERENCES canary_rollouts,
    FOREIGN KEY (organization, team, actor) REFERENCES principals
);

CREATE VIEW active_canaries AS
    SELECT c.* FROM canary_rollouts c
    WHERE NOT EXISTS (
        SELECT 1 FROM canary_decisions d
        WHERE (d.organization,d.team,d.generation)=(c.organization,c.team,c.generation)
    );

-- Allow delayed reports for a stopped trial only from the original cohort.
CREATE VIEW limited_revisions AS
    SELECT c.organization,c.team,c.generation,c.devices
    FROM canary_rollouts c LEFT JOIN canary_decisions d USING(organization,team,generation)
    WHERE d.decision IS DISTINCT FROM 'promoted';
