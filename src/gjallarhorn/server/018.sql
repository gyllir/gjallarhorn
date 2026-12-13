CREATE TABLE model_proposals (
    organization text NOT NULL,
    id uuid NOT NULL,
    base_generation bigint NOT NULL CHECK (base_generation >= 0),
    team text NOT NULL,
    author text NOT NULL,
    config jsonb NOT NULL,
    registry_digest text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,id),
    FOREIGN KEY (organization,team,author) REFERENCES principals
);
CREATE INDEX model_proposals_recent ON model_proposals(organization,created_at DESC);

CREATE TABLE model_decisions (
    organization text NOT NULL,
    id uuid NOT NULL,
    reviewer_team text NOT NULL,
    reviewer text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved','rejected','withdrawn')),
    generation bigint,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,id),
    CHECK ((decision='approved') = (generation IS NOT NULL)),
    FOREIGN KEY (organization,id) REFERENCES model_proposals,
    FOREIGN KEY (organization,generation) REFERENCES judge_catalogs,
    FOREIGN KEY (organization,reviewer_team,reviewer) REFERENCES principals
);
CREATE UNIQUE INDEX model_decisions_revision ON model_decisions(organization,generation)
    WHERE generation IS NOT NULL;
