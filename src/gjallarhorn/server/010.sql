-- Only the operator can change a team's publication requirements.
CREATE TABLE review_settings (
    organization text NOT NULL,
    team text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    required boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization, team, generation),
    FOREIGN KEY (organization, team) REFERENCES teams
);

CREATE TABLE policy_proposals (
    organization text NOT NULL,
    team text NOT NULL,
    id uuid NOT NULL,
    author text NOT NULL,
    revision text NOT NULL,
    policy text NOT NULL,
    base_digest text NOT NULL CHECK (base_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization, team, id),
    FOREIGN KEY (organization, team, author) REFERENCES principals
);

CREATE INDEX proposals_by_team ON policy_proposals (organization, team, created_at DESC);

CREATE TABLE policy_reviews (
    organization text NOT NULL,
    team text NOT NULL,
    id uuid NOT NULL,
    reviewer text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved','rejected','withdrawn')),
    generation bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((decision='approved') = (generation IS NOT NULL)),
    PRIMARY KEY (organization, team, id),
    UNIQUE (organization, team, generation),
    FOREIGN KEY (organization, team, id) REFERENCES policy_proposals,
    FOREIGN KEY (organization, team, reviewer) REFERENCES principals,
    FOREIGN KEY (organization, team, generation) REFERENCES revisions
);
