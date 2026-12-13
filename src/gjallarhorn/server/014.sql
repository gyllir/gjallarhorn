-- Immutable configuration revisions. No provider credentials or inference inputs.
CREATE TABLE judge_catalogs (
    organization text NOT NULL REFERENCES organizations,
    generation bigint NOT NULL CHECK (generation > 0),
    team text NOT NULL,
    actor text NOT NULL,
    config jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,generation),
    FOREIGN KEY (organization,team,actor) REFERENCES principals
);

CREATE TABLE judge_usage (
    organization text NOT NULL,
    generation bigint NOT NULL,
    team text NOT NULL,
    profile text NOT NULL,
    day date NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('live','evaluation')),
    calls bigint NOT NULL,
    units bigint NOT NULL,
    successes bigint NOT NULL DEFAULT 0,
    elapsed_ms bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (organization,day,team,generation,profile,purpose),
    FOREIGN KEY (organization,generation) REFERENCES judge_catalogs,
    FOREIGN KEY (organization,team) REFERENCES teams
);
