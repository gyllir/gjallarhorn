-- Shared routing state. No commands, credentials or user identifiers.
CREATE TABLE judge_failover (
    organization text NOT NULL,
    generation bigint NOT NULL,
    team text NOT NULL,
    profile text NOT NULL,
    failed_once boolean NOT NULL DEFAULT false,
    remaining integer NOT NULL DEFAULT 0 CHECK (remaining BETWEEN 0 AND 1000),
    PRIMARY KEY (organization, generation, team, profile),
    FOREIGN KEY (organization, generation) REFERENCES judge_catalogs,
    FOREIGN KEY (organization, team) REFERENCES teams
);
