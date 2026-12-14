CREATE TABLE budget_grants (
    organization text NOT NULL,
    ticket text NOT NULL,
    team text NOT NULL,
    generation bigint NOT NULL,
    month text NOT NULL,
    amount bigint NOT NULL CHECK(amount > 0),
    delegate text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,ticket),
    FOREIGN KEY (organization,generation) REFERENCES judge_catalogs,
    FOREIGN KEY (organization,team) REFERENCES teams
);
