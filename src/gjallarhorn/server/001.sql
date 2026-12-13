CREATE TABLE organizations (
    id text PRIMARY KEY
);

CREATE TABLE teams (
    organization text NOT NULL REFERENCES organizations,
    id text NOT NULL,
    PRIMARY KEY (organization, id)
);

-- A pilot principal belongs to exactly one team. Tokens are random, never user passwords.
CREATE TABLE principals (
    organization text NOT NULL,
    team text NOT NULL,
    id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('admin', 'device')),
    token_digest bytea UNIQUE NOT NULL,
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (organization, team, id),
    FOREIGN KEY (organization, team) REFERENCES teams
);

CREATE TABLE revisions (
    organization text NOT NULL,
    team text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    revision text NOT NULL,
    policy text NOT NULL,
    author text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization, team, generation),
    UNIQUE (organization, team, revision),
    FOREIGN KEY (organization, team, author) REFERENCES principals
);

CREATE TABLE audit_events (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    request_id uuid NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    event jsonb NOT NULL,
    PRIMARY KEY (organization, team, device, request_id),
    FOREIGN KEY (organization, team, device) REFERENCES principals
);
