CREATE TABLE audit_heads (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    position bigint NOT NULL DEFAULT 0,
    digest text NOT NULL DEFAULT repeat('0',64),
    reported_position bigint,
    reported_digest text,
    reported_state text,
    last_heartbeat timestamptz,
    PRIMARY KEY (organization,team,device),
    FOREIGN KEY (organization,team,device) REFERENCES principals
);

CREATE TABLE audit_rates (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    minute timestamptz NOT NULL,
    accepted bigint NOT NULL CHECK (accepted>0),
    PRIMARY KEY (organization,team,device),
    FOREIGN KEY (organization,team,device) REFERENCES principals
);
