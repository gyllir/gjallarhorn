CREATE TABLE device_reports (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    generation bigint NOT NULL,
    last_report timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization, team, device),
    FOREIGN KEY (organization, team, device) REFERENCES principals,
    FOREIGN KEY (organization, team, generation) REFERENCES revisions
);
