-- A registration is tied to a new principal for its entire lifetime.
CREATE TABLE agent_registrations (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    registration jsonb NOT NULL,
    parent text GENERATED ALWAYS AS (registration->>'parent') STORED,
    PRIMARY KEY (organization,team,device),
    FOREIGN KEY (organization,team,device) REFERENCES principals,
    FOREIGN KEY (organization,team,parent) REFERENCES agent_registrations,
    CHECK (parent IS DISTINCT FROM device)
);
CREATE INDEX agent_children ON agent_registrations (organization,team,parent);
