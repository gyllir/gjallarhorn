-- No confirmation transcript, private keys or employee registry in PostgreSQL.
CREATE TABLE decision_archives (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    request_id uuid NOT NULL,
    challenge text NOT NULL CHECK (challenge ~ '^[0-9a-f]{64}$'),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 16480 AND 2097248
                                  AND (octet_length(sealed)-96)%16384=0),
    fingerprint bytea GENERATED ALWAYS AS (sha256(sealed)) STORED,
    stored_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization,team,device,request_id),
    FOREIGN KEY (organization,team,device,request_id) REFERENCES audit_events
);
CREATE TABLE decision_holds (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    request_id uuid NOT NULL,
    case_id text NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    placed_by text NOT NULL DEFAULT session_user,
    released_at timestamptz,
    released_by text,
    PRIMARY KEY (organization,team,device,request_id,case_id),
    FOREIGN KEY (organization,team,device,request_id) REFERENCES audit_events,
    CHECK ((released_by IS NULL)=(released_at IS NULL))
);
CREATE TABLE decision_exports (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    request_id uuid NOT NULL,
    case_id text NOT NULL,
    purpose text NOT NULL,
    exported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    exported_by text NOT NULL DEFAULT session_user,
    FOREIGN KEY (organization,team,device,request_id) REFERENCES audit_events
);
