-- Only provisioners assign stable, opaque organization-scoped subject references.
CREATE TABLE report_subjects (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    subject bytea NOT NULL CHECK(octet_length(subject)=32),
    PRIMARY KEY (organization,team,device),
    FOREIGN KEY (organization,team,device) REFERENCES principals
);
CREATE TABLE report_thresholds (
    organization text PRIMARY KEY REFERENCES organizations,
    minimum integer NOT NULL CHECK(minimum BETWEEN 5 AND 1000000)
);
