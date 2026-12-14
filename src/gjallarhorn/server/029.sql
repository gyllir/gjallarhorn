-- Last complete directory delivery. Restricted to the provisioning operator.
CREATE TABLE directory_state (
    organization text NOT NULL REFERENCES organizations,
    binding bytea NOT NULL CHECK(octet_length(binding)=32),
    subject bytea NOT NULL CHECK(octet_length(subject)=32),
    generation bigint NOT NULL CHECK(generation>0),
    fingerprint bytea NOT NULL,
    grants jsonb NOT NULL,
    PRIMARY KEY (organization,binding),
    UNIQUE (organization,subject)
);
