CREATE TABLE baselines (
    organization text NOT NULL REFERENCES organizations,
    generation bigint NOT NULL CHECK (generation > 0),
    revision text NOT NULL,
    policy text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization, generation),
    UNIQUE (organization, revision)
);

-- NULL preserves pre-baseline installation reports and allows a composite FK.
ALTER TABLE device_reports
    ADD COLUMN baseline_generation bigint,
    ADD FOREIGN KEY (organization, baseline_generation)
        REFERENCES baselines (organization, generation);
