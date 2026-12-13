ALTER TABLE judge_usage DROP CONSTRAINT judge_usage_purpose_check;
ALTER TABLE judge_usage ADD CHECK (purpose IN ('live','evaluation','shadow'));

-- One counter per verdict pair. No device, request ID, command or model prose.
CREATE TABLE judge_comparisons (
    organization text NOT NULL,
    generation bigint NOT NULL,
    team text NOT NULL,
    day date NOT NULL,
    primary_profile text NOT NULL,
    shadow_profile text NOT NULL,
    primary_verdict text NOT NULL CHECK (primary_verdict IN ('allow','review','deny')),
    shadow_verdict text NOT NULL CHECK (shadow_verdict IN ('allow','review','deny','uncertain','error')),
    attempts bigint NOT NULL CHECK (attempts > 0),
    PRIMARY KEY (organization,day,generation,team,primary_profile,shadow_profile,primary_verdict,shadow_verdict),
    FOREIGN KEY (organization,generation) REFERENCES judge_catalogs,
    FOREIGN KEY (organization,team) REFERENCES teams
);
