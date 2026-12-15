-- One latest UTC day per device, only for teams with an explicit cap.
CREATE TABLE judge_device_usage (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    day date NOT NULL,
    units bigint NOT NULL CHECK (units >= 0),
    PRIMARY KEY (organization,team,device),
    FOREIGN KEY (organization,team,device) REFERENCES principals
);
