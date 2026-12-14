CREATE TABLE device_layers (
    organization text NOT NULL,
    team text NOT NULL,
    device text NOT NULL,
    peer text NOT NULL CHECK(peer<>team),
    PRIMARY KEY (organization,team,device,peer),
    FOREIGN KEY (organization,team,device) REFERENCES principals,
    FOREIGN KEY (organization,peer) REFERENCES teams
);
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON device_layers
FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
