CREATE INDEX audit_events_by_team_time
    ON audit_events (organization, team, received_at DESC);
