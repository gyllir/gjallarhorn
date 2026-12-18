-- A token for the team integrity feed only. It has no interactive identity.
ALTER TABLE principals DROP CONSTRAINT principals_kind_check,
    ADD CONSTRAINT principals_kind_check CHECK (kind IN
    ('admin','reader','device','policy','responder','integrity'));
