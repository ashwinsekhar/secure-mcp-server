-- Refresh tokens that have been rotated away (docs/adr/0008). Only a SHA-256 of each is kept.
-- When one is presented again, someone holds a copy of a token the client has already
-- spent, so the whole authorization ("family") is revoked. Rows are pruned once the family
-- would have expired anyway (the absolute refresh lifetime).

CREATE TABLE refresh_token_history (
    token_hash       bytea        PRIMARY KEY CHECK (length(token_hash) = 32),
    authorization_id varchar(100) NOT NULL,
    rotated_at       timestamptz  NOT NULL
);

CREATE INDEX refresh_token_history_rotated_at_idx ON refresh_token_history (rotated_at);
