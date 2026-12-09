-- Access-token signing keys (docs/adr/0008). A key moves next -> current -> previous ->
-- retired. "next" is published before it signs, so resource servers already have it;
-- "previous" stays published after it stops signing, until tokens it signed have expired.
--
-- private_key is AES-256-GCM ciphertext (12-byte nonce || ciphertext || tag) under a key
-- encryption key (KEK) from the environment, never stored here; kek_id is the KEK's
-- fingerprint. The GCM associated data covers kid and public_jwk, so a row cannot be
-- edited to publish a different public key without the KEK. Retired keys keep their
-- public half for the record and lose the private half.

CREATE TABLE signing_keys (
    kid            text        PRIMARY KEY,
    state          text        NOT NULL CHECK (state IN ('next', 'current', 'previous', 'retired')),
    algorithm      text        NOT NULL CHECK (algorithm = 'RS256'),
    public_jwk     text        NOT NULL,
    private_key    bytea,
    kek_id         text        NOT NULL,
    created_at     timestamptz NOT NULL,
    activated_at   timestamptz,
    deactivated_at timestamptz,
    retired_at     timestamptz,
    CONSTRAINT signing_keys_private_until_retired CHECK ((state = 'retired') = (private_key IS NULL)),
    CONSTRAINT signing_keys_signing_since CHECK (state NOT IN ('current', 'previous') OR activated_at IS NOT NULL)
);

-- At most one next, one current and one previous key at any time.
CREATE UNIQUE INDEX signing_keys_one_per_live_state ON signing_keys (state) WHERE state <> 'retired';
