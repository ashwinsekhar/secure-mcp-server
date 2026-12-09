-- Clients known by a Client ID Metadata Document (docs/adr/0008). The client itself is an
-- ordinary row in oauth2_registered_client; this records where it came from and when the
-- document must be fetched again. A client stays unconfirmed until a user has consented to
-- it; unconfirmed clients are deleted after a short while, so fetching a document at
-- /authorize never leaves anything permanent behind.

CREATE TABLE client_metadata_documents (
    client_id            varchar(2048) PRIMARY KEY,
    registered_client_id varchar(100)  NOT NULL UNIQUE
                                       REFERENCES oauth2_registered_client (id) ON DELETE CASCADE,
    created_at           timestamptz   NOT NULL,
    fetched_at           timestamptz   NOT NULL,
    cache_expires_at     timestamptz   NOT NULL,
    confirmed_at         timestamptz
);

CREATE INDEX client_metadata_documents_unconfirmed_idx ON client_metadata_documents (created_at)
    WHERE confirmed_at IS NULL;
