-- One row per (client, actor, idempotency key): the first request that used the key and its result.
-- A retry with the same key and the same request gets this row back instead of reserving
-- again; the same key with a different request is refused. See docs/adr/0004.
CREATE TABLE reservations (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- OAuth client the key belongs to. NULL until authorization exists (anonymous caller).
    client_id       text        CHECK (length(client_id) <= 2048),
    idempotency_key text        NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9-]{8,128}$'),
    actor           text        NOT NULL CHECK (length(actor) BETWEEN 1 AND 255),
    -- SKU and warehouse code as callers know them; the foreign keys keep them valid.
    sku             text        NOT NULL REFERENCES items (sku),
    warehouse_code  text        NOT NULL REFERENCES warehouses (code),
    quantity        integer     NOT NULL CHECK (quantity > 0),
    -- SHA-256 (hex) of the canonical request; same key + different hash = refused.
    request_hash    text        NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    result          text        NOT NULL CHECK (result IN ('RESERVED', 'INSUFFICIENT_STOCK')),
    created_at      timestamptz NOT NULL DEFAULT now(),

    -- Keys are scoped per client AND per user (actor): two clients, or two users of one
    -- client, may pick the same key independently. Scoping by client alone would let one
    -- user claim another user's predictable keys first and block that user's first attempt.
    -- NULLS NOT DISTINCT (Postgres 15+): without it every NULL client_id would count as
    -- distinct, and anonymous callers would get no idempotency at all.
    CONSTRAINT reservations_client_actor_key_unique
        UNIQUE NULLS NOT DISTINCT (client_id, actor, idempotency_key)
);

-- Postgres does not index foreign keys; without these, deleting an item or warehouse
-- would scan the whole table to check for referencing reservations.
CREATE INDEX reservations_sku_idx ON reservations (sku);
CREATE INDEX reservations_warehouse_code_idx ON reservations (warehouse_code);
