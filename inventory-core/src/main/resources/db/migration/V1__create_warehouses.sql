-- Surrogate bigint keys internally, stable business codes for callers (MCP tools take codes, not ids).
-- text + CHECK instead of varchar(n): same storage in Postgres, and the rule lives in one visible place.
CREATE TABLE warehouses (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code       text        NOT NULL UNIQUE CHECK (code ~ '^[A-Z][A-Z0-9-]{1,19}$'),
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    created_at timestamptz NOT NULL DEFAULT now()
);
