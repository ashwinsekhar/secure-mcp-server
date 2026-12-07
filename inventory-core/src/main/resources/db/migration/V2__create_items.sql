CREATE TABLE items (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sku        text        NOT NULL UNIQUE CHECK (sku ~ '^[A-Z]{2,4}-[0-9]{4,6}$'),
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    category   text        NOT NULL CHECK (length(category) BETWEEN 1 AND 50),
    unit       text        NOT NULL CHECK (unit IN ('each', 'box', 'pack', 'roll', 'ream', 'pair')),
    created_at timestamptz NOT NULL DEFAULT now()
);
