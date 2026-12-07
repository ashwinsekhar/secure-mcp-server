-- One row per (item, warehouse). Invariants are enforced by the database, not only by Java:
-- 0 <= reserved <= on_hand, so no code path (or manual SQL) can oversell.
CREATE TABLE stock_levels (
    item_id      bigint      NOT NULL REFERENCES items (id),
    warehouse_id bigint      NOT NULL REFERENCES warehouses (id),
    on_hand      integer     NOT NULL CHECK (on_hand >= 0),
    reserved     integer     NOT NULL DEFAULT 0 CHECK (reserved >= 0),
    available    integer     GENERATED ALWAYS AS (on_hand - reserved) STORED,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (item_id, warehouse_id),
    CONSTRAINT stock_levels_reserved_within_on_hand CHECK (reserved <= on_hand)
);

-- The primary key covers lookups by item. Postgres does not index foreign keys
-- automatically, so the warehouse side needs its own index.
CREATE INDEX stock_levels_warehouse_id_idx ON stock_levels (warehouse_id);
