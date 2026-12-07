-- Append-only record of who did what through the MCP server.
-- No foreign keys: an audit row must survive deletion of what it refers to, and must be
-- able to record attempts against things that never existed (e.g. a DENIED call).
CREATE TABLE audit_events (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor       text        NOT NULL CHECK (length(actor) BETWEEN 1 AND 255),  -- token "sub"
    client_id   text        CHECK (length(client_id) <= 2048),                 -- OAuth client (may be a CIMD URL)
    action      text        NOT NULL CHECK (length(action) BETWEEN 1 AND 100), -- e.g. reserve_stock
    target      text        CHECK (length(target) <= 255),                     -- e.g. HW-1001@NORTH
    outcome     text        NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILED')),
    details     jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object')
);

CREATE INDEX audit_events_actor_id_idx ON audit_events (actor, id DESC);

-- Guard against application bugs rewriting history. This does not stop a superuser; in
-- production the app's database role is also granted INSERT and SELECT only.
CREATE FUNCTION audit_events_reject_change() RETURNS trigger
    LANGUAGE plpgsql AS
$$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_change();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_change();
