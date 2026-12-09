-- People who can sign in to the authorization server and grant scopes to MCP clients.
-- Lives in schema "auth" (spring.flyway.schemas), apart from the inventory tables: the
-- authorization server never reads inventory data and mcp-server never reads users.
CREATE TABLE users (
    -- The token "sub": stable and opaque, so renaming a user does not change who they are
    -- in mcp-server's audit log, and a reused username is not the same subject.
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Stored lower-case; sign-in lower-cases what is typed. A small character set keeps
    -- usernames safe to show and log, and rules out look-alike Unicode.
    username      text        NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{1,64}$'),
    -- "{argon2id}$argon2id$v=19$m=...,t=...,p=...$salt$hash" (DelegatingPasswordEncoder).
    password_hash text        NOT NULL CHECK (length(password_hash) BETWEEN 1 AND 512),
    -- What the user may grant (docs/adr/0008): only auditor and admin may grant audit:read.
    role          text        NOT NULL CHECK (role IN ('user', 'auditor', 'admin')),
    enabled       boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now()
);
