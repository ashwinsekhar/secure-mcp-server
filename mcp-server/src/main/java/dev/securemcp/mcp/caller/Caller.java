package dev.securemcp.mcp.caller;

import java.util.Objects;

/**
 * Who is calling: the user ({@code actor}, the token subject) and the OAuth client acting
 * for them ({@code clientId}, null when unknown). Used for audit events and to scope
 * idempotency keys.
 */
public record Caller(String actor, String clientId) {

    /** The caller until authorization exists. */
    public static final Caller ANONYMOUS = new Caller("anonymous", null);

    public Caller {
        Objects.requireNonNull(actor, "actor");
    }
}
