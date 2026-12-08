package dev.securemcp.mcp.caller;

import java.util.Objects;

/**
 * Who is calling: the user ({@code actor}, the token subject) and the OAuth client acting
 * for them ({@code clientId}, null when unknown). Used for audit events and to scope
 * idempotency keys.
 */
public record Caller(String actor, String clientId) {

    /** Recorded only if a tool fails before it knows who called (a wiring bug: every /mcp call is authenticated). */
    public static final Caller UNKNOWN = new Caller("unknown", null);

    public Caller {
        Objects.requireNonNull(actor, "actor");
    }
}
