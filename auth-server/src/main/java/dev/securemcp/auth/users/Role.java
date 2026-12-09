package dev.securemcp.auth.users;

import java.util.Locale;

/**
 * A user's role decides which scopes they may grant a client: only {@link #AUDITOR} and
 * {@link #ADMIN} may grant audit:read (dev.securemcp.auth.server.Scopes#grantableBy, docs/adr/0008).
 */
public enum Role {
    USER, AUDITOR, ADMIN;

    /** The value stored in auth.users.role. */
    public String dbValue() {
        return name().toLowerCase(Locale.ROOT);
    }

    public static Role fromDb(String value) {
        return valueOf(value.toUpperCase(Locale.ROOT));
    }
}
