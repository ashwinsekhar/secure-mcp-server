package dev.securemcp.auth.users;

import java.util.Locale;

/**
 * What a user may grant to a client. Only {@link #AUDITOR} and {@link #ADMIN} may grant
 * audit:read (docs/adr/0008); the scope rules themselves arrive with the consent page.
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
