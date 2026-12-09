package dev.securemcp.auth.users;

import java.util.Locale;
import java.util.UUID;

/** A row of auth.users. {@code id} becomes the token's "sub". */
public record UserAccount(UUID id, String username, String passwordHash, Role role, boolean enabled) {

    /** Sign-in is case-insensitive: usernames are stored, looked up and throttled lower-case. */
    public static String normalize(String username) {
        return username == null ? "" : username.strip().toLowerCase(Locale.ROOT);
    }
}
