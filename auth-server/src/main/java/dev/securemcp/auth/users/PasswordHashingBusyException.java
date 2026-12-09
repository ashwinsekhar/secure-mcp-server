package dev.securemcp.auth.users;

import org.springframework.security.authentication.AuthenticationServiceException;

/**
 * Every password-hashing slot was taken for the whole wait. The password was not evaluated,
 * so this is a 503 (try again shortly), not a failed sign-in, and it is not counted against
 * the address or the username.
 */
public final class PasswordHashingBusyException extends AuthenticationServiceException {

    public PasswordHashingBusyException() {
        super("Password hashing is at capacity");
    }

    /** True if the exception, or anything that caused it, is this one. */
    public static boolean isCause(Throwable exception) {
        for (Throwable t = exception; t != null; t = t.getCause()) {
            if (t instanceof PasswordHashingBusyException) {
                return true;
            }
        }
        return false;
    }
}
