package dev.securemcp.auth.users;

import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * A password encoder whose hashing runs under {@link PasswordHashingLimiter}. Every path that
 * computes a hash goes through here: checking a password, the dummy check Spring Security
 * runs for unknown usernames (so they take as long as known ones), and re-hashing on upgrade.
 * Only {@link #upgradeEncoding}, which reads the stored hash's parameters, is free.
 */
final class BoundedPasswordEncoder implements PasswordEncoder {

    private final PasswordEncoder delegate;
    private final PasswordHashingLimiter limiter;

    BoundedPasswordEncoder(PasswordEncoder delegate, PasswordHashingLimiter limiter) {
        this.delegate = delegate;
        this.limiter = limiter;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return limiter.run(() -> delegate.encode(rawPassword));
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        return limiter.run(() -> delegate.matches(rawPassword, encodedPassword));
    }

    @Override
    public boolean upgradeEncoding(String encodedPassword) {
        return delegate.upgradeEncoding(encodedPassword);
    }
}
