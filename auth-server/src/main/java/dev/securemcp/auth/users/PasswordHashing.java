package dev.securemcp.auth.users;

import java.util.Map;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Argon2id with OWASP's minimum parameters (Password Storage Cheat Sheet): 19 MiB of memory,
 * 2 iterations, 1 degree of parallelism. Recorded in docs/adr/0008.
 *
 * <p>Hashes are stored with an {@code {argon2id}} prefix, so a future algorithm can be added
 * next to it. Stored hashes made with weaker parameters are re-hashed at the user's next
 * successful sign-in ({@link AccountUserDetailsService#updatePassword}).
 */
@Configuration(proxyBeanMethods = false)
public class PasswordHashing {

    static final String ID = "argon2id";
    static final int SALT_BYTES = 16;
    static final int HASH_BYTES = 32;
    static final int PARALLELISM = 1;
    static final int MEMORY_KIB = 19 * 1024;
    static final int ITERATIONS = 2;

    @Bean
    PasswordHashingLimiter passwordHashingLimiter(PasswordHashingLimiter.Settings settings) {
        return new PasswordHashingLimiter(settings);
    }

    /** Argon2id, with at most a configured number of hashes in memory at once. */
    @Bean
    PasswordEncoder passwordEncoder(PasswordHashingLimiter limiter) {
        return new BoundedPasswordEncoder(encoder(), limiter);
    }

    static PasswordEncoder encoder() {
        return new DelegatingPasswordEncoder(ID, Map.of(ID,
                new Argon2PasswordEncoder(SALT_BYTES, HASH_BYTES, PARALLELISM, MEMORY_KIB, ITERATIONS)));
    }
}
