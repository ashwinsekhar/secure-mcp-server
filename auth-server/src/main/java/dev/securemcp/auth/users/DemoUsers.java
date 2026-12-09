package dev.securemcp.auth.users;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Demo profile only: creates (or resets) the demo users at startup, with passwords from the
 * environment, never from the repository. Outside the demo profile no user is created; users
 * are provisioned on purpose.
 */
@Component
@Profile("demo")
class DemoUsers implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoUsers.class);

    /** Shorter demo passwords would set a bad example; the .env.example values are longer. */
    static final int MIN_PASSWORD_LENGTH = 12;

    private final Settings settings;
    private final UserRepository users;
    private final PasswordEncoder passwords;

    DemoUsers(Settings settings, UserRepository users, PasswordEncoder passwords) {
        this.settings = settings;
        this.users = users;
        this.passwords = passwords;
        validate(settings);
    }

    @Override
    public void run(ApplicationArguments args) {
        for (DemoUser user : settings.users()) {
            users.upsert(user.username(), passwords.encode(user.password()), user.role());
            log.info("Demo user {} ({}) is ready", user.username(), user.role().dbValue());
        }
    }

    /** Fails startup, before anything is written, if a demo password is missing or short. */
    static void validate(Settings settings) {
        if (settings.users() == null || settings.users().isEmpty()) {
            throw new IllegalStateException("securemcp.demo.users is empty");
        }
        for (DemoUser user : settings.users()) {
            if (user.password() == null || user.password().length() < MIN_PASSWORD_LENGTH) {
                throw new IllegalStateException("Demo user " + user.username() + " needs a password of at least "
                        + MIN_PASSWORD_LENGTH + " characters from the environment (see .env.example)");
            }
        }
    }

    @ConfigurationProperties("securemcp.demo")
    record Settings(List<DemoUser> users) {
    }

    record DemoUser(String username, Role role, String password) {

        @Override
        public String toString() {
            return "DemoUser[" + username + ", " + role + "]";
        }
    }
}
