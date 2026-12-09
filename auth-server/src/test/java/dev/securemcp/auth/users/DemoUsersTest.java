package dev.securemcp.auth.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import dev.securemcp.auth.users.DemoUsers.DemoUser;
import dev.securemcp.auth.users.DemoUsers.Settings;
import org.junit.jupiter.api.Test;

class DemoUsersTest {

    @Test
    void aMissingPasswordFailsStartup() {
        // ${DEMO_CLERK_PASSWORD:} resolves to "" when the variable is not set.
        assertThatThrownBy(() -> DemoUsers.validate(new Settings(List.of(new DemoUser("demo-clerk", Role.USER, "")))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("demo-clerk")
                .hasMessageContaining(".env.example");
    }

    @Test
    void aShortPasswordFailsStartup() {
        assertThatThrownBy(() -> DemoUsers.validate(
                new Settings(List.of(new DemoUser("demo-clerk", Role.USER, "short")))))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void passwordsNeverAppearInLogsOrErrors() {
        DemoUser user = new DemoUser("demo-clerk", Role.USER, "a-very-secret-password");
        assertThat(user.toString()).doesNotContain("a-very-secret-password");
    }

    @Test
    void longEnoughPasswordsPass() {
        assertThatCode(() -> DemoUsers.validate(
                new Settings(List.of(new DemoUser("demo-clerk", Role.USER, "twelve-chars")))))
                .doesNotThrowAnyException();
    }
}
