package dev.securemcp.auth.server;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DemoProfileGuardTest {

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:9000", "http://127.0.0.1:9000", "http://LOCALHOST", "http://localhost/auth"})
    void theLocalStackMayUseTheDemoProfile(String issuer) {
        assertThatCode(() -> DemoProfileGuard.check(URI.create(issuer))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://auth.example.com", "https://localhost:9000", "http://auth.example.com",
            "http://10.0.0.5:9000", "http://localhost.example.com", "http://[::1]:9000", "http://auth-server:9000"})
    void anythingElseRefusesToStart(String issuer) {
        assertThatThrownBy(() -> DemoProfileGuard.check(URI.create(issuer)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("demo profile");
    }
}
