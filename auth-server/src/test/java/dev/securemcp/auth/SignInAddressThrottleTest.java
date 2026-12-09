package dev.securemcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/**
 * The per-address limit, in its own application context: every test request comes from
 * 127.0.0.1, so tripping it would affect any other test sharing the context.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "DEMO_CLERK_PASSWORD=clerk-password-for-tests",
        "DEMO_AUDITOR_PASSWORD=auditor-password-for-tests",
        "securemcp.login.max-failures-per-address=4",
        "securemcp.login.failures-before-username-slowdown=100"})
@ActiveProfiles("demo")
@Import({PostgresTestConfiguration.class, TestClock.Config.class})
class SignInAddressThrottleTest {

    @LocalServerPort
    int port;

    @Test
    void anAddressTryingManyUsernamesIsRefused() throws Exception {
        for (int i = 0; i < 4; i++) {
            assertThat(new Browser(port).signIn("guess-" + i, "password").statusCode()).isEqualTo(302);
        }

        HttpResponse<String> next = new Browser(port).signIn("demo-clerk", "clerk-password-for-tests");

        assertThat(next.statusCode()).isEqualTo(429);
        assertThat(next.headers().firstValue("Retry-After")).isPresent();
    }
}
