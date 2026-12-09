package dev.securemcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

/**
 * The per-address limit, in its own application context: every test request comes from
 * 127.0.0.1, so tripping it would affect any other test sharing the context.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.login.max-failures-per-address=4",
        "securemcp.login.failures-before-username-slowdown=100"})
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
