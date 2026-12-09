package dev.securemcp.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;

/** Sign-in end to end: real HTTP, real Postgres, the demo users from "environment" passwords. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "DEMO_CLERK_PASSWORD=clerk-password-for-tests",
        "DEMO_AUDITOR_PASSWORD=auditor-password-for-tests",
        // High enough that the per-address limit never trips here (see SignInAddressThrottleTest).
        "securemcp.login.max-failures-per-address=1000",
        "securemcp.login.failures-before-username-slowdown=3",
        "securemcp.login.username-interval=10s"})
@ActiveProfiles("demo")
@Import({PostgresTestConfiguration.class, TestClock.Config.class})
class SignInTest {

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TestClock clock;

    @Test
    void demoUsersAreCreatedInTheAuthSchemaWithArgon2idHashes() {
        List<Map<String, Object>> users = jdbc.sql(
                "SELECT username, role, password_hash FROM auth.users WHERE username LIKE 'demo-%' ORDER BY username")
                .query().listOfRows();

        assertThat(users).extracting(row -> row.get("username") + ":" + row.get("role"))
                .containsExactly("demo-auditor:auditor", "demo-clerk:user");
        assertThat(users).allSatisfy(row -> assertThat((String) row.get("password_hash"))
                .startsWith("{argon2id}$argon2id$v=19$m=19456,t=2,p=1$")
                .doesNotContain("password-for-tests"));
    }

    @Test
    void usersLiveInTheirOwnSchema() {
        assertThat(jdbc.sql("SELECT table_schema FROM information_schema.tables WHERE table_name = 'users'")
                .query(String.class).list()).containsExactly("auth");
    }

    @Test
    void theRightPasswordSignsIn() throws Exception {
        Browser browser = new Browser(port);
        browser.get("/login");
        String before = browser.cookie("AUTHSESSION");

        HttpResponse<String> response = browser.signIn("demo-clerk", "clerk-password-for-tests");

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location")).hasValueSatisfying(
                location -> assertThat(location).endsWith("/account"));
        // A new session id at sign-in (session fixation).
        assertThat(browser.cookie("AUTHSESSION")).isNotNull().isNotEqualTo(before);
        assertThat(browser.get("/account").body()).contains("demo-clerk").contains("user");
    }

    @Test
    void usernamesAreCaseInsensitive() throws Exception {
        assertThat(new Browser(port).signIn("  Demo-Auditor ", "auditor-password-for-tests").headers()
                .firstValue("Location")).hasValueSatisfying(location -> assertThat(location).endsWith("/account"));
    }

    @Test
    void theSessionCookieIsHttpOnlyAndSameSiteLax() throws Exception {
        HttpResponse<String> page = new Browser(port).get("/login");

        assertThat(page.headers().allValues("Set-Cookie")).singleElement().asString()
                .startsWith("AUTHSESSION=").contains("HttpOnly").contains("SameSite=Lax");
    }

    @Test
    void aWrongPasswordAndAnUnknownUserLookTheSame() throws Exception {
        HttpResponse<String> wrongPassword = new Browser(port).signIn("demo-auditor", "not-the-password");
        HttpResponse<String> unknownUser = new Browser(port).signIn("nobody-" + System.nanoTime(), "not-the-password");

        assertThat(wrongPassword.statusCode()).isEqualTo(302);
        assertThat(unknownUser.statusCode()).isEqualTo(302);
        assertThat(wrongPassword.headers().firstValue("Location"))
                .isEqualTo(unknownUser.headers().firstValue("Location"))
                .hasValueSatisfying(location -> assertThat(location).endsWith("/login?error"));
    }

    @Test
    void aUsernameThatKeepsFailingIsSlowedDownButNotLockedOut() throws Exception {
        // demo-auditor is not used by the other tests' failures.
        Browser attacker = new Browser(port);
        for (int i = 0; i < 3; i++) {
            attacker.signIn("demo-auditor", "guess-" + i);
        }

        // Throttled: refused before the password is checked, even the right one.
        HttpResponse<String> throttled = new Browser(port).signIn("demo-auditor", "auditor-password-for-tests");
        assertThat(throttled.statusCode()).isEqualTo(429);
        assertThat(throttled.headers().firstValue("Retry-After")).hasValue("10");
        assertThat(throttled.body()).contains("Too many sign-in attempts");

        // Not a lockout: after the interval the real user gets in.
        clock.advance(Duration.ofSeconds(10));
        HttpResponse<String> later = new Browser(port).signIn("demo-auditor", "auditor-password-for-tests");
        assertThat(later.headers().firstValue("Location"))
                .hasValueSatisfying(location -> assertThat(location).endsWith("/account"));
    }

    @Test
    void signInNeedsTheCsrfToken() throws Exception {
        Browser browser = new Browser(port);
        browser.get("/login");

        HttpResponse<String> response = browser.post("/login",
                Map.of("username", "demo-clerk", "password", "clerk-password-for-tests"));

        assertThat(response.statusCode()).isEqualTo(403);
    }

    @Test
    void pagesCannotBeFramedAndLoadNothingFromElsewhere() throws Exception {
        HttpResponse<String> page = new Browser(port).get("/login");

        assertThat(page.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(csp -> assertThat(csp)
                .contains("default-src 'none'").contains("frame-ancestors 'none'"));
        assertThat(page.headers().firstValue("X-Frame-Options")).hasValue("DENY");
        assertThat(page.headers().firstValue("Referrer-Policy")).hasValue("no-referrer");
    }

    @Test
    void theAccountPageNeedsASignIn() throws Exception {
        HttpResponse<String> response = new Browser(port).get("/account");

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location"))
                .hasValueSatisfying(location -> assertThat(location).endsWith("/login"));
    }

    @Test
    void healthIsPublic() throws Exception {
        assertThat(new Browser(port).get("/actuator/health").statusCode()).isEqualTo(200);
    }
}
