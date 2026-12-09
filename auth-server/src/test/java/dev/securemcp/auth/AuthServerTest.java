package dev.securemcp.auth;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

/**
 * The running authorization server over real HTTP, with real Postgres, the demo users, a
 * movable clock and one pre-registered public client. Test classes add their own properties
 * with another {@code @TestPropertySource}.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("demo")
@Import({PostgresTestConfiguration.class, TestClock.Config.class})
@TestPropertySource(properties = {
        "DEMO_CLERK_PASSWORD=" + AuthServerTest.CLERK_PASSWORD,
        "DEMO_AUDITOR_PASSWORD=" + AuthServerTest.AUDITOR_PASSWORD,
        "securemcp.signing-keys.encryption-key=" + AuthServerTest.ENCRYPTION_KEY,
        "securemcp.authorization.issuer=" + AuthServerTest.ISSUER,
        "securemcp.authorization.resources[0]=" + AuthServerTest.RESOURCE,
        "securemcp.authorization.resources[1]=" + AuthServerTest.OTHER_RESOURCE,
        "securemcp.authorization.clients[0].client-id=" + AuthServerTest.CLIENT_ID,
        "securemcp.authorization.clients[0].client-name=Test Client",
        "securemcp.authorization.clients[0].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[0].redirect-uris[1]=http://127.0.0.1/callback"})
public @interface AuthServerTest {

    String CLERK_PASSWORD = "clerk-password-for-tests";
    String AUDITOR_PASSWORD = "auditor-password-for-tests";
    /** Deliberately not the test server's own address: tokens must carry the configured issuer. */
    String ISSUER = "http://localhost:9000";
    String RESOURCE = "http://localhost:8080/mcp";
    String OTHER_RESOURCE = "https://other-mcp.example/mcp";
    /** 32 bytes, base64: the key encryption key for the signing keys. Tests only. */
    String ENCRYPTION_KEY = "dGVzdC1vbmx5LWtleS1lbmNyeXB0aW9uLWtleS0zMmI=";
    String CLIENT_ID = "test-client";
    String REDIRECT_URI = "https://client.example/callback";
}
