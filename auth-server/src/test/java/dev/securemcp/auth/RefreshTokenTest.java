package dev.securemcp.auth;

import static dev.securemcp.auth.OAuthClient.authorize;
import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.securemcp.auth.server.RefreshTokenHistory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.json.JsonMapper;

/**
 * Refresh tokens for public clients: rotation on every use, reuse revoking the family, the
 * resource bound at sign-in, and the 7-day idle and 30-day absolute limits. Its own context,
 * with a second client.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.authorization.refresh-token-idle-timeout=7d",
        "securemcp.authorization.refresh-token-max-lifetime=30d",
        // The same first client as every test, plus a second one.
        "securemcp.authorization.clients[0].client-id=" + AuthServerTest.CLIENT_ID,
        "securemcp.authorization.clients[0].redirect-uris[0]=" + AuthServerTest.REDIRECT_URI,
        "securemcp.authorization.clients[1].client-id=" + RefreshTokenTest.OTHER_CLIENT,
        "securemcp.authorization.clients[1].redirect-uris[0]=https://other-client.example/callback"})
class RefreshTokenTest {

    static final String OTHER_CLIENT = "other-client";

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    RefreshTokenHistory history;

    private record Tokens(String access, String refresh) {
    }

    @Test
    void eachRefreshIssuesANewAccessTokenAndANewRefreshToken() throws Exception {
        Tokens first = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        Tokens second = tokens(refresh(first.refresh()));

        assertThat(second.refresh()).isNotEqualTo(first.refresh());
        JWTClaimsSet before = claims(first.access());
        JWTClaimsSet after = claims(second.access());
        assertThat(after.getSubject()).isEqualTo(before.getSubject());
        assertThat(after.getAudience()).containsExactly(AuthServerTest.RESOURCE);
        assertThat(after.getStringClaim("client_id")).isEqualTo(AuthServerTest.CLIENT_ID);
        assertThat(after.getStringClaim("scope")).isEqualTo("inventory:read");
        assertThat(after.getJWTID()).isNotEqualTo(before.getJWTID());
    }

    @Test
    void aSpentRefreshTokenPresentedAgainRevokesTheWholeFamilyAndNothingElse() throws Exception {
        Tokens stolen = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        Tokens bystander = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        Tokens rotated = tokens(refresh(stolen.refresh()));

        HttpResponse<String> replay = refresh(stolen.refresh());

        assertThat(replay.statusCode()).isEqualTo(400);
        assertThat(json(replay)).containsEntry("error", "invalid_grant");
        // The legitimate holder's newer token is revoked too: there is no telling who is who.
        assertThat(json(refresh(rotated.refresh()))).containsEntry("error", "invalid_grant");
        assertThat(jdbc.sql("SELECT count(*) FROM oauth2_authorization WHERE refresh_token_value = :token")
                .param("token", rotated.refresh()).query(Long.class).single()).isZero();
        // Another sign-in by the same user and client is a different family.
        assertThat(refresh(bystander.refresh()).statusCode()).isEqualTo(200);
    }

    @Test
    void onlyAHashOfASpentTokenIsKept() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        refresh(tokens.refresh());

        Long matches = jdbc.sql("SELECT count(*) FROM refresh_token_history WHERE token_hash = sha256(convert_to(:t, 'UTF8'))")
                .param("t", tokens.refresh()).query(Long.class).single();
        Long plain = jdbc.sql("SELECT count(*) FROM refresh_token_history WHERE position(convert_to(:t, 'UTF8') IN token_hash) > 0")
                .param("t", tokens.refresh()).query(Long.class).single();

        assertThat(matches).isEqualTo(1);
        assertThat(plain).isZero();
    }

    @Test
    void theResourceMustBeTheOneBoundAtSignInAndARefusalSpendsNothing() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        HttpResponse<String> missing = refresh(tokens.refresh(), Map.of("resource", ""));
        HttpResponse<String> other = refresh(tokens.refresh(), Map.of("resource", AuthServerTest.OTHER_RESOURCE));

        assertThat(json(missing)).containsEntry("error", "invalid_target");
        assertThat(json(other)).containsEntry("error", "invalid_target");
        assertThat(refresh(tokens.refresh()).statusCode()).isEqualTo(200);
    }

    @Test
    void anotherClientCannotUseTheRefreshToken() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        HttpResponse<String> other = refresh(tokens.refresh(), Map.of("client_id", OTHER_CLIENT));
        HttpResponse<String> unknown = refresh(tokens.refresh(), Map.of("client_id", "no-such-client"));

        assertThat(other.statusCode()).isBetween(400, 401);
        assertThat(json(other).get("error")).isIn("invalid_client", "invalid_grant");
        assertThat(unknown.statusCode()).isEqualTo(401);
        assertThat(json(unknown)).containsEntry("error", "invalid_client");
        assertThat(refresh(tokens.refresh()).statusCode()).as("still the owner's").isEqualTo(200);
    }

    @Test
    void anUnknownRefreshTokenIsRefused() throws Exception {
        HttpResponse<String> response = refresh("not-a-token");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(json(response)).containsEntry("error", "invalid_grant");
    }

    @Test
    void aRefreshTokenUnusedForTheIdleTimeoutExpires() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        age(tokens.refresh(), Duration.ofDays(7).minusHours(1));
        Tokens refreshed = tokens(refresh(tokens.refresh()));

        age(refreshed.refresh(), Duration.ofDays(7).plusHours(1));
        HttpResponse<String> expired = refresh(refreshed.refresh());

        assertThat(expired.statusCode()).isEqualTo(400);
        assertThat(json(expired)).containsEntry("error", "invalid_grant");
    }

    @Test
    void aRefreshNearTheEndOfTheFamilyGetsATokenCappedAtTheMaximumLifetime() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        ageSignIn(tokens.refresh(), Duration.ofDays(24));

        Tokens refreshed = tokens(refresh(tokens.refresh()));

        // Signed in 24 days ago: the new token would last 7 days, but the family ends in 6.
        Instant expiresAt = jdbc.sql("SELECT refresh_token_expires_at FROM oauth2_authorization WHERE refresh_token_value = :t")
                .param("t", refreshed.refresh()).query(OffsetDateTime.class).single().toInstant();
        assertThat(Duration.between(Instant.now(), expiresAt)).isBetween(Duration.ofDays(6).minusMinutes(5),
                Duration.ofDays(6).plusMinutes(5));
    }

    @Test
    void aFamilyOlderThanTheMaximumLifetimeIsRefusedEvenWithAnUnexpiredToken() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        // Only the sign-in is moved back: the refresh token itself has not expired.
        ageSignIn(tokens.refresh(), Duration.ofDays(30).plusHours(1));

        HttpResponse<String> tooOld = refresh(tokens.refresh());

        assertThat(tooOld.statusCode()).isEqualTo(400);
        assertThat(json(tooOld)).containsEntry("error", "invalid_grant");
    }

    @Test
    void aDisabledUserCannotRefresh() throws Exception {
        Tokens tokens = signIn("demo-auditor", AuthServerTest.AUDITOR_PASSWORD);
        jdbc.sql("UPDATE users SET enabled = false WHERE username = 'demo-auditor'").update();
        try {
            HttpResponse<String> response = refresh(tokens.refresh());

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(json(response)).containsEntry("error", "invalid_grant");
        }
        finally {
            jdbc.sql("UPDATE users SET enabled = true WHERE username = 'demo-auditor'").update();
        }
    }

    @Test
    void spentTokenHashesArePrunedOnceTheirFamilyCouldNotBeAlive() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        refresh(tokens.refresh());
        jdbc.sql("UPDATE refresh_token_history SET rotated_at = rotated_at - interval '31 days'"
                + " WHERE token_hash = sha256(convert_to(:t, 'UTF8'))").param("t", tokens.refresh()).update();

        history.prune();

        assertThat(jdbc.sql("SELECT count(*) FROM refresh_token_history WHERE token_hash = sha256(convert_to(:t, 'UTF8'))")
                .param("t", tokens.refresh()).query(Long.class).single()).isZero();
    }

    // --- revocation (RFC 7009) -------------------------------------------------------------------

    @Test
    void revokingARefreshTokenEndsItsFamily() throws Exception {
        Tokens first = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        Tokens second = tokens(refresh(first.refresh()));
        String family = familyOf(second.refresh());

        HttpResponse<String> response = revoke(second.refresh(), AuthServerTest.CLIENT_ID);

        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(json(refresh(second.refresh()))).containsEntry("error", "invalid_grant");
        assertThat(jdbc.sql("SELECT count(*) FROM oauth2_authorization WHERE id = :id").param("id", family)
                .query(Long.class).single()).isZero();
    }

    @Test
    void aClientCannotRevokeAnotherClientsToken() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        HttpResponse<String> response = revoke(tokens.refresh(), OTHER_CLIENT);

        assertThat(response.statusCode()).isNotEqualTo(200);
        assertThat(json(response)).containsEntry("error", "invalid_client");
        // The owner's token still works.
        assertThat(refresh(tokens.refresh()).statusCode()).isEqualTo(200);
    }

    @Test
    void revokingAnUnknownTokenSucceedsAsTheRfcRequires() throws Exception {
        assertThat(revoke("no-such-token", AuthServerTest.CLIENT_ID).statusCode()).isEqualTo(200);
    }

    @Test
    void revocationNeedsAKnownClient() throws Exception {
        Tokens tokens = signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);

        assertThat(revoke(tokens.refresh(), "no-such-client").statusCode()).isEqualTo(401);
        assertThat(new Browser(port).post("/oauth2/revoke", Map.of("token", tokens.refresh())).statusCode())
                .isEqualTo(401);
        assertThat(refresh(tokens.refresh()).statusCode()).isEqualTo(200);
    }

    // --- helpers -------------------------------------------------------------------------------

    private Tokens signIn(String username, String password) throws Exception {
        Browser browser = new Browser(port);
        browser.signIn(username, password);
        String verifier = verifier();
        String code = query(location(authorize(browser, authorizePath(authorizeParameters(verifier))))).get("code");
        return tokens(browser.post("/oauth2/token", tokenParameters(code, verifier)));
    }

    /** Moves only the sign-in (the authorization code that started the family) back in time. */
    private void ageSignIn(String refreshToken, Duration elapsed) {
        int updated = jdbc.sql("""
                        UPDATE oauth2_authorization
                        SET authorization_code_issued_at = authorization_code_issued_at - :seconds * interval '1 second',
                            authorization_code_expires_at = authorization_code_expires_at - :seconds * interval '1 second'
                        WHERE refresh_token_value = :t""")
                .param("seconds", elapsed.toSeconds())
                .param("t", refreshToken)
                .update();
        assertThat(updated).isEqualTo(1);
    }

    /**
     * Moves a family back in time, as if the given time had passed since sign-in and since its
     * refresh token was issued. Spring Authorization Server timestamps codes on the system
     * clock, so time is moved in the data, not on a test clock.
     */
    private void age(String refreshToken, Duration elapsed) {
        int updated = jdbc.sql("""
                        UPDATE oauth2_authorization
                        SET authorization_code_issued_at = authorization_code_issued_at - :seconds * interval '1 second',
                            authorization_code_expires_at = authorization_code_expires_at - :seconds * interval '1 second',
                            refresh_token_issued_at = refresh_token_issued_at - :seconds * interval '1 second',
                            refresh_token_expires_at = refresh_token_expires_at - :seconds * interval '1 second'
                        WHERE refresh_token_value = :t""")
                .param("seconds", elapsed.toSeconds())
                .param("t", refreshToken)
                .update();
        assertThat(updated).isEqualTo(1);
    }

    private HttpResponse<String> revoke(String token, String clientId) throws Exception {
        return new Browser(port).post("/oauth2/revoke", Map.of("token", token, "client_id", clientId));
    }

    private String familyOf(String refreshToken) {
        return jdbc.sql("SELECT id FROM oauth2_authorization WHERE refresh_token_value = :t")
                .param("t", refreshToken).query(String.class).single();
    }

    private HttpResponse<String> refresh(String refreshToken) throws Exception {
        return refresh(refreshToken, Map.of());
    }

    /** A refresh request; overrides with an empty value remove the parameter. */
    private HttpResponse<String> refresh(String refreshToken, Map<String, String> overrides) throws Exception {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", refreshToken);
        form.put("client_id", AuthServerTest.CLIENT_ID);
        form.put("resource", AuthServerTest.RESOURCE);
        overrides.forEach((name, value) -> {
            if (value.isEmpty()) {
                form.remove(name);
            }
            else {
                form.put(name, value);
            }
        });
        return new Browser(port).post("/oauth2/token", form);
    }

    private static Tokens tokens(HttpResponse<String> response) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        Map<String, Object> body = json(response);
        assertThat(body).containsKeys("access_token", "refresh_token");
        return new Tokens((String) body.get("access_token"), (String) body.get("refresh_token"));
    }

    private static JWTClaimsSet claims(String jwt) throws Exception {
        return SignedJWT.parse(jwt).getJWTClaimsSet();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(HttpResponse<String> response) {
        return JSON.readValue(response.body(), Map.class);
    }
}
