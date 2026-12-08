package dev.securemcp.mcp.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Duration;
import java.util.UUID;

import com.nimbusds.jose.jwk.RSAKey;
import dev.securemcp.mcp.TestAuthorizationServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * The production decoder against the test JWKS endpoint: keys are cached, and a token signed
 * with a key the server has not seen yet (the issuer rotated) makes it fetch the JWKS again.
 * Each test builds its own decoder, so caches and rate limits do not leak between tests.
 * Refetches for unknown kids are rate-limited (docs/adr/0007).
 */
class JwksKeyRotationTest {

    private static final AuthProperties PROPERTIES = new AuthProperties(URI.create(TestAuthorizationServer.RESOURCE),
            URI.create(TestAuthorizationServer.ISSUER), URI.create(TestAuthorizationServer.jwksUri()));

    private final JwtDecoder decoder = new ResourceServerConfiguration().jwtDecoder(PROPERTIES);

    @AfterEach
    void restoreTheOriginalKeySet() {
        TestAuthorizationServer.publish(TestAuthorizationServer.SIGNING_KEY);
    }

    @Test
    void keysAreCachedNotFetchedPerRequest() {
        int before = TestAuthorizationServer.jwksRequests();

        for (int i = 0; i < 5; i++) {
            decoder.decode(TestAuthorizationServer.token("rotation-user", "inventory:read").sign());
        }

        assertThat(TestAuthorizationServer.jwksRequests() - before).isEqualTo(1);
    }

    @Test
    void aNewKeyFromTheIssuerIsPickedUpByItsKid() {
        decoder.decode(TestAuthorizationServer.token("rotation-user", "inventory:read").sign());

        RSAKey next = TestAuthorizationServer.generate("test-key-2");
        TestAuthorizationServer.publish(TestAuthorizationServer.SIGNING_KEY, next);

        assertThat(decoder.decode(TestAuthorizationServer.token("rotation-user", "inventory:read").sign(next))
                .getSubject()).isEqualTo("rotation-user");
    }

    @Test
    void tokensWithRandomKidsCannotMakeTheServerHammerTheJwksEndpoint() {
        // An attacker does not need a valid key to make us call the issuer: any token naming an
        // unknown kid asks for a refetch. Those refetches must be rate-limited.
        decoder.decode(TestAuthorizationServer.token("rotation-user", "inventory:read").sign());
        int before = TestAuthorizationServer.jwksRequests();
        RSAKey stranger = TestAuthorizationServer.generate("stranger");

        for (int i = 0; i < 50; i++) {
            RSAKey withRandomKid = new RSAKey.Builder(stranger).keyID("random-" + UUID.randomUUID()).build();
            String token = TestAuthorizationServer.token("attacker", "inventory:read").sign(withRandomKid);
            assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(BadJwtException.class);
        }

        assertThat(TestAuthorizationServer.jwksRequests() - before).as("JWKS fetches for 50 unknown kids")
                .isLessThanOrEqualTo(2);
    }

    @Test
    void anAttackerSpendingTheRefreshBudgetCannotLockOutValidTokensWhenTheCacheExpires() {
        // Cache expires immediately, so every decode needs a refresh and meets the rate limit.
        JwtDecoder expiring = ResourceServerConfiguration.jwtDecoder(PROPERTIES,
                JwksKeySource.create(PROPERTIES.jwksUri(), Duration.ofMillis(1), Duration.ofSeconds(30)));
        expiring.decode(TestAuthorizationServer.token("rotation-user", "inventory:read").sign());
        RSAKey stranger = TestAuthorizationServer.generate("stranger");
        for (int i = 0; i < 10; i++) {
            String attack = TestAuthorizationServer.token("attacker", "inventory:read")
                    .sign(new RSAKey.Builder(stranger).keyID("random-" + UUID.randomUUID()).build());
            assertThatThrownBy(() -> expiring.decode(attack)).isInstanceOf(BadJwtException.class);
        }

        // The budget is spent, so this refresh is refused; the last fetched keys still answer it.
        assertThat(expiring.decode(TestAuthorizationServer.token("legit-user", "inventory:read").sign()).getSubject())
                .isEqualTo("legit-user");
    }

    @Test
    void aKeyTheIssuerNeverPublishedIsStillRejectedAfterTheRefetch() {
        RSAKey stranger = TestAuthorizationServer.generate("never-published");

        assertThatThrownBy(() -> decoder.decode(
                TestAuthorizationServer.token("rotation-user", "inventory:read").sign(stranger)))
                .isInstanceOf(JwtException.class);
    }
}
