package dev.securemcp.auth.keys;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import dev.securemcp.auth.server.AuthorizationServerProperties;
import org.junit.jupiter.api.Test;

class SigningKeyConfigurationTest {

    @Test
    void aKeyMustStayPublishedUntilEveryTokenItSignedHasExpired() {
        // A previous key is unpublished one rotation interval after it stopped signing.
        SigningKeyProperties keys = new SigningKeyProperties(Base64.getEncoder().encodeToString(new byte[32]),
                Duration.ofMinutes(30), Duration.ofMinutes(10), Duration.ofMinutes(5));
        AuthorizationServerProperties authorization = new AuthorizationServerProperties(
                URI.create("https://auth.example"), List.of(URI.create("https://mcp.example/mcp")),
                Duration.ofMinutes(30), Duration.ofSeconds(60), Duration.ofDays(7), Duration.ofDays(30), List.of());

        assertThatThrownBy(() -> new SigningKeyConfiguration().signingKeys(null, keys, authorization,
                Clock.systemUTC(), null)).hasMessageContaining("rotation-interval must be longer than access-token-ttl");
    }
}
