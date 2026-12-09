package dev.securemcp.auth.keys;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.Base64;

import org.junit.jupiter.api.Test;

class SigningKeyPropertiesTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private static final Duration DAY = Duration.ofDays(1);

    @Test
    void theEncryptionKeyIsRequired() {
        assertThatThrownBy(() -> settings(null)).hasMessageContaining("encryption-key is required");
        assertThatThrownBy(() -> settings(" ")).hasMessageContaining("encryption-key is required");
    }

    @Test
    void theEncryptionKeyMustBe32BytesOfBase64() {
        assertThatThrownBy(() -> settings("not base64!")).hasMessageContaining("not valid base64");
        assertThatThrownBy(() -> settings(Base64.getEncoder().encodeToString(new byte[16])))
                .hasMessageContaining("32 bytes, not 16");
    }

    @Test
    void theNextKeyIsPublishedLongerThanTheReloadIntervalAndShorterThanItsTurn() {
        assertThatThrownBy(() -> new SigningKeyProperties(KEY, Duration.ofDays(30), Duration.ofMinutes(5),
                Duration.ofMinutes(5))).hasMessageContaining("refresh-interval < publish-ahead < rotation-interval");
        assertThatThrownBy(() -> new SigningKeyProperties(KEY, DAY, DAY, Duration.ofMinutes(5)))
                .hasMessageContaining("refresh-interval < publish-ahead < rotation-interval");
    }

    @Test
    void theEncryptionKeyIsNeverPrinted() {
        assertThat(settings(KEY).toString()).doesNotContain(KEY).contains("<hidden>");
    }

    private static SigningKeyProperties settings(String key) {
        return new SigningKeyProperties(key, Duration.ofDays(30), DAY, Duration.ofMinutes(5));
    }
}
