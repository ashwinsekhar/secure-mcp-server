package dev.securemcp.auth.keys;

import java.time.Duration;
import java.util.Base64;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Signing key storage and rotation (docs/adr/0008).
 *
 * @param encryptionKey    the key encryption key (KEK): 32 random bytes, base64. Private signing
 *                         keys are stored encrypted under it. No default; generate one with
 *                         {@code openssl rand -base64 32} and keep it out of the database.
 * @param rotationInterval how long a key signs before the next one takes over
 * @param publishAhead     how long a new key is published before it signs: longer than any
 *                         resource server caches the JWKS
 * @param refreshInterval  how often each instance reloads the keys and checks for rotation
 */
@ConfigurationProperties("securemcp.signing-keys")
public record SigningKeyProperties(String encryptionKey, Duration rotationInterval, Duration publishAhead,
        Duration refreshInterval) {

    static final int KEK_BYTES = 32;

    public SigningKeyProperties {
        if (encryptionKey == null || encryptionKey.isBlank()) {
            throw new IllegalArgumentException("securemcp.signing-keys.encryption-key is required: 32 random bytes, "
                    + "base64 (openssl rand -base64 32), e.g. from SECUREMCP_SIGNING_KEYS_ENCRYPTION_KEY");
        }
        byte[] kek;
        try {
            kek = Base64.getDecoder().decode(encryptionKey.strip());
        }
        catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("securemcp.signing-keys.encryption-key is not valid base64");
        }
        if (kek.length != KEK_BYTES) {
            throw new IllegalArgumentException("securemcp.signing-keys.encryption-key must decode to 32 bytes, not "
                    + kek.length);
        }
        if (rotationInterval == null || publishAhead == null || refreshInterval == null
                || !refreshInterval.isPositive() || publishAhead.compareTo(refreshInterval) <= 0
                || rotationInterval.compareTo(publishAhead) <= 0) {
            throw new IllegalArgumentException("securemcp.signing-keys needs 0 < refresh-interval < publish-ahead "
                    + "< rotation-interval");
        }
    }

    byte[] kek() {
        return Base64.getDecoder().decode(encryptionKey.strip());
    }

    @Override
    public String toString() {
        return "SigningKeyProperties[encryptionKey=<hidden>, rotationInterval=" + rotationInterval
                + ", publishAhead=" + publishAhead + ", refreshInterval=" + refreshInterval + "]";
    }
}
