package dev.securemcp.auth.server;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Repository;

/**
 * Hashes of refresh tokens that have been spent (rotated away), so a second use can be
 * recognised. The tokens themselves are never stored here.
 */
@Repository
public class RefreshTokenHistory {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenHistory.class);

    private final JdbcClient jdbc;
    private final Clock clock;
    private final AuthorizationServerProperties settings;

    RefreshTokenHistory(JdbcClient jdbc, Clock clock, AuthorizationServerProperties settings) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.settings = settings;
    }

    void recordSpent(String token, String authorizationId) {
        jdbc.sql("""
                        INSERT INTO refresh_token_history (token_hash, authorization_id, rotated_at)
                        VALUES (:hash, :authorization, :now) ON CONFLICT (token_hash) DO NOTHING""")
                .param("hash", hash(token))
                .param("authorization", authorizationId)
                .param("now", OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC))
                .update();
    }

    /** The authorization a spent token belonged to, if it is one. */
    Optional<String> authorizationOfSpent(String token) {
        return jdbc.sql("SELECT authorization_id FROM refresh_token_history WHERE token_hash = :hash")
                .param("hash", hash(token))
                .query(String.class)
                .optional();
    }

    /** Hourly: a spent token older than the maximum lifetime could not be valid anyway. */
    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    public void prune() {
        Instant cutoff = clock.instant().minus(settings.refreshTokenMaxLifetime());
        int deleted = jdbc.sql("DELETE FROM refresh_token_history WHERE rotated_at < :cutoff")
                .param("cutoff", OffsetDateTime.ofInstant(cutoff, ZoneOffset.UTC))
                .update();
        if (deleted > 0) {
            log.info("Pruned {} spent refresh token hashes older than {}", deleted, cutoff);
        }
    }

    static byte[] hash(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
