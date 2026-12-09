package dev.securemcp.auth.keys;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
class SigningKeyRepository {

    /** Serialises rotation across every auth-server instance ("SIGNKEYS" in ASCII). */
    static final long ROTATION_LOCK = 0x5349474E4B455953L;

    enum State {
        NEXT, CURRENT, PREVIOUS, RETIRED;

        String dbValue() {
            return name().toLowerCase(Locale.ROOT);
        }

        static State fromDb(String value) {
            return valueOf(value.toUpperCase(Locale.ROOT));
        }
    }

    record StoredKey(String kid, State state, String publicJwk, byte[] privateKey, String kekId, Instant createdAt,
            Instant activatedAt) {
    }

    private static final RowMapper<StoredKey> MAPPER = (rs, rowNum) -> new StoredKey(rs.getString("kid"),
            State.fromDb(rs.getString("state")), rs.getString("public_jwk"), rs.getBytes("private_key"),
            rs.getString("kek_id"), instant(rs.getObject("created_at", OffsetDateTime.class)),
            instant(rs.getObject("activated_at", OffsetDateTime.class)));

    private final JdbcClient jdbc;

    SigningKeyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** Blocks until no other transaction holds the rotation lock; released at commit. */
    void lockForRotation() {
        jdbc.sql("SELECT pg_advisory_xact_lock(:lock)").param("lock", ROTATION_LOCK).query().singleRow();
    }

    /** The next, current and previous keys that exist. */
    Map<State, StoredKey> findLive() {
        Map<State, StoredKey> live = new EnumMap<>(State.class);
        jdbc.sql("""
                        SELECT kid, state, public_jwk, private_key, kek_id, created_at, activated_at
                        FROM signing_keys WHERE state <> 'retired'""")
                .query(MAPPER).list().forEach(key -> live.put(key.state(), key));
        return live;
    }

    void insert(StoredKey key) {
        jdbc.sql("""
                        INSERT INTO signing_keys (kid, state, algorithm, public_jwk, private_key, kek_id, created_at,
                                                  activated_at)
                        VALUES (:kid, :state, 'RS256', :publicJwk, :privateKey, :kekId, :createdAt, :activatedAt)""")
                .param("kid", key.kid())
                .param("state", key.state().dbValue())
                .param("publicJwk", key.publicJwk())
                .param("privateKey", key.privateKey())
                .param("kekId", key.kekId())
                .param("createdAt", timestamp(key.createdAt()))
                .param("activatedAt", timestamp(key.activatedAt()))
                .update();
    }

    /** next -> current: it signs from now on. */
    void activate(String kid, Instant now) {
        transition(kid, "UPDATE signing_keys SET state = 'current', activated_at = :now WHERE kid = :kid AND state = 'next'",
                now);
    }

    /** current -> previous: it stops signing but stays published. */
    void deactivate(String kid, Instant now) {
        transition(kid,
                "UPDATE signing_keys SET state = 'previous', deactivated_at = :now WHERE kid = :kid AND state = 'current'",
                now);
    }

    /** previous -> retired: unpublished, and the private key is erased. */
    void retire(String kid, Instant now) {
        transition(kid, """
                UPDATE signing_keys SET state = 'retired', retired_at = :now, private_key = NULL
                WHERE kid = :kid AND state = 'previous'""", now);
    }

    private void transition(String kid, String update, Instant now) {
        // Only called during rotation, under the lock: anything else means the table changed under us.
        if (jdbc.sql(update).param("kid", kid).param("now", timestamp(now)).update() != 1) {
            throw new IllegalStateException("Signing key " + kid + " was not in the expected state");
        }
    }

    private static Instant instant(OffsetDateTime value) {
        return value == null ? null : value.toInstant();
    }

    private static OffsetDateTime timestamp(Instant value) {
        return value == null ? null : OffsetDateTime.ofInstant(value, ZoneOffset.UTC);
    }
}
