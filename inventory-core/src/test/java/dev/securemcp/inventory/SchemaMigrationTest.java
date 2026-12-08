package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.SQLException;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * The migrations apply cleanly and the database itself enforces the invariants.
 * Uses its own fixture row (rolled back after each test), so it does not depend on demo data.
 */
@RepositoryTest
class SchemaMigrationTest {

    @Autowired
    Flyway flyway;

    @Autowired
    JdbcClient jdbc;

    @BeforeEach
    void insertFixture() {
        jdbc.sql("INSERT INTO warehouses (code, name) VALUES ('TEST-WH', 'Test warehouse')").update();
        jdbc.sql("INSERT INTO items (sku, name, category, unit) VALUES ('TST-000001', 'Test item', 'Test', 'each')")
                .update();
        jdbc.sql("""
                INSERT INTO stock_levels (item_id, warehouse_id, on_hand)
                SELECT i.id, w.id, 10 FROM items i, warehouses w
                WHERE i.sku = 'TST-000001' AND w.code = 'TEST-WH'
                """).update();
    }

    @Test
    void allMigrationsApplyAndValidate() {
        assertThat(flyway.info().pending()).isEmpty();
        assertThat(flyway.validateWithResult().validationSuccessful).isTrue();
    }

    @Test
    void availableIsComputedFromOnHandAndReserved() {
        jdbc.sql("UPDATE stock_levels SET reserved = 4 WHERE item_id = (SELECT id FROM items WHERE sku = 'TST-000001')")
                .update();
        assertThat(jdbc.sql("""
                SELECT available FROM stock_levels WHERE item_id = (SELECT id FROM items WHERE sku = 'TST-000001')
                """).query(Integer.class).single()).isEqualTo(6);
    }

    @Test
    void reservedCannotExceedOnHand() {
        assertThatThrownBy(() -> jdbc.sql("""
                UPDATE stock_levels SET reserved = on_hand + 1
                WHERE item_id = (SELECT id FROM items WHERE sku = 'TST-000001')
                """).update())
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("stock_levels_reserved_within_on_hand");
    }

    @Test
    void onHandCannotGoNegative() {
        assertThatThrownBy(() -> jdbc.sql("""
                UPDATE stock_levels SET on_hand = -1
                WHERE item_id = (SELECT id FROM items WHERE sku = 'TST-000001')
                """).update())
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void skuMustMatchFormat() {
        assertThatThrownBy(() -> jdbc.sql("""
                INSERT INTO items (sku, name, category, unit) VALUES ('not a sku', 'x', 'x', 'each')
                """).update())
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void reservationKeysAreUniquePerClientAndActor() {
        insertReservation("client-a", "user-1", "key-00000001");
        insertReservation("client-b", "user-1", "key-00000001");
        insertReservation("client-a", "user-2", "key-00000001");

        assertThatThrownBy(() -> insertReservation("client-a", "user-1", "key-00000001"))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("reservations_client_actor_key_unique");
    }

    @Test
    void reservationKeysAreUniqueForAnonymousCallersToo() {
        // NULLS NOT DISTINCT: a plain UNIQUE would accept both rows, since NULL <> NULL.
        insertReservation(null, "anonymous", "key-00000001");

        assertThatThrownBy(() -> insertReservation(null, "anonymous", "key-00000001"))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("reservations_client_actor_key_unique");
    }

    @Test
    void reservationKeyFormatIsEnforced() {
        assertThatThrownBy(() -> insertReservation("client-a", "user-1", "bad key!"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private void insertReservation(String clientId, String actor, String key) {
        jdbc.sql("""
                INSERT INTO reservations
                    (client_id, idempotency_key, actor, sku, warehouse_code, quantity, request_hash, result)
                VALUES (:clientId, :key, :actor, 'TST-000001', 'TEST-WH', 1, repeat('a', 64), 'RESERVED')
                """).param("clientId", clientId).param("actor", actor).param("key", key).update();
    }

    @Test
    void auditDetailsMustBeAJsonObject() {
        assertThatThrownBy(() -> jdbc.sql("""
                INSERT INTO audit_events (actor, action, outcome, details) VALUES ('u', 'a', 'FAILED', '[1, 2]')
                """).update())
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void auditEventsRejectUpdate() {
        appendOneAuditEvent();
        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_events SET outcome = 'SUCCESS'").update())
                .satisfies(SchemaMigrationTest::isAppendOnlyRejection);
    }

    @Test
    void auditEventsRejectDelete() {
        appendOneAuditEvent();
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_events").update())
                .satisfies(SchemaMigrationTest::isAppendOnlyRejection);
    }

    @Test
    void auditEventsRejectTruncate() {
        assertThatThrownBy(() -> jdbc.sql("TRUNCATE audit_events").update())
                .satisfies(SchemaMigrationTest::isAppendOnlyRejection);
    }

    /** SQLSTATE 42501 (insufficient_privilege): the same code a missing GRANT would give. */
    private static void isAppendOnlyRejection(Throwable thrown) {
        assertThat(thrown).isInstanceOf(DataAccessException.class)
                .hasRootCauseInstanceOf(SQLException.class)
                .rootCause().hasMessageContaining("append-only");
        assertThat(((SQLException) NestedExceptionUtils.getMostSpecificCause(thrown)).getSQLState()).isEqualTo("42501");
    }

    private void appendOneAuditEvent() {
        jdbc.sql("INSERT INTO audit_events (actor, action, outcome) VALUES ('user-1', 'test', 'DENIED')").update();
    }
}
