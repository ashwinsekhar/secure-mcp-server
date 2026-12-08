package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

/** The idempotency rules of docs/adr/0004, one per test. TL-2001 is seeded with 25 in NORTH. */
@RepositoryTest
class ReservationServiceTest {

    private static final String KEY = "order-1234-line-1";

    @Autowired
    ReservationService service;

    @Autowired
    StockLevelRepository stock;

    @Autowired
    AuditEventRepository audit;

    @Autowired
    JdbcClient jdbc;

    private static ReservationRequest request(String actor, String clientId, String key, String sku,
            String warehouse, int quantity) {
        return new ReservationRequest(actor, clientId, key, sku, warehouse, quantity);
    }

    private static ReservationRequest tenHammers() {
        return request("user-1", "client-a", KEY, "TL-2001", "NORTH", 10);
    }

    @Test
    void reservesStockAndRecordsTheKeyAndAnAuditEvent() {
        ReservationOutcome outcome = service.reserve(tenHammers());

        assertThat(outcome).isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed -> {
            assertThat(completed.replayed()).isFalse();
            assertThat(completed.reservation().result()).isEqualTo(ReservationResult.RESERVED);
            assertThat(completed.reservation().quantity()).isEqualTo(10);
            assertThat(completed.reservation().createdAt()).isNotNull();
        });
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(10);
        assertThat(reservationRows(KEY)).isEqualTo(1);

        AuditEvent event = audit.findPage("user-1", null, 1).getFirst();
        assertThat(event.action()).isEqualTo("reserve_stock");
        assertThat(event.target()).isEqualTo("TL-2001@NORTH");
        assertThat(event.clientId()).isEqualTo("client-a");
        assertThat(event.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(event.detailsJson()).contains("\"result\": \"RESERVED\"", "\"replayed\": false",
                "\"idempotency_key\": \"" + KEY + "\"");
    }

    @Test
    void sameKeyAndSameRequestReturnsTheOriginalResultWithoutReservingAgain() {
        ReservationOutcome.Completed first = (ReservationOutcome.Completed) service.reserve(tenHammers());
        ReservationOutcome second = service.reserve(tenHammers());

        assertThat(second).isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed -> {
            assertThat(completed.replayed()).isTrue();
            assertThat(completed.reservation()).isEqualTo(first.reservation());
        });
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(10);
        assertThat(reservationRows(KEY)).isEqualTo(1);
        assertThat(audit.findPage("user-1", null, 1).getFirst().detailsJson()).contains("\"replayed\": true");
    }

    @Test
    void insufficientStockIsRecordedAndChangesNothing() {
        ReservationOutcome outcome = service.reserve(request("user-1", "client-a", KEY, "TL-2001", "NORTH", 26));

        assertThat(outcome).isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed ->
                assertThat(completed.reservation().result()).isEqualTo(ReservationResult.INSUFFICIENT_STOCK));
        assertThat(reserved("TL-2001", "NORTH")).isZero();
        assertThat(reservationRows(KEY)).isEqualTo(1);
        assertThat(audit.findPage("user-1", null, 1).getFirst().outcome()).isEqualTo(AuditOutcome.FAILED);
    }

    @Test
    void retryAfterInsufficientStockReplaysTheFailureEvenIfStockArrived() {
        ReservationRequest request = request("user-1", "client-a", KEY, "TL-2001", "NORTH", 26);
        service.reserve(request);
        jdbc.sql("UPDATE stock_levels SET on_hand = 100 WHERE item_id = (SELECT id FROM items WHERE sku = 'TL-2001')")
                .update();

        // Same key, same request: same answer. A new attempt needs a new key.
        assertThat(service.reserve(request)).isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed -> {
            assertThat(completed.replayed()).isTrue();
            assertThat(completed.reservation().result()).isEqualTo(ReservationResult.INSUFFICIENT_STOCK);
        });
        assertThat(reserved("TL-2001", "NORTH")).isZero();
    }

    @Test
    void sameKeyWithDifferentParametersIsAConflictNotTheOldResult() {
        service.reserve(tenHammers());

        ReservationOutcome otherQuantity = service.reserve(request("user-1", "client-a", KEY, "TL-2001", "NORTH", 11));
        ReservationOutcome otherWarehouse = service.reserve(request("user-1", "client-a", KEY, "TL-2001", "SOUTH", 10));
        ReservationOutcome otherSku = service.reserve(request("user-1", "client-a", KEY, "TL-2002", "NORTH", 10));

        assertThat(otherQuantity).isEqualTo(new ReservationOutcome.IdempotencyKeyConflict(KEY));
        assertThat(otherWarehouse).isEqualTo(new ReservationOutcome.IdempotencyKeyConflict(KEY));
        assertThat(otherSku).isEqualTo(new ReservationOutcome.IdempotencyKeyConflict(KEY));
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(10);
        assertThat(reserved("TL-2001", "SOUTH")).isZero();
        assertThat(audit.findPage("user-1", null, 1).getFirst().detailsJson())
                .contains("IDEMPOTENCY_KEY_CONFLICT");
    }

    @Test
    void twoActorsOfTheSameClientUseTheSameKeyIndependently() {
        // Keys are scoped per (client, actor): user-2 cannot block or collide with user-1's key.
        service.reserve(tenHammers());

        ReservationOutcome other = service.reserve(request("user-2", "client-a", KEY, "TL-2001", "SOUTH", 5));

        assertThat(other).isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed -> {
            assertThat(completed.replayed()).isFalse();
            assertThat(completed.reservation().result()).isEqualTo(ReservationResult.RESERVED);
        });
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(10);
        assertThat(reserved("TL-2001", "SOUTH")).isEqualTo(5);
        assertThat(reservationRows(KEY)).isEqualTo(2);
    }

    @Test
    void anotherActorWithAnIdenticalRequestGetsItsOwnReservationNotAReplay() {
        service.reserve(tenHammers());

        ReservationOutcome other = service.reserve(request("user-2", "client-a", KEY, "TL-2001", "NORTH", 10));

        assertThat(other).isInstanceOfSatisfying(ReservationOutcome.Completed.class,
                completed -> assertThat(completed.replayed()).isFalse());
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(20);
    }

    @Test
    void keysAreScopedPerClient() {
        service.reserve(tenHammers());

        ReservationOutcome otherClient = service.reserve(request("user-1", "client-b", KEY, "TL-2001", "NORTH", 10));

        assertThat(otherClient).isInstanceOfSatisfying(ReservationOutcome.Completed.class,
                completed -> assertThat(completed.replayed()).isFalse());
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(20);
        assertThat(reservationRows(KEY)).isEqualTo(2);
    }

    @Test
    void anonymousCallersStillGetIdempotency() {
        // client_id is NULL for both; without NULLS NOT DISTINCT both would reserve.
        ReservationRequest anonymous = request("anonymous", null, KEY, "TL-2001", "NORTH", 10);
        service.reserve(anonymous);

        assertThat(service.reserve(anonymous)).isInstanceOfSatisfying(ReservationOutcome.Completed.class,
                completed -> assertThat(completed.replayed()).isTrue());
        assertThat(reserved("TL-2001", "NORTH")).isEqualTo(10);
        assertThat(reservationRows(KEY)).isEqualTo(1);
    }

    @Test
    void notStockedRecordsNoKeyButIsAudited() {
        // FST-1007 is seeded in NORTH and SOUTH only.
        ReservationOutcome outcome = service.reserve(request("user-1", "client-a", KEY, "FST-1007", "CENTRAL", 1));

        assertThat(outcome).isEqualTo(new ReservationOutcome.NotStocked("FST-1007", "CENTRAL"));
        assertThat(reservationRows(KEY)).isZero();
        AuditEvent event = audit.findPage("user-1", null, 1).getFirst();
        assertThat(event.outcome()).isEqualTo(AuditOutcome.FAILED);
        assertThat(event.detailsJson()).contains("NOT_STOCKED");
    }

    private int reserved(String sku, String warehouse) {
        return stock.find(sku, warehouse).orElseThrow().reserved();
    }

    private long reservationRows(String key) {
        return jdbc.sql("SELECT count(*) FROM reservations WHERE idempotency_key = :key")
                .param("key", key).query(Long.class).single();
    }
}
