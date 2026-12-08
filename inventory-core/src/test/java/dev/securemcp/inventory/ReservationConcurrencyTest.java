package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Proves the idempotency guarantee under real concurrency: requests that race with the same
 * key produce exactly one reservation. Runs outside the test transaction so each call commits
 * on its own connection, as in production. It uses its own item and removes it afterwards;
 * the audit events it writes stay, because the audit table is append-only.
 */
@RepositoryTest
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class ReservationConcurrencyTest {

    private static final String SKU = "TST-900002";
    private static final String ACTOR = "concurrency-test";
    private static final int CALLERS = 10;

    @Autowired
    ReservationService service;

    @Autowired
    StockLevelRepository stock;

    @Autowired
    JdbcClient jdbc;

    @BeforeEach
    void createItemWithFiftyInStock() {
        jdbc.sql("INSERT INTO items (sku, name, category, unit) VALUES (:sku, 'Idempotency test item', 'Test', 'each')")
                .param("sku", SKU).update();
        jdbc.sql("""
                INSERT INTO stock_levels (item_id, warehouse_id, on_hand)
                SELECT i.id, w.id, 50 FROM items i, warehouses w WHERE i.sku = :sku AND w.code IN ('NORTH', 'SOUTH')
                """).param("sku", SKU).update();
    }

    @AfterEach
    void removeItem() {
        jdbc.sql("DELETE FROM reservations WHERE sku = :sku").param("sku", SKU).update();
        jdbc.sql("DELETE FROM stock_levels WHERE item_id = (SELECT id FROM items WHERE sku = :sku)")
                .param("sku", SKU).update();
        jdbc.sql("DELETE FROM items WHERE sku = :sku").param("sku", SKU).update();
    }

    // Repeated because a race that is lost only sometimes would pass a single run by luck.
    @RepeatedTest(5)
    void tenConcurrentRetriesWithTheSameKeyReserveExactlyOnce() throws Exception {
        ReservationRequest request = new ReservationRequest(ACTOR, null, "race-same-request", SKU, "NORTH", 3);

        List<ReservationOutcome> outcomes = runConcurrently(java.util.Collections.nCopies(CALLERS,
                () -> service.reserve(request)));

        assertThat(outcomes).allSatisfy(outcome -> assertThat(outcome)
                .isInstanceOfSatisfying(ReservationOutcome.Completed.class, completed ->
                        assertThat(completed.reservation().result()).isEqualTo(ReservationResult.RESERVED)));
        assertThat(outcomes).filteredOn(outcome -> !((ReservationOutcome.Completed) outcome).replayed()).hasSize(1);
        assertThat(stock.find(SKU, "NORTH").orElseThrow().reserved()).isEqualTo(3);
        assertThat(reservationRows()).isEqualTo(1);
    }

    @RepeatedTest(5)
    void concurrentDifferentRequestsWithTheSameKeyReserveOnlyTheWinner() throws Exception {
        // Different warehouses, so the two do not even wait on the same stock row: only the
        // unique key serialises them.
        ReservationRequest north = new ReservationRequest(ACTOR, null, "race-diff-request", SKU, "NORTH", 3);
        ReservationRequest south = new ReservationRequest(ACTOR, null, "race-diff-request", SKU, "SOUTH", 4);

        List<ReservationOutcome> outcomes = runConcurrently(List.of(() -> service.reserve(north),
                () -> service.reserve(south)));

        assertThat(outcomes).filteredOn(ReservationOutcome.Completed.class::isInstance).hasSize(1);
        assertThat(outcomes).filteredOn(ReservationOutcome.IdempotencyKeyConflict.class::isInstance).hasSize(1);
        int reservedNorth = stock.find(SKU, "NORTH").orElseThrow().reserved();
        int reservedSouth = stock.find(SKU, "SOUTH").orElseThrow().reserved();
        assertThat(List.of(reservedNorth, reservedSouth)).containsAnyOf(3, 4).contains(0);
        assertThat(reservationRows()).isEqualTo(1);
    }

    private static List<ReservationOutcome> runConcurrently(List<Callable<ReservationOutcome>> calls)
            throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        List<Future<ReservationOutcome>> futures = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(calls.size())) {
            for (Callable<ReservationOutcome> call : calls) {
                futures.add(pool.submit(() -> {
                    start.await();
                    return call.call();
                }));
            }
            start.countDown();
        }
        List<ReservationOutcome> outcomes = new ArrayList<>();
        for (Future<ReservationOutcome> future : futures) {
            outcomes.add(future.get());
        }
        return outcomes;
    }

    private long reservationRows() {
        return jdbc.sql("SELECT count(*) FROM reservations WHERE sku = :sku").param("sku", SKU)
                .query(Long.class).single();
    }
}
