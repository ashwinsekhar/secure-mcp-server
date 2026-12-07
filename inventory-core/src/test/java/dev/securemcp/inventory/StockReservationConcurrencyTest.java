package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Proves that concurrent reservations cannot oversell. Runs outside the test transaction
 * (each reservation commits on its own connection, as in production), so it uses its own
 * item and removes it afterwards instead of relying on rollback.
 */
@RepositoryTest
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class StockReservationConcurrencyTest {

    private static final String SKU = "TST-900001";
    private static final int ON_HAND = 5;
    private static final int CALLERS = 20;

    @Autowired
    StockLevelRepository stock;

    @Autowired
    JdbcClient jdbc;

    @BeforeEach
    void createItemWithFiveInStock() {
        jdbc.sql("INSERT INTO items (sku, name, category, unit) VALUES (:sku, 'Concurrency test item', 'Test', 'each')")
                .param("sku", SKU).update();
        jdbc.sql("""
                INSERT INTO stock_levels (item_id, warehouse_id, on_hand)
                SELECT i.id, w.id, :onHand FROM items i, warehouses w WHERE i.sku = :sku AND w.code = 'NORTH'
                """).param("onHand", ON_HAND).param("sku", SKU).update();
    }

    @AfterEach
    void removeItem() {
        jdbc.sql("DELETE FROM stock_levels WHERE item_id = (SELECT id FROM items WHERE sku = :sku)")
                .param("sku", SKU).update();
        jdbc.sql("DELETE FROM items WHERE sku = :sku").param("sku", SKU).update();
    }

    @Test
    void twentyConcurrentCallersReserveExactlyTheFiveUnitsInStock() throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(CALLERS)) {
            for (int i = 0; i < CALLERS; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return stock.tryReserve(SKU, "NORTH", 1);
                }));
            }
            start.countDown();
        }

        long succeeded = 0;
        for (Future<Boolean> result : results) {
            if (result.get()) {
                succeeded++;
            }
        }
        assertThat(succeeded).isEqualTo(ON_HAND);
        assertThat(stock.find(SKU, "NORTH")).hasValueSatisfying(level -> {
            assertThat(level.reserved()).isEqualTo(ON_HAND);
            assertThat(level.available()).isZero();
        });
    }
}
