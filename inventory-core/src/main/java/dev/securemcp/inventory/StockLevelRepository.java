package dev.securemcp.inventory;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class StockLevelRepository {

    private static final String SELECT = """
            SELECT i.sku, w.code AS warehouse_code, s.on_hand, s.reserved, s.available, s.updated_at
            FROM stock_levels s
            JOIN items i ON i.id = s.item_id
            JOIN warehouses w ON w.id = s.warehouse_id
            """;

    private static final RowMapper<StockLevel> MAPPER = (rs, rowNum) -> new StockLevel(
            rs.getString("sku"), rs.getString("warehouse_code"),
            rs.getInt("on_hand"), rs.getInt("reserved"), rs.getInt("available"),
            rs.getObject("updated_at", OffsetDateTime.class).toInstant());

    private final JdbcClient jdbc;

    public StockLevelRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** Stock of one item in every warehouse that carries it, ordered by warehouse code. */
    public List<StockLevel> findBySku(String sku) {
        return jdbc.sql(SELECT + "WHERE i.sku = :sku ORDER BY w.code")
                .param("sku", sku)
                .query(MAPPER)
                .list();
    }

    public Optional<StockLevel> find(String sku, String warehouseCode) {
        return jdbc.sql(SELECT + "WHERE i.sku = :sku AND w.code = :code")
                .param("sku", sku)
                .param("code", warehouseCode)
                .query(MAPPER)
                .optional();
    }

    /**
     * Locks the stock row of one item in one warehouse until the current transaction ends,
     * and returns its available quantity. Only meaningful inside a transaction: other
     * transactions that lock or update the same row wait until this one commits.
     *
     * @return available units, or empty if the item is not stocked in that warehouse
     *         (or either code is unknown)
     */
    public Optional<Integer> lockAvailable(String sku, String warehouseCode) {
        return jdbc.sql("""
                        SELECT s.available
                        FROM stock_levels s
                        JOIN items i ON i.id = s.item_id
                        JOIN warehouses w ON w.id = s.warehouse_id
                        WHERE i.sku = :sku AND w.code = :code
                        FOR UPDATE OF s
                        """)
                .param("sku", sku)
                .param("code", warehouseCode)
                .query(Integer.class)
                .optional();
    }

    /**
     * Atomically reserves {@code quantity} units if that many are available.
     *
     * <p>A single conditional UPDATE: Postgres takes a row lock, re-checks the WHERE clause
     * against the latest committed row, and applies it. Concurrent callers cannot both see
     * the same available stock, so there is no read-then-write race and no lost update.
     *
     * @return {@code true} if reserved; {@code false} if the item is not stocked in that
     *         warehouse or fewer than {@code quantity} units are available
     */
    public boolean tryReserve(String sku, String warehouseCode, int quantity) {
        // A negative quantity would release stock: reject it here, not only at the API edge.
        if (quantity < 1) {
            throw new IllegalArgumentException("quantity must be positive, was " + quantity);
        }
        int updated = jdbc.sql("""
                        UPDATE stock_levels s
                        SET reserved = s.reserved + :quantity, updated_at = now()
                        FROM items i, warehouses w
                        WHERE s.item_id = i.id AND i.sku = :sku
                          AND s.warehouse_id = w.id AND w.code = :code
                          AND s.on_hand - s.reserved >= :quantity
                        """)
                .param("quantity", quantity)
                .param("sku", sku)
                .param("code", warehouseCode)
                .update();
        return updated == 1;
    }
}
