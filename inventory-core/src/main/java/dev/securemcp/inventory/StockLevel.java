package dev.securemcp.inventory;

import java.time.Instant;

/**
 * Quantity of one item in one warehouse, keyed by business identifiers.
 * {@code available} is computed by the database as {@code onHand - reserved}.
 */
public record StockLevel(String sku, String warehouseCode, int onHand, int reserved, int available,
        Instant updatedAt) {
}
