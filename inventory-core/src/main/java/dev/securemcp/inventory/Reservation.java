package dev.securemcp.inventory;

import java.time.Instant;

/** The recorded result of the first request that used an idempotency key. */
public record Reservation(String idempotencyKey, String sku, String warehouseCode, int quantity,
        ReservationResult result, Instant createdAt) {
}
