package dev.securemcp.inventory;

/** What happened to a reservation request. Stored with its idempotency key. */
public enum ReservationResult {
    RESERVED,
    INSUFFICIENT_STOCK
}
