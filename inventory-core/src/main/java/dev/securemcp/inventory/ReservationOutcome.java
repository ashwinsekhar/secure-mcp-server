package dev.securemcp.inventory;

/** Every way a reservation request can end. Callers switch over it exhaustively. */
public sealed interface ReservationOutcome {

    /**
     * The request has a recorded result: {@link ReservationResult#RESERVED} or
     * {@link ReservationResult#INSUFFICIENT_STOCK}.
     *
     * @param replayed true if this is a retry that got the original result back and
     *                 nothing was reserved this time
     */
    record Completed(Reservation reservation, boolean replayed) implements ReservationOutcome {
    }

    /** The SKU is unknown, the warehouse is unknown, or the item is not stocked there. Nothing recorded. */
    record NotStocked(String sku, String warehouseCode) implements ReservationOutcome {
    }

    /**
     * The idempotency key was already used by this caller for a different request. Nothing
     * was reserved. The original request is not revealed.
     */
    record IdempotencyKeyConflict(String idempotencyKey) implements ReservationOutcome {
    }
}
