package dev.securemcp.inventory;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Idempotent stock reservation. See docs/adr/0004.
 *
 * <p>One transaction covers the key lookup, the stock row lock, the reservation row, the
 * stock update and the audit event, so they all happen or none do.
 *
 * <p>Concurrency, with two requests A and B from the same user and client using the same
 * key, both finding no row for the key at first (neither has committed):
 * <ul>
 * <li>Same request: both lock the same stock row, so B waits for A to commit. B then sees
 * the fresh stock, but its insert of the key finds A's committed row and does nothing.
 * B reads that row and returns it as a replay.</li>
 * <li>Different request (another item, warehouse or quantity): B locks a different stock
 * row, and its insert of the key waits on A's uncommitted row in the unique index. When A
 * commits, B's insert does nothing and B returns a conflict.</li>
 * </ul>
 * Either way only A changes stock. B can read A's row because READ COMMITTED gives each
 * statement a fresh snapshot. Each transaction locks one stock row and then one key, in
 * that order, and never waits while holding a key, so two reservations cannot deadlock.
 */
@Service
public class ReservationService {

    static final String AUDIT_ACTION = "reserve_stock";

    private final ReservationRepository reservations;
    private final StockLevelRepository stock;
    private final AuditEventRepository audit;

    public ReservationService(ReservationRepository reservations, StockLevelRepository stock,
            AuditEventRepository audit) {
        this.reservations = reservations;
        this.stock = stock;
        this.audit = audit;
    }

    // READ COMMITTED is required, not just the default: the re-read after a lost insert race
    // must see the row the other transaction committed. Under REPEATABLE READ it would not.
    @Transactional(isolation = Isolation.READ_COMMITTED)
    public ReservationOutcome reserve(ReservationRequest request) {
        String hash = request.fingerprint();

        // Fast path for retries: the key already has a committed result.
        Optional<ReservationRepository.Stored> existing = reservations.find(request.clientId(),
                request.actor(), request.idempotencyKey());
        if (existing.isPresent()) {
            return replayOrConflict(request, hash, existing.get());
        }

        Optional<Integer> available = stock.lockAvailable(request.sku(), request.warehouseCode());
        if (available.isEmpty()) {
            audit(request, AuditOutcome.FAILED, details(request, "reason", "NOT_STOCKED", false));
            return new ReservationOutcome.NotStocked(request.sku(), request.warehouseCode());
        }

        ReservationResult result = available.get() >= request.quantity()
                ? ReservationResult.RESERVED
                : ReservationResult.INSUFFICIENT_STOCK;
        Optional<Reservation> inserted = reservations.insertIfAbsent(request, hash, result);
        if (inserted.isEmpty()) {
            // A concurrent request with the same key committed first.
            ReservationRepository.Stored winner = reservations
                    .find(request.clientId(), request.actor(), request.idempotencyKey())
                    .orElseThrow(() -> new IllegalStateException("Key conflict reported but no row found"));
            return replayOrConflict(request, hash, winner);
        }

        if (result == ReservationResult.RESERVED
                && !stock.tryReserve(request.sku(), request.warehouseCode(), request.quantity())) {
            // Cannot happen while we hold the row lock; if it does, roll everything back.
            throw new IllegalStateException("Stock changed while locked for " + request.sku());
        }
        audit(request, result == ReservationResult.RESERVED ? AuditOutcome.SUCCESS : AuditOutcome.FAILED,
                details(request, "result", result.name(), false));
        return new ReservationOutcome.Completed(inserted.get(), false);
    }

    private ReservationOutcome replayOrConflict(ReservationRequest request, String hash,
            ReservationRepository.Stored stored) {
        // The lookup is already scoped to this actor, so the actor check is a second
        // safeguard: one user must never receive the result of another user's reservation.
        if (!stored.requestHash().equals(hash) || !stored.actor().equals(request.actor())) {
            audit(request, AuditOutcome.FAILED, details(request, "reason", "IDEMPOTENCY_KEY_CONFLICT", false));
            return new ReservationOutcome.IdempotencyKeyConflict(request.idempotencyKey());
        }
        Reservation original = stored.reservation();
        audit(request, original.result() == ReservationResult.RESERVED ? AuditOutcome.SUCCESS : AuditOutcome.FAILED,
                details(request, "result", original.result().name(), true));
        return new ReservationOutcome.Completed(original, true);
    }

    private void audit(ReservationRequest request, AuditOutcome outcome, Map<String, Object> details) {
        audit.append(new NewAuditEvent(request.actor(), request.clientId(), AUDIT_ACTION,
                request.sku() + "@" + request.warehouseCode(), outcome, details));
    }

    private static Map<String, Object> details(ReservationRequest request, String key, String value,
            boolean replayed) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("idempotency_key", request.idempotencyKey());
        details.put("quantity", request.quantity());
        details.put(key, value);
        details.put("replayed", replayed);
        return details;
    }
}
