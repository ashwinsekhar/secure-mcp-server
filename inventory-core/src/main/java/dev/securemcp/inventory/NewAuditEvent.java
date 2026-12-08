package dev.securemcp.inventory;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * An audit record to append. The database assigns {@code id} and {@code occurredAt}.
 *
 * @param details flat key/value details; values must be {@link String}, {@link Integer},
 *                {@link Long} or {@link Boolean}. Entries with a null value are left out.
 *                The database encodes them as a JSON object, so no JSON is built by hand.
 */
public record NewAuditEvent(String actor, String clientId, String action, String target,
        AuditOutcome outcome, Map<String, Object> details) {

    public NewAuditEvent {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(outcome, "outcome");
        Map<String, Object> copy = new LinkedHashMap<>();
        if (details != null) {
            details.forEach((key, value) -> {
                Objects.requireNonNull(key, "details key");
                if (value == null) {
                    return;
                }
                if (!(value instanceof String || value instanceof Integer || value instanceof Long
                        || value instanceof Boolean)) {
                    throw new IllegalArgumentException("Unsupported audit detail type for '" + key + "': "
                            + value.getClass().getName());
                }
                copy.put(key, value);
            });
        }
        details = Collections.unmodifiableMap(copy);
    }
}
