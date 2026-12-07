package dev.securemcp.inventory;

import java.util.Objects;

/** An audit record to append. The database assigns {@code id} and {@code occurredAt}. */
public record NewAuditEvent(String actor, String clientId, String action, String target,
        AuditOutcome outcome, String detailsJson) {

    public NewAuditEvent {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(outcome, "outcome");
        if (detailsJson == null) {
            detailsJson = "{}";
        }
    }
}
