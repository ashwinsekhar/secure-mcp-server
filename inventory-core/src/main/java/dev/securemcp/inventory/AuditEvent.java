package dev.securemcp.inventory;

import java.time.Instant;

/**
 * A stored audit record.
 *
 * @param actor       subject of the access token that made the call
 * @param clientId    OAuth client that acted for the actor, if known
 * @param detailsJson a JSON object with action-specific details
 */
public record AuditEvent(long id, Instant occurredAt, String actor, String clientId, String action,
        String target, AuditOutcome outcome, String detailsJson) {
}
