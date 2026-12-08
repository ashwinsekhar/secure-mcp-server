package dev.securemcp.mcp.auth;

import java.util.LinkedHashMap;
import java.util.Map;

import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.inventory.AuditOutcome;
import dev.securemcp.inventory.NewAuditEvent;
import dev.securemcp.mcp.caller.Caller;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Records requests refused by authorization (docs/adr/0007), in a way that matches who can
 * cause them.
 *
 * <ul>
 * <li>Unauthenticated refusals (401, and 400 for a token in the query string) can be sent by
 *     anyone, so they must not cost a database write: that would let anyone flood
 *     audit_events. They are logged (tool calls only) and counted.
 * <li>A refused tool call by an authenticated caller (403 insufficient_scope) is a real user
 *     doing something they may not do. It becomes a DENIED audit event, and is counted too.
 * </ul>
 *
 * Neither the log line nor the audit event contains the token or the validator's message
 * (which can quote claims). Client-supplied tool names never reach logs or metric tags; only
 * the names of our own tools do.
 *
 * <p>Metric: {@code securemcp.auth.refused}, tagged with {@code status} (400, 401 or 403),
 * {@code reason} and {@code tool} (one of our tools, "unknown" for any other tool name, "none"
 * when the request was not a tools/call).
 */
class RefusedCallRecorder {

    static final String METRIC = "securemcp.auth.refused";

    private static final Logger log = LoggerFactory.getLogger(RefusedCallRecorder.class);

    private final AuditEventRepository audit;
    private final MeterRegistry meters;

    RefusedCallRecorder(AuditEventRepository audit, MeterRegistry meters) {
        this.audit = audit;
        this.meters = meters;
    }

    /** No valid token: log (tool calls) and count, never a database write. */
    void unauthenticated(McpCall call, int status, String reason, String remoteAddress) {
        String tool = toolTag(call);
        count(status, reason, tool);
        if (call != null && call.isToolCall()) {
            log.info("Refused unauthenticated tools/call: status={} reason={} tool={} remote={}", status, reason, tool,
                    remoteAddress);
        }
    }

    /**
     * A valid token without the scope a tool call needs: DENIED audit event and count. Only our
     * own tools need a scope, so the tool name here is always one of them.
     */
    void denied(McpCall call, Caller caller, String reason, Map<String, Object> extra) {
        count(403, reason, toolTag(call));
        if (call == null || !call.isToolCall()) {
            return;
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("reason", reason);
        details.putAll(extra);
        try {
            audit.append(new NewAuditEvent(caller.actor(), caller.clientId(), call.toolName(), null,
                    AuditOutcome.DENIED, details));
        }
        catch (RuntimeException e) {
            // The refusal stands either way; the log keeps the event if the database cannot.
            log.error("Could not write DENIED audit event for {} by {}: {}", call.toolName(), caller.actor(), details,
                    e);
        }
    }

    private void count(int status, String reason, String tool) {
        Counter.builder(METRIC)
                .description("Requests refused by authorization")
                .tag("status", Integer.toString(status))
                .tag("reason", reason)
                .tag("tool", tool)
                .register(meters)
                .increment();
    }

    /** A bounded set of values: a client-supplied tool name never becomes a tag or log text. */
    static String toolTag(McpCall call) {
        if (call == null || !call.isToolCall()) {
            return "none";
        }
        return ScopePolicy.TOOL_SCOPES.containsKey(call.toolName()) ? call.toolName() : "unknown";
    }
}
