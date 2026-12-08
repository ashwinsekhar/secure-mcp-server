package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolResults.object;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import dev.securemcp.inventory.AuditEvent;
import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.mcp.caller.Caller;
import dev.securemcp.mcp.caller.CallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.TypeRef;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ToolAnnotations;
import org.springframework.stereotype.Component;

/** list_audit_events: the audit log, newest first, with keyset pagination. Scope audit:read. */
@Component
public class ListAuditEventsTool extends InventoryTool {

    static final int MAX_ACTOR_LENGTH = 255;
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_LIMIT = 100;

    private static final TypeRef<Map<String, Object>> JSON_OBJECT = new TypeRef<>() {
    };

    private static final String DESCRIPTION = """
            List audit events, newest first: who called which tool, on what, and whether it \
            succeeded (SUCCESS), failed (FAILED) or was refused for lack of permission (DENIED). \
            Use it to answer questions such as "who reserved TL-2001 today?".

            Each event has occurred_at (UTC), actor (the user), client_id (the application they \
            used, or null), action (the tool name), target (e.g. "TL-2001@NORTH", or null), outcome \
            and details (an object whose fields depend on the action).

            Pass `actor` to see one user's events only. Results come in pages of `limit` events \
            (default 20, maximum 100). When `next_before_id` is not null there may be older events: \
            call again with `before_id` set to that value and the same `actor`. When it is null you \
            have reached the oldest matching event.

            Example: {"actor": "anonymous", "limit": 2} returns \
            {"events": [{"occurred_at": "2026-12-07T10:15:30Z", "actor": "anonymous", \
            "client_id": null, "action": "reserve_stock", "target": "TL-2001@NORTH", \
            "outcome": "SUCCESS", "details": {"idempotency_key": "6f1c2a9e-0b7d-4c1e-9a55-2f0d8c3b7e41", \
            "quantity": 3, "result": "RESERVED", "replayed": false}}, ...], "next_before_id": 41}""";

    private static final String INPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "actor": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": %d,
                  "description": "Only events by this user, e.g. \\"anonymous\\"."
                },
                "before_id": {
                  "type": "integer",
                  "minimum": 1,
                  "description": "Page cursor: the next_before_id of the previous page. Leave out for the newest events."
                },
                "limit": {
                  "type": "integer",
                  "minimum": 1,
                  "maximum": %d,
                  "default": %d,
                  "description": "Maximum number of events to return."
                }
              },
              "additionalProperties": false
            }
            """.formatted(MAX_ACTOR_LENGTH, MAX_LIMIT, DEFAULT_LIMIT);

    private static final String OUTPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "events": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "properties": {
                      "occurred_at": {"type": "string", "format": "date-time"},
                      "actor": {"type": "string"},
                      "client_id": {"type": ["string", "null"]},
                      "action": {"type": "string"},
                      "target": {"type": ["string", "null"]},
                      "outcome": {"type": "string", "enum": ["SUCCESS", "FAILED", "DENIED"]},
                      "details": {"type": "object"}
                    },
                    "required": ["occurred_at", "actor", "client_id", "action", "target", "outcome", "details"],
                    "additionalProperties": false
                  }
                },
                "next_before_id": {
                  "type": ["integer", "null"],
                  "description": "Pass as before_id to get the next (older) page; null when there are no more."
                }
              },
              "required": ["events", "next_before_id"],
              "additionalProperties": false
            }
            """;

    private final AuditEventRepository audit;

    public ListAuditEventsTool(CallerResolver callers, AuditEventRepository audit) {
        super(callers, tool("list_audit_events", INPUT_SCHEMA)
                .title("List audit events")
                .description(DESCRIPTION)
                .outputSchema(McpJsonDefaults.getMapper(), OUTPUT_SCHEMA)
                .annotations(ToolAnnotations.builder()
                        .readOnlyHint(true)
                        .openWorldHint(false)
                        .build()));
        this.audit = audit;
    }

    @Override
    protected CallToolResult execute(Caller caller, ToolArguments arguments) {
        Optional<String> actor = arguments.optionalString("actor");
        if (actor.isPresent() && (actor.get().isEmpty() || actor.get().length() > MAX_ACTOR_LENGTH)) {
            throw new ToolArgumentException("'actor' must be 1 to " + MAX_ACTOR_LENGTH + " characters.");
        }
        Long beforeId = arguments.optionalLong("before_id", 1, Long.MAX_VALUE).orElse(null);
        int limit = arguments.optionalInt("limit", DEFAULT_LIMIT, 1, MAX_LIMIT);

        List<AuditEvent> page = audit.findPage(actor.orElse(null), beforeId, limit);
        List<Map<String, Object>> events = page.stream().map(ListAuditEventsTool::toJson).toList();
        // A full page may be followed by more; a short page is the last. (A full last page
        // costs the client one extra call that returns nothing, in exchange for no count query.)
        Long next = page.size() == limit ? page.getLast().id() : null;
        return ToolResults.success(object("events", events, "next_before_id", next));
    }

    // The event id is not exposed per event: next_before_id is the only id callers see, and
    // only as an opaque page cursor.
    private static Map<String, Object> toJson(AuditEvent event) {
        return object("occurred_at", event.occurredAt().toString(), "actor", event.actor(),
                "client_id", event.clientId(), "action", event.action(), "target", event.target(),
                "outcome", event.outcome().name(), "details", parseObject(event.detailsJson()));
    }

    private static Map<String, Object> parseObject(String json) {
        try {
            return McpJsonDefaults.getMapper().readValue(json, JSON_OBJECT);
        }
        catch (IOException e) {
            throw new UncheckedIOException("Stored audit details are not a JSON object", e);
        }
    }
}
