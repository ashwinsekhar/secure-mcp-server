package dev.securemcp.mcp.tools;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

import dev.securemcp.mcp.caller.Caller;
import dev.securemcp.mcp.caller.CallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolOutcome;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Base for the inventory tools. Tools are registered programmatically rather than with
 * {@code @McpTool} so that each one has a hand-written input and output schema and full
 * control over its result (see docs/adr/0005).
 *
 * <p>No exception escapes {@link #call}: bad arguments become a tool error with a message the
 * model can act on, and anything unexpected becomes a generic tool error with a reference
 * that matches the server log. The default handling would send the exception message and its
 * root cause to the client, which for a database error means SQL and constraint names.
 */
public abstract class InventoryTool {

    private static final Logger log = LoggerFactory.getLogger(InventoryTool.class);

    private final CallerResolver callers;

    private final Tool definition;

    private final Set<String> argumentNames;

    protected InventoryTool(CallerResolver callers, Tool.Builder definition) {
        this.callers = callers;
        this.definition = definition.build();
        // The allowed argument names come from the input schema, so the two cannot disagree.
        @SuppressWarnings("unchecked")
        Map<String, Object> properties = (Map<String, Object>) this.definition.inputSchema().get("properties");
        this.argumentNames = properties == null ? Set.of() : Set.copyOf(properties.keySet());
    }

    /** Starts a tool definition from its JSON input schema. */
    protected static Tool.Builder tool(String name, String inputSchema) {
        return Tool.builder(name, McpJsonDefaults.getMapper(), inputSchema);
    }

    public Tool definition() {
        return definition;
    }

    public String name() {
        return definition.name();
    }

    /** Runs the tool with validated access to its arguments. May throw {@link ToolArgumentException}. */
    protected abstract CallToolResult execute(Caller caller, ToolArguments arguments);

    /** Hook for tools that must record rejected calls. */
    protected void onInvalidArguments(Caller caller, ToolArgumentException e) {
    }

    /** Hook for tools that must record failed calls. */
    protected void onUnexpectedError(Caller caller, String reference) {
    }

    /** Message for an unexpected failure; tools whose retries are safe can say so. */
    protected String unexpectedErrorMessage(String reference) {
        return "The tool failed because of a server error, not because of your request (reference " + reference
                + "). You can try again later.";
    }

    public final CallToolResult call(McpRequestContext context, Map<String, Object> rawArguments) {
        Caller caller = Caller.ANONYMOUS;
        try {
            caller = callers.resolve(context);
            return execute(caller, new ToolArguments(rawArguments, argumentNames));
        }
        catch (ToolArgumentException e) {
            onInvalidArguments(caller, e);
            return ToolResults.error(e.getMessage());
        }
        catch (RuntimeException e) {
            String reference = UUID.randomUUID().toString();
            log.error("Tool {} failed, reference {}", name(), reference, e);
            onUnexpectedError(caller, reference);
            return ToolResults.error(unexpectedErrorMessage(reference));
        }
    }

    /** This tool as the SDK registers it. */
    public McpSyncTool toMcpSyncTool() {
        return McpSyncTool.of(definition,
                (context, request) -> McpSyncResponse.<CallToolOutcome>result(call(context, request.arguments())));
    }
}
