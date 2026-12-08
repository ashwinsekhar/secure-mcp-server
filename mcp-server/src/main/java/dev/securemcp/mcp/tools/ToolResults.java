package dev.securemcp.mcp.tools;

import java.util.LinkedHashMap;
import java.util.Map;

import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.TextContent;

/** Builds tool results. Structured output is a plain map so the wire field names are explicit. */
public final class ToolResults {

    private ToolResults() {
    }

    /**
     * A successful result. The SDK validates it against the tool's output schema and adds the
     * same JSON as text content for clients that do not read structured content.
     */
    public static CallToolResult success(Map<String, Object> structuredContent) {
        return CallToolResult.builder().structuredContent(structuredContent).build();
    }

    /**
     * A tool error ({@code isError: true}): the call reached the tool and failed in a way the
     * model can act on. Not a JSON-RPC error, which would mean the request itself was broken.
     */
    public static CallToolResult error(String message) {
        return CallToolResult.builder().addContent(TextContent.builder(message).build()).isError(true).build();
    }

    /** An ordered map that, unlike {@code Map.of}, allows null values (they become JSON null). */
    public static Map<String, Object> object(Object... keysAndValues) {
        if (keysAndValues.length % 2 != 0) {
            throw new IllegalArgumentException("keysAndValues must come in pairs");
        }
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }
}
