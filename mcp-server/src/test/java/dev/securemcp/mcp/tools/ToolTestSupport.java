package dev.securemcp.mcp.tools;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.schema.JsonSchemaValidator.ValidationResponse;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.TextContent;

final class ToolTestSupport {

    private ToolTestSupport() {
    }

    /** Asserts a successful result and returns its structured content, checked against the output schema. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> success(InventoryTool tool, CallToolResult result) {
        assertThat(result.isError()).as("isError, content: %s", result.content()).isNotEqualTo(Boolean.TRUE);
        // The same check the SDK applies at runtime; failing here means schema and code disagree.
        ValidationResponse validation = McpJsonDefaults.getSchemaValidator()
                .validate(tool.definition().outputSchema(), result.structuredContent());
        assertThat(validation.valid()).as(validation.errorMessage()).isTrue();
        return (Map<String, Object>) result.structuredContent();
    }

    /** Asserts a tool error and returns its message. */
    static String error(CallToolResult result) {
        assertThat(result.isError()).isTrue();
        assertThat(result.structuredContent()).isNull();
        assertThat(result.content()).hasSize(1);
        return ((TextContent) result.content().getFirst()).text();
    }
}
