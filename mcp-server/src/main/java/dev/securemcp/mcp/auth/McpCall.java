package dev.securemcp.mcp.auth;

import jakarta.servlet.http.HttpServletRequest;

/**
 * What a POST to /mcp asks for, read from the JSON-RPC body (not from the Mcp-Method and
 * Mcp-Name headers, which only have to agree with it). Stored as a request attribute by
 * {@link McpRequestInspectionFilter} for the authorization check, the challenges and the audit.
 *
 * @param method   the JSON-RPC method, or null for a message without one (a response)
 * @param toolName {@code params.name} of a tools/call, otherwise null
 */
public record McpCall(String method, String toolName) {

    static final String ATTRIBUTE = McpCall.class.getName();

    public static final String TOOLS_CALL = "tools/call";

    public boolean isToolCall() {
        return TOOLS_CALL.equals(method);
    }

    /** The call of the current request, or null if it is not an inspected POST to /mcp. */
    public static McpCall of(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) instanceof McpCall call ? call : null;
    }
}
