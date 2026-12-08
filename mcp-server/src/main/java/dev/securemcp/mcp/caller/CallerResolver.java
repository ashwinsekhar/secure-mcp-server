package dev.securemcp.mcp.caller;

import io.modelcontextprotocol.modern.server.McpRequestContext;

/**
 * Works out who made a tool call. The only place the tools learn the caller's identity,
 * so adding authorization means replacing the one implementation of this interface.
 * It receives the request context because the 2026-07-28 transport carries per-request
 * data (such as the validated token) there, not in a session.
 */
public interface CallerResolver {

    Caller resolve(McpRequestContext context);
}
