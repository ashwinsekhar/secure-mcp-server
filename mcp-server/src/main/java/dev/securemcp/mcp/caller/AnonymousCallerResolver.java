package dev.securemcp.mcp.caller;

import io.modelcontextprotocol.modern.server.McpRequestContext;

import org.springframework.stereotype.Component;

/** Every call is "anonymous" with no client. Replaced when authorization lands. */
@Component
public class AnonymousCallerResolver implements CallerResolver {

    @Override
    public Caller resolve(McpRequestContext context) {
        return Caller.ANONYMOUS;
    }
}
