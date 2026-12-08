package dev.securemcp.mcp.caller;

import io.modelcontextprotocol.modern.server.McpRequestContext;

import org.springframework.stereotype.Component;

/**
 * The caller from the validated access token, which the auth layer puts in the request's
 * transport context (see ResourceServerConfiguration#callerContextExtractor). Every /mcp
 * request is authenticated before it gets here, so a missing caller is a wiring bug: the call
 * fails rather than run as an unknown user.
 */
@Component
public class TransportContextCallerResolver implements CallerResolver {

    public static final String KEY = Caller.class.getName();

    @Override
    public Caller resolve(McpRequestContext context) {
        if (context.transportContext() != null && context.transportContext().get(KEY) instanceof Caller caller) {
            return caller;
        }
        throw new IllegalStateException("No authenticated caller in the MCP request context");
    }
}
