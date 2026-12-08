package dev.securemcp.mcp.auth;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;

/**
 * Accepts the token from the Authorization header only. The MCP authorization spec forbids
 * tokens in the query string: URLs end up in logs, browser history and Referer headers.
 * Rather than ignore such a token (and answer "no token", which hides the mistake), the
 * request is refused with invalid_request (RFC 6750 3.1).
 *
 * <p>Only the raw query string is inspected: {@code getParameter} would also parse a
 * form-encoded body and consume it before the MCP transport reads it.
 */
class QueryStringRejectingBearerTokenResolver implements BearerTokenResolver {

    private final DefaultBearerTokenResolver headerOnly = new DefaultBearerTokenResolver();

    @Override
    public String resolve(HttpServletRequest request) {
        if (hasAccessTokenParameter(request.getQueryString())) {
            throw new OAuth2AuthenticationException(
                    BearerTokenErrors.invalidRequest("Access tokens must not be sent in the query string"));
        }
        return headerOnly.resolve(request);
    }

    static boolean hasAccessTokenParameter(String query) {
        if (query == null) {
            return false;
        }
        for (String pair : query.split("&")) {
            String name = pair.split("=", 2)[0];
            try {
                name = URLDecoder.decode(name, StandardCharsets.UTF_8);
            }
            catch (IllegalArgumentException malformed) {
                // Leave it encoded; it cannot be "access_token" then anyway.
            }
            if (name.equals("access_token")) {
                return true;
            }
        }
        return false;
    }
}
