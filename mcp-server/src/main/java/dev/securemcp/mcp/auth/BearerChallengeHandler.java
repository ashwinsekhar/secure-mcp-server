package dev.securemcp.mcp.auth;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import tools.jackson.databind.json.JsonMapper;

/**
 * Writes every 401 and token-related 400 with the WWW-Authenticate challenge the MCP
 * authorization spec asks for (RFC 6750 3, RFC 9728 5.1).
 *
 * <ul>
 * <li>No token: 401, {@code Bearer resource_metadata="...", scope="..."} with no error code.
 * <li>Invalid, expired or wrong-audience token: 401 with {@code error="invalid_token"}.
 * <li>Token sent in the query string: 400 with {@code error="invalid_request"}.
 * </ul>
 *
 * The resource_metadata URL comes from configuration, never from the request's Host header,
 * so a client cannot be pointed at metadata on a host of its choosing.
 */
class BearerChallengeHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String resourceMetadata;

    BearerChallengeHandler(AuthProperties properties) {
        this.resourceMetadata = properties.metadataUri().toString();
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        Map<String, String> challenge = new LinkedHashMap<>();
        challenge.put("resource_metadata", resourceMetadata);
        challenge.put("scope", String.join(" ", ResourceServerConfiguration.BASIC_SCOPES));

        if (exception instanceof OAuth2AuthenticationException oauth
                && OAuth2ErrorCodes.INVALID_REQUEST.equals(oauth.getError().getErrorCode())) {
            String description = "Send the access token in the Authorization header only";
            challenge.put("error", OAuth2ErrorCodes.INVALID_REQUEST);
            challenge.put("error_description", description);
            write(response, HttpServletResponse.SC_BAD_REQUEST, challenge, OAuth2ErrorCodes.INVALID_REQUEST, description);
        }
        else if (exception instanceof OAuth2AuthenticationException) {
            // One fixed description: the validator's message can quote claims, and telling a
            // caller which check failed (issuer? audience? signature?) only helps an attacker.
            String description = "The access token is invalid, expired or not issued for this resource";
            challenge.put("error", OAuth2ErrorCodes.INVALID_TOKEN);
            challenge.put("error_description", description);
            write(response, HttpServletResponse.SC_UNAUTHORIZED, challenge, OAuth2ErrorCodes.INVALID_TOKEN, description);
        }
        else {
            // No credentials at all: RFC 6750 3.1 says not to include an error code.
            write(response, HttpServletResponse.SC_UNAUTHORIZED, challenge, null, null);
        }
    }

    /** A valid token on a path closed to everyone: plain 403, there is no scope to ask for. */
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException exception)
            throws IOException {
        response.sendError(HttpServletResponse.SC_FORBIDDEN);
    }

    private static void write(HttpServletResponse response, int status, Map<String, String> challenge, String error,
            String description) throws IOException {
        response.setStatus(status);
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, header(challenge));
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        if (error != null) {
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getOutputStream().write(JSON.writeValueAsBytes(Map.of("error", error,
                    "error_description", description)));
        }
    }

    /** {@code Bearer k1="v1", k2="v2"}. Every value is from configuration or a constant, never the request. */
    static String header(Map<String, String> parameters) {
        return "Bearer " + parameters.entrySet().stream()
                .map(entry -> entry.getKey() + "=\"" + entry.getValue() + "\"")
                .collect(Collectors.joining(", "));
    }
}
