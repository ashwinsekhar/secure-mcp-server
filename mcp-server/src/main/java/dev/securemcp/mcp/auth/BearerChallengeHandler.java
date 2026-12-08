package dev.securemcp.mcp.auth;

import java.io.IOException;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import dev.securemcp.mcp.caller.Caller;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import tools.jackson.databind.json.JsonMapper;

/**
 * Writes every 401, 403 and token-related 400 with the WWW-Authenticate challenge the MCP
 * authorization spec asks for (RFC 6750 3, RFC 9728 5.1), and records each refusal
 * ({@link RefusedCallRecorder}: a DENIED audit event for 403, a log line and a metric for 401).
 *
 * <ul>
 * <li>No token: 401, {@code Bearer resource_metadata="...", scope="..."} with no error code. The
 *     scope is what the called tool needs, or the basic set ({@link ScopePolicy#challengeScopes}).
 * <li>Invalid, expired or wrong-audience token: 401 with {@code error="invalid_token"}.
 * <li>Token sent in the query string: 400 with {@code error="invalid_request"}.
 * <li>Valid token without the scope the call needs: 403 with {@code error="insufficient_scope"}
 *     and every scope the call needs in one challenge.
 * </ul>
 *
 * The resource_metadata URL comes from configuration, never from the request's Host header,
 * so a client cannot be pointed at metadata on a host of its choosing.
 */
class BearerChallengeHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final String resourceMetadata;
    private final RefusedCallRecorder recorder;

    BearerChallengeHandler(AuthProperties properties, RefusedCallRecorder recorder) {
        this.resourceMetadata = properties.metadataUri().toString();
        this.recorder = recorder;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        McpCall call = McpCall.of(request);
        Map<String, String> challenge = new LinkedHashMap<>();
        challenge.put("resource_metadata", resourceMetadata);
        // What this call needs if it names one of our tools, so the client asks for the right
        // scope first time; the basic set otherwise.
        challenge.put("scope", String.join(" ", sorted(ScopePolicy.challengeScopes(call))));

        if (exception instanceof OAuth2AuthenticationException oauth
                && OAuth2ErrorCodes.INVALID_REQUEST.equals(oauth.getError().getErrorCode())) {
            String description = "Send the access token in the Authorization header only";
            challenge.put("error", OAuth2ErrorCodes.INVALID_REQUEST);
            challenge.put("error_description", description);
            recorder.unauthenticated(call, HttpServletResponse.SC_BAD_REQUEST, OAuth2ErrorCodes.INVALID_REQUEST,
                    request.getRemoteAddr());
            write(response, HttpServletResponse.SC_BAD_REQUEST, challenge, OAuth2ErrorCodes.INVALID_REQUEST, description);
        }
        else if (exception instanceof OAuth2AuthenticationException) {
            // One fixed description: the validator's message can quote claims, and telling a
            // caller which check failed (issuer? audience? signature?) only helps an attacker.
            String description = "The access token is invalid, expired or not issued for this resource";
            challenge.put("error", OAuth2ErrorCodes.INVALID_TOKEN);
            challenge.put("error_description", description);
            recorder.unauthenticated(call, HttpServletResponse.SC_UNAUTHORIZED, OAuth2ErrorCodes.INVALID_TOKEN,
                    request.getRemoteAddr());
            write(response, HttpServletResponse.SC_UNAUTHORIZED, challenge, OAuth2ErrorCodes.INVALID_TOKEN, description);
        }
        else {
            // No credentials at all: RFC 6750 3.1 says not to include an error code.
            recorder.unauthenticated(call, HttpServletResponse.SC_UNAUTHORIZED, "missing_token",
                    request.getRemoteAddr());
            write(response, HttpServletResponse.SC_UNAUTHORIZED, challenge, null, null);
        }
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException exception)
            throws IOException {
        McpCall call = McpCall.of(request);
        Set<String> required = ScopePolicy.requiredScopes(call);
        if (required.isEmpty()) {
            // Not a scope problem (e.g. a path that is closed to everyone): plain 403.
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        List<String> granted = grantedScopes(authentication);
        String description = "This call needs scope " + String.join(" ", sorted(required));

        Map<String, String> challenge = new LinkedHashMap<>();
        challenge.put("error", OAuth2ErrorCodes.INSUFFICIENT_SCOPE);
        challenge.put("scope", String.join(" ", sorted(required)));
        challenge.put("resource_metadata", resourceMetadata);
        challenge.put("error_description", description);

        Caller caller = authentication instanceof JwtAuthenticationToken jwt ? TokenCallers.from(jwt.getToken())
                : Caller.UNKNOWN;
        recorder.denied(call, caller, OAuth2ErrorCodes.INSUFFICIENT_SCOPE, Map.of(
                "required_scope", String.join(" ", sorted(required)),
                "granted_scope", String.join(" ", granted)));
        write(response, HttpServletResponse.SC_FORBIDDEN, challenge, OAuth2ErrorCodes.INSUFFICIENT_SCOPE, description);
    }

    static List<String> grantedScopes(Authentication authentication) {
        if (authentication == null) {
            return List.of();
        }
        return authentication.getAuthorities().stream()
                .map(authority -> authority.getAuthority())
                .filter(name -> name.startsWith("SCOPE_"))
                .map(name -> name.substring("SCOPE_".length()))
                .sorted()
                .toList();
    }

    private static List<String> sorted(Collection<String> scopes) {
        return scopes.stream().sorted().toList();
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
