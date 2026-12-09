package dev.securemcp.auth.server;

import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.util.StringUtils;

/**
 * Resource Indicators (RFC 8707), which Spring Authorization Server does not implement. Every
 * authorization request and every token request must name exactly one resource, and it must
 * be one this server issues tokens for; otherwise the answer is invalid_target. The resource
 * chosen at /authorize is bound to the authorization, the token request must repeat it, and
 * it becomes the access token's "aud", so a token for one MCP server is refused by every
 * other (docs/adr/0007).
 */
public final class ResourceIndicators {

    public static final String PARAMETER = "resource";
    public static final String INVALID_TARGET = "invalid_target";

    private static final String ERROR_URI = "https://www.rfc-editor.org/rfc/rfc8707#section-2";

    private final List<String> allowed;

    public ResourceIndicators(List<String> allowed) {
        this.allowed = List.copyOf(allowed);
    }

    /**
     * Runs after Spring Authorization Server's own checks, so the client and redirect_uri are
     * already known to be valid and the error can safely go back to the client.
     */
    public Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authorizationRequestValidator() {
        return context -> {
            OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
            if (!isAllowed(request.getAdditionalParameters().get(PARAMETER))) {
                // Same rule as Spring's own errors: with no redirect_uri in the request, the
                // client's single registered one is used.
                String redirectUri = StringUtils.hasText(request.getRedirectUri()) ? request.getRedirectUri()
                        : context.getRegisteredClient().getRedirectUris().iterator().next();
                OAuth2AuthorizationCodeRequestAuthenticationToken withRedirect =
                        new OAuth2AuthorizationCodeRequestAuthenticationToken(request.getAuthorizationUri(),
                                request.getClientId(), (Authentication) request.getPrincipal(), redirectUri,
                                request.getState(), request.getScopes(), request.getAdditionalParameters());
                throw new OAuth2AuthorizationCodeRequestAuthenticationException(error(), withRedirect);
            }
        };
    }

    /** At the token endpoint: the request must name the resource bound at /authorize. */
    public void requireSameResource(Map<String, Object> tokenRequestParameters, OAuth2Authorization authorization) {
        Object requested = tokenRequestParameters.get(PARAMETER);
        String bound = boundResource(authorization);
        if (!(requested instanceof String value) || bound == null || !value.equals(bound)) {
            throw new OAuth2AuthenticationException(error());
        }
    }

    public boolean isAllowed(Object value) {
        // A repeated parameter arrives as String[]: more than one resource is refused.
        return value instanceof String resource && allowed.contains(resource);
    }

    /** The resource chosen at /authorize, or null if the authorization has none. */
    public static String boundResource(OAuth2Authorization authorization) {
        OAuth2AuthorizationRequest request = authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
        if (request == null) {
            return null;
        }
        return request.getAdditionalParameters().get(PARAMETER) instanceof String resource ? resource : null;
    }

    static OAuth2Error error() {
        return new OAuth2Error(INVALID_TARGET, "OAuth 2.0 Parameter: resource", ERROR_URI);
    }
}
