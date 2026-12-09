package dev.securemcp.auth.server;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;

/**
 * The authorization code grant, with RFC 8707 on the token request: the request must name the
 * resource that was bound at /authorize, or it gets invalid_target (docs/adr/0008). The
 * authorized scopes are then narrowed to the user's role ({@link RoleScopes}).
 *
 * <p>The check only runs while the code is still active. A used or expired code goes straight
 * to Spring Authorization Server's provider, which refuses it and, for a code used twice,
 * revokes the tokens already issued from it: a replayed code with a wrong resource must not
 * dodge that.
 */
final class ResourceBoundAuthorizationCodeProvider implements AuthenticationProvider {

    private static final OAuth2TokenType CODE = new OAuth2TokenType(OAuth2ParameterNames.CODE);

    private final AuthenticationProvider delegate;
    private final OAuth2AuthorizationService authorizations;
    private final ResourceIndicators resources;
    private final RoleScopes roleScopes;

    ResourceBoundAuthorizationCodeProvider(AuthenticationProvider delegate, OAuth2AuthorizationService authorizations,
            ResourceIndicators resources, RoleScopes roleScopes) {
        this.delegate = delegate;
        this.authorizations = authorizations;
        this.resources = resources;
        this.roleScopes = roleScopes;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        OAuth2AuthorizationCodeAuthenticationToken request = (OAuth2AuthorizationCodeAuthenticationToken) authentication;
        OAuth2Authorization authorization = authorizations.findByToken(request.getCode(), CODE);
        if (authorization != null) {
            OAuth2Authorization.Token<OAuth2AuthorizationCode> code = authorization.getToken(OAuth2AuthorizationCode.class);
            if (code != null && code.isActive()) {
                resources.requireSameResource(request.getAdditionalParameters(), authorization);
                roleScopes.narrow(authorization);
            }
        }
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
