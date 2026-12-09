package dev.securemcp.auth.server;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;

/**
 * The refresh token grant, with this server's rules in front of Spring Authorization
 * Server's: reuse detection (the lookup itself, through
 * {@link ReuseDetectingAuthorizationService}), then the RFC 8707 resource, which must be the
 * one bound at sign-in, then the idle and absolute limits ({@link RefreshTokenPolicy}), then
 * the user's current role ({@link RoleScopes}).
 * Nothing is spent when one of these refuses.
 */
final class RefreshTokenGrantProvider implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final OAuth2AuthorizationService authorizations;
    private final ResourceIndicators resources;
    private final RefreshTokenPolicy policy;
    private final RoleScopes roleScopes;

    RefreshTokenGrantProvider(AuthenticationProvider delegate, OAuth2AuthorizationService authorizations,
            ResourceIndicators resources, RefreshTokenPolicy policy, RoleScopes roleScopes) {
        this.delegate = delegate;
        this.authorizations = authorizations;
        this.resources = resources;
        this.policy = policy;
        this.roleScopes = roleScopes;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        OAuth2RefreshTokenAuthenticationToken request = (OAuth2RefreshTokenAuthenticationToken) authentication;
        OAuth2Authorization authorization = authorizations.findByToken(request.getRefreshToken(),
                OAuth2TokenType.REFRESH_TOKEN);
        if (authorization != null) {
            resources.requireSameResource(request.getAdditionalParameters(), authorization);
            policy.requireWithinLimits(authorization);
            roleScopes.narrow(authorization);
        }
        // Unknown, spent or revoked tokens: Spring's provider answers invalid_grant.
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
