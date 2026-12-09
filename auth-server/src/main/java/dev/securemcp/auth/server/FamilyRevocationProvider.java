package dev.securemcp.auth.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;

/**
 * Token revocation (RFC 7009), as Spring does it (a client may revoke only its own tokens;
 * an unknown token is a success), plus: revoking a refresh token ends its whole family, so
 * no token rotated from the same sign-in works afterwards. A spent refresh token from the
 * family already ends it, through reuse detection ({@link ReuseDetectingAuthorizationService}).
 */
final class FamilyRevocationProvider implements AuthenticationProvider {

    private static final Logger log = LoggerFactory.getLogger(FamilyRevocationProvider.class);

    private final AuthenticationProvider delegate;
    private final OAuth2AuthorizationService authorizations;

    FamilyRevocationProvider(AuthenticationProvider delegate, OAuth2AuthorizationService authorizations) {
        this.delegate = delegate;
        this.authorizations = authorizations;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        Authentication result = delegate.authenticate(authentication);
        if (result != null && result.isAuthenticated()) {
            String token = ((OAuth2TokenRevocationAuthenticationToken) authentication).getToken();
            OAuth2Authorization family = authorizations.findByToken(token, OAuth2TokenType.REFRESH_TOKEN);
            if (family != null) {
                authorizations.remove(family);
                log.info("Refresh token revoked by client {}; its family {} is ended", family.getRegisteredClientId(),
                        family.getId());
            }
        }
        return result;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
