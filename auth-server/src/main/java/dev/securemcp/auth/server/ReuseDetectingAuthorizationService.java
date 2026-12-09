package dev.securemcp.auth.server;

import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

/**
 * Refresh token reuse detection (OAuth 2.1 4.3.1, RFC 9700 4.14.2), around Spring
 * Authorization Server's store.
 *
 * <p>When a refresh rotates the token, the spent one is recorded (as a hash). When a spent
 * token is presented again, either the client or an attacker holds a copy that should not
 * exist, and there is no telling which: the whole authorization is removed, so every refresh
 * token in the family stops working and the user must sign in again. Access tokens already
 * issued stay valid at mcp-server until they expire (10 minutes): JWTs are not looked up.
 */
public final class ReuseDetectingAuthorizationService implements OAuth2AuthorizationService {

    private static final Logger log = LoggerFactory.getLogger(ReuseDetectingAuthorizationService.class);

    private final OAuth2AuthorizationService delegate;
    private final RefreshTokenHistory history;

    public ReuseDetectingAuthorizationService(OAuth2AuthorizationService delegate, RefreshTokenHistory history) {
        this.delegate = delegate;
        this.history = history;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        OAuth2Authorization stored = delegate.findById(authorization.getId());
        String spent = refreshTokenValue(stored);
        if (spent != null && !spent.equals(refreshTokenValue(authorization))) {
            history.recordSpent(spent, authorization.getId());
        }
        delegate.save(authorization);
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        OAuth2Authorization found = delegate.findByToken(token, tokenType);
        if (found != null || !(tokenType == null || OAuth2TokenType.REFRESH_TOKEN.equals(tokenType))) {
            return found;
        }
        Optional<String> family = history.authorizationOfSpent(token);
        if (family.isPresent()) {
            OAuth2Authorization authorization = delegate.findById(family.get());
            if (authorization != null) {
                delegate.remove(authorization);
            }
            log.warn("A spent refresh token was presented again: revoked authorization {} (client {}, user {})",
                    family.get(), authorization == null ? "?" : authorization.getRegisteredClientId(),
                    authorization == null ? "?" : authorization.getPrincipalName());
        }
        return null;
    }

    private static String refreshTokenValue(OAuth2Authorization authorization) {
        if (authorization == null) {
            return null;
        }
        OAuth2Authorization.Token<OAuth2RefreshToken> token = authorization.getRefreshToken();
        return token == null ? null : token.getToken().getTokenValue();
    }
}
