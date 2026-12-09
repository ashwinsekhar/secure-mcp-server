package dev.securemcp.auth.server;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/**
 * Refresh tokens for public clients (docs/adr/0008). Spring Authorization Server issues none
 * to public clients; OAuth 2.1 allows them if they rotate, which they do here: every refresh
 * spends the token and issues a new one, and a spent token presented again revokes the
 * family ({@link ReuseDetectingAuthorizationService}).
 *
 * <p>A family is every refresh token descended from one sign-in. Two limits apply:
 * <ul>
 * <li>idle: each token expires {@code refresh-token-idle-timeout} after it was issued;
 * <li>absolute: no token outlives {@code refresh-token-max-lifetime} after the authorization
 *     code that started the family was issued.
 * </ul>
 */
public final class RefreshTokenPolicy implements OAuth2TokenGenerator<OAuth2RefreshToken> {

    private static final int TOKEN_BYTES = 32;

    private final Duration idleTimeout;
    private final Duration maxLifetime;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public RefreshTokenPolicy(AuthorizationServerProperties settings, Clock clock) {
        this.idleTimeout = settings.refreshTokenIdleTimeout();
        this.maxLifetime = settings.refreshTokenMaxLifetime();
        this.clock = clock;
    }

    @Override
    public OAuth2RefreshToken generate(OAuth2TokenContext context) {
        if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())
                || !context.getRegisteredClient().getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)
                || context.getAuthorization() == null) {
            return null;
        }
        Instant familyStart = familyStart(context.getAuthorization());
        if (familyStart == null) {
            return null;
        }
        Instant now = clock.instant();
        Instant idleExpiry = now.plus(idleTimeout);
        Instant familyExpiry = familyStart.plus(maxLifetime);
        Instant expiresAt = idleExpiry.isBefore(familyExpiry) ? idleExpiry : familyExpiry;
        if (!expiresAt.isAfter(now)) {
            // The family is past its maximum lifetime: no new refresh token.
            return null;
        }
        return new OAuth2RefreshToken(newValue(), now, expiresAt);
    }

    /**
     * Refuses a refresh token past either limit, on this server's clock. (Spring Authorization
     * Server checks the token's expiry as well, on the system clock.)
     */
    public void requireWithinLimits(OAuth2Authorization authorization) {
        Instant now = clock.instant();
        OAuth2Authorization.Token<OAuth2RefreshToken> token = authorization.getRefreshToken();
        Instant familyStart = familyStart(authorization);
        if (token == null || familyStart == null || token.getToken().getExpiresAt() == null
                || !now.isBefore(token.getToken().getExpiresAt()) || !now.isBefore(familyStart.plus(maxLifetime))) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                    "The refresh token has expired: sign in again", null));
        }
    }

    /** When the user signed in: the authorization code that started the family. */
    static Instant familyStart(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<OAuth2AuthorizationCode> code = authorization.getToken(OAuth2AuthorizationCode.class);
        return code == null ? null : code.getToken().getIssuedAt();
    }

    private String newValue() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
