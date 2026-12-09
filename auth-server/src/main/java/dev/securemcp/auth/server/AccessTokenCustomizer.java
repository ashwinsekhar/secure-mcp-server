package dev.securemcp.auth.server;

import java.util.Collections;
import java.util.UUID;

import dev.securemcp.auth.users.UserAccount;
import dev.securemcp.auth.users.UserRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * Shapes the access token for mcp-server (docs/adr/0007, 0008):
 *
 * <ul>
 * <li>{@code aud} is the RFC 8707 resource bound to this authorization, not the client_id
 *     Spring Authorization Server puts there by default;
 * <li>{@code sub} is the user's stable id, not their username;
 * <li>{@code client_id} names the client; {@code scope} is a space-separated string
 *     (RFC 9068), not a JSON array;
 * <li>the JOSE header {@code typ} is {@code at+jwt} (RFC 9068), so an access token cannot be
 *     mistaken for any other kind of JWT.
 * </ul>
 *
 * iss, exp, iat and jti are set by Spring Authorization Server.
 */
final class AccessTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    static final String ACCESS_TOKEN_TYPE = "at+jwt";

    private final UserRepository users;

    AccessTokenCustomizer(UserRepository users) {
        this.users = users;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }
        String resource = context.getAuthorization() == null ? null
                : ResourceIndicators.boundResource(context.getAuthorization());
        if (resource == null) {
            throw new OAuth2AuthenticationException(ResourceIndicators.error());
        }
        // The user must still exist and be enabled when a token is minted.
        UserAccount user = users.findByUsername(context.getPrincipal().getName())
                .filter(UserAccount::enabled)
                .orElseThrow(() -> new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT));
        UUID subject = user.id();

        context.getJwsHeader().type(ACCESS_TOKEN_TYPE);
        context.getClaims()
                .subject(subject.toString())
                // A singleton list, not List.of(): the claims are stored with the authorization and read
                // back through Spring Authorization Server's Jackson allowlist, which knows this type.
                .audience(Collections.singletonList(resource))
                .claim("client_id", context.getRegisteredClient().getClientId())
                .claim("scope", String.join(" ", context.getAuthorizedScopes().stream().sorted().toList()));
    }
}
