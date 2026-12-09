package dev.securemcp.auth.server;

import java.util.Set;
import java.util.TreeSet;

import dev.securemcp.auth.users.UserAccount;
import dev.securemcp.auth.users.UserRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;

/**
 * The role rule at token time (docs/adr/0008): before a code or refresh token is exchanged,
 * the authorization is narrowed to the scopes the user's role allows today, and saved. Spring
 * Authorization Server then issues exactly those, in the token and in the response. Consent
 * may have been given under an older role, or with a forged form; it does not matter here.
 */
final class RoleScopes {

    private final UserRepository users;
    private final OAuth2AuthorizationService authorizations;

    RoleScopes(UserRepository users, OAuth2AuthorizationService authorizations) {
        this.users = users;
        this.authorizations = authorizations;
    }

    void narrow(OAuth2Authorization authorization) {
        UserAccount user = users.findByUsername(authorization.getPrincipalName())
                .filter(UserAccount::enabled)
                .orElseThrow(() -> new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT));
        Set<String> allowed = new TreeSet<>(authorization.getAuthorizedScopes());
        allowed.retainAll(Scopes.grantableBy(user.role()));
        if (allowed.isEmpty()) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE,
                    "None of the authorized scopes may be granted by this user", null));
        }
        if (!allowed.equals(authorization.getAuthorizedScopes())) {
            authorizations.save(OAuth2Authorization.from(authorization).authorizedScopes(allowed).build());
        }
    }
}
