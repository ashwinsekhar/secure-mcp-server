package dev.securemcp.auth.server;

import java.util.List;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

/**
 * The one shape every client here has (docs/adr/0008): public (no secret, auth method
 * "none"), authorization code with PKCE required, every scope this server knows, and
 * short-lived JWT access tokens. Pre-registered, DCR and CIMD clients all come from this, so
 * they cannot drift apart.
 */
public final class PublicClients {

    private PublicClients() {
    }

    public static RegisteredClient create(String id, String clientId, String clientName, List<String> redirectUris,
            AuthorizationServerProperties settings) {
        return RegisteredClient.withId(id)
                .clientId(clientId)
                .clientName(clientName)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                // Rotated on every use, reuse revokes the family, and both lifetimes are capped
                // (RefreshTokenPolicy, ReuseDetectingAuthorizationService).
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUris(uris -> uris.addAll(redirectUris))
                .scopes(scopes -> scopes.addAll(Scopes.ALL))
                .clientSettings(ClientSettings.builder()
                        // PKCE (S256 only: Spring Authorization Server rejects "plain") for every client.
                        .requireProofKey(true)
                        // The user sees and approves what each client gets; remembered, revocable.
                        .requireAuthorizationConsent(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(settings.accessTokenTtl())
                        .authorizationCodeTimeToLive(settings.authorizationCodeTtl())
                        .refreshTokenTimeToLive(settings.refreshTokenIdleTimeout())
                        .reuseRefreshTokens(false)
                        .build())
                .build();
    }
}
