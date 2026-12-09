package dev.securemcp.auth.clients;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import dev.securemcp.auth.server.AuthorizationServerProperties;
import dev.securemcp.auth.server.PublicClients;
import dev.securemcp.auth.server.Scopes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.convert.converter.Converter;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * Dynamic Client Registration (RFC 7591), deprecated by the MCP spec in favour of metadata
 * documents and kept as a fallback (docs/adr/0008): public clients only, redirect URIs that
 * are https or on localhost, and the same client shape as every other client. Rate limits
 * are in {@link RegistrationRateLimitFilter}; clients never used are pruned here.
 */
public final class DynamicRegistration {

    private static final Logger log = LoggerFactory.getLogger(DynamicRegistration.class);

    static final String ID_PREFIX = "dcr:";
    private static final Set<String> GRANT_TYPES = Set.of("authorization_code", "refresh_token");

    private final AuthorizationServerProperties authorization;
    private final ClientRegistrationProperties.Dynamic settings;
    private final JdbcClient jdbc;
    private final Clock clock;

    public DynamicRegistration(AuthorizationServerProperties authorization, ClientRegistrationProperties settings,
            JdbcClient jdbc, Clock clock) {
        this.authorization = authorization;
        this.settings = settings.dynamic();
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** Runs after Spring's own checks of the registration request. */
    public Consumer<OAuth2ClientRegistrationAuthenticationContext> validator() {
        return context -> {
            OAuth2ClientRegistration request = context.<OAuth2ClientRegistrationAuthenticationToken>getAuthentication()
                    .getClientRegistration();
            if (request.getTokenEndpointAuthenticationMethod() == null) {
                // RFC 7591 would default to client_secret_basic, which needs a secret.
                throw error("invalid_client_metadata", "token_endpoint_auth_method is missing: send "
                        + "token_endpoint_auth_method \"none\". Only public clients may register.");
            }
            if (!"none".equals(request.getTokenEndpointAuthenticationMethod())) {
                throw error("invalid_client_metadata",
                        "token_endpoint_auth_method must be \"none\": only public clients may register");
            }
            List<String> redirectUris = request.getRedirectUris();
            if (redirectUris == null || redirectUris.isEmpty()
                    || redirectUris.size() > ClientMetadataDocuments.MAX_REDIRECT_URIS
                    || !redirectUris.stream().allMatch(ClientUris::isAcceptableRedirectUri)) {
                throw error("invalid_redirect_uri",
                        "redirect_uris must be 1 to 10 URIs, https or http on localhost, without a fragment");
            }
            List<String> grantTypes = request.getGrantTypes();
            if (grantTypes != null && !grantTypes.isEmpty()
                    && (!grantTypes.contains("authorization_code") || !GRANT_TYPES.containsAll(grantTypes))) {
                throw error("invalid_client_metadata", "grant_types must be authorization_code and refresh_token");
            }
            // A requested scope must be one this server knows. The client gets the standard set
            // either way: what a user may grant is decided at consent, by role.
            List<String> scopes = request.getScopes();
            if (scopes != null && !Scopes.ALL.containsAll(scopes)) {
                throw error("invalid_scope", "scope may only contain " + String.join(", ", Scopes.ALL));
            }
            List<String> responseTypes = request.getResponseTypes();
            if (responseTypes != null && !List.of("code").containsAll(responseTypes)) {
                throw error("invalid_client_metadata", "response_types may only contain \"code\"");
            }
        };
    }

    /** Every registration becomes the standard public client, whatever else it asked for. */
    public Converter<OAuth2ClientRegistration, RegisteredClient> converter() {
        return request -> {
            String name = request.getClientName() == null ? ""
                    : request.getClientName().replaceAll("\\p{Cntrl}", "").strip();
            if (name.length() > ClientMetadataDocuments.MAX_NAME_LENGTH) {
                name = name.substring(0, ClientMetadataDocuments.MAX_NAME_LENGTH);
            }
            String clientId = UUID.randomUUID().toString();
            RegisteredClient client = PublicClients.create(ID_PREFIX + UUID.randomUUID(), clientId,
                    name.isEmpty() ? "Unnamed client " + clientId.substring(0, 8) : name, request.getRedirectUris(),
                    authorization);
            log.info("Registered dynamic client {} ({}) with redirect URIs {}", clientId, client.getClientName(),
                    request.getRedirectUris());
            return RegisteredClient.from(client).clientIdIssuedAt(clock.instant()).build();
        };
    }

    /** Hourly: deletes registered clients never used for an authorization within unused-ttl. */
    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    public void pruneUnused() {
        int deleted = jdbc.sql("""
                        DELETE FROM oauth2_registered_client c
                        WHERE c.id LIKE 'dcr:%' AND c.client_id_issued_at < :cutoff
                          AND NOT EXISTS (SELECT 1 FROM oauth2_authorization a WHERE a.registered_client_id = c.id)
                          AND NOT EXISTS (SELECT 1 FROM oauth2_authorization_consent s WHERE s.registered_client_id = c.id)""")
                .param("cutoff", OffsetDateTime.ofInstant(clock.instant().minus(settings.unusedTtl()), ZoneOffset.UTC))
                .update();
        if (deleted > 0) {
            log.info("Deleted {} dynamically registered client(s) that were never used", deleted);
        }
    }

    private static OAuth2AuthenticationException error(String code, String description) {
        return new OAuth2AuthenticationException(new OAuth2Error(code, description, null));
    }
}
