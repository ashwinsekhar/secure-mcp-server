package dev.securemcp.auth.server;

import java.time.Clock;
import java.util.List;
import java.util.Set;

import dev.securemcp.auth.clients.ClientMetadataDocuments;
import dev.securemcp.auth.clients.ClientRegistrationProperties;
import dev.securemcp.auth.clients.ConfirmingConsentService;
import dev.securemcp.auth.clients.DynamicRegistration;
import dev.securemcp.auth.clients.MetadataDocumentResolutionFilter;
import dev.securemcp.auth.clients.RegistrationRateLimitFilter;
import dev.securemcp.auth.users.UserRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

/**
 * Spring Authorization Server, with what the MCP authorization spec needs on top
 * (docs/adr/0008): RFC 8707 resource indicators, RFC 9207 iss on every authorization
 * response, access tokens shaped for mcp-server, and metadata that lists only what works.
 * PKCE (S256 only, required) and exact redirect URI matching are Spring's own.
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfiguration {

    static final String LOGIN_PAGE = "/login";

    /** Spring Authorization Server's default path, which this server keeps. */
    static final String AUTHORIZATION_ENDPOINT = "/oauth2/authorize";
    static final String REGISTRATION_ENDPOINT = "/oauth2/register";
    static final String REVOCATION_ENDPOINT = "/oauth2/revoke";

    /** Served by the browser-facing chain (ConsentController). */
    public static final String CONSENT_PAGE = "/oauth2/consent";

    /** The OAuth endpoints: their own chain, ahead of the browser pages. */
    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurity(HttpSecurity http, AuthorizationServerProperties settings,
            OAuth2AuthorizationService authorizations, RegisteredClientRepository clients, RefreshTokenPolicy refreshTokens,
            OAuth2TokenGenerator<OAuth2Token> tokenGenerator, UserRepository users,
            ClientMetadataDocuments documents, DynamicRegistration dynamicRegistration,
            ClientRegistrationProperties registration, Clock clock) throws Exception {
        ResourceIndicators resources = new ResourceIndicators(settings.resourceIds());
        RoleScopes roleScopes = new RoleScopes(users, authorizations);
        IssuerOnRedirects issuerOnRedirects = new IssuerOnRedirects(settings.issuer().toString());
        LoginUrlAuthenticationEntryPoint signIn = new LoginUrlAuthenticationEntryPoint(LOGIN_PAGE);

        http.oauth2AuthorizationServer(server -> {
            http.securityMatcher(server.getEndpointsMatcher());
            server
                    // Explicitly: found by type, Spring would quietly fall back to its own generators,
                    // which give public clients no refresh token.
                    .tokenGenerator(tokenGenerator)
                    .authorizationEndpoint(endpoint -> endpoint
                            // Spring's checks first (client, redirect_uri, scope, PKCE), then ours.
                            .authorizationCodeRequestAuthenticationValidator(
                                    new OAuth2AuthorizationCodeRequestAuthenticationValidator()
                                            .andThen(resources.authorizationRequestValidator()))
                            .consentPage(CONSENT_PAGE)
                            // The stored consent only ever holds scopes the user may grant.
                            .authenticationProviders(providers -> providers.forEach(provider -> {
                                if (provider instanceof OAuth2AuthorizationConsentAuthenticationProvider consent) {
                                    consent.setAuthorizationConsentCustomizer(context -> {
                                        Set<String> grantable = users
                                                .findByUsername(context.getAuthorization().getPrincipalName())
                                                .map(user -> Scopes.grantableBy(user.role())).orElse(Set.of());
                                        context.getAuthorizationConsent().authorities(authorities -> authorities
                                                .removeIf(authority -> !grantable.contains(
                                                        authority.getAuthority().replaceFirst("^SCOPE_", ""))));
                                    });
                                }
                            }))
                            .authorizationResponseHandler(issuerOnRedirects)
                            .errorResponseHandler(issuerOnRedirects))
                    // Deprecated fallback for clients without metadata documents: open, public clients
                    // only, rate-limited (RegistrationRateLimitFilter), unused clients pruned.
                    .clientRegistrationEndpoint(endpoint -> endpoint
                            .openRegistrationAllowed(true)
                            .authenticationProviders(providers -> providers.forEach(provider -> {
                                if (provider instanceof OAuth2ClientRegistrationAuthenticationProvider registering) {
                                    // Spring's strict redirect URI and jwks_uri checks; its scope check
                                    // refuses any scope, which MCP clients send, so ours replaces it.
                                    registering.setAuthenticationValidator(
                                            OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR
                                                    .andThen(OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_JWK_SET_URI_VALIDATOR)
                                                    .andThen(dynamicRegistration.validator()));
                                    registering.setRegisteredClientConverter(dynamicRegistration.converter());
                                }
                            })))
                    // Public clients present only a client_id when refreshing or revoking (see PublicClientTokenAuthentication).
                    .clientAuthentication(client -> client
                            .authenticationConverters(converters -> converters.add(0,
                                    new PublicClientTokenAuthentication.Converter(REVOCATION_ENDPOINT)))
                            .authenticationProviders(providers -> providers.add(0,
                                    new PublicClientTokenAuthentication.Provider(clients))))
                    .tokenEndpoint(token -> token.authenticationProviders(providers -> providers.replaceAll(provider -> {
                        if (provider instanceof OAuth2AuthorizationCodeAuthenticationProvider) {
                            return new ResourceBoundAuthorizationCodeProvider(provider, authorizations, resources, roleScopes);
                        }
                        if (provider instanceof OAuth2RefreshTokenAuthenticationProvider) {
                            return new RefreshTokenGrantProvider(provider, authorizations, resources, refreshTokens, roleScopes);
                        }
                        return provider;
                    })))
                    // RFC 7009: a client revokes only its own tokens; a refresh token ends its family.
                    .tokenRevocationEndpoint(revocation -> revocation.authenticationProviders(providers -> providers
                            .replaceAll(provider -> provider instanceof OAuth2TokenRevocationAuthenticationProvider
                                    ? new FamilyRevocationProvider(provider, authorizations) : provider)))
                    .authorizationServerMetadataEndpoint(metadata -> metadata
                            .authorizationServerMetadataCustomizer(builder -> builder
                                    // Only what this server actually supports for its clients.
                                    .responseTypes(types -> types.retainAll(List.of("code")))
                                    .grantTypes(types -> types.retainAll(List.of(
                                            AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                            AuthorizationGrantType.REFRESH_TOKEN.getValue())))
                                    .tokenEndpointAuthenticationMethods(methods -> {
                                        methods.clear();
                                        methods.add(ClientAuthenticationMethod.NONE.getValue());
                                    })
                                    .tokenRevocationEndpointAuthenticationMethods(methods -> {
                                        methods.clear();
                                        methods.add(ClientAuthenticationMethod.NONE.getValue());
                                    })
                                    .codeChallengeMethods(methods -> methods.retainAll(List.of("S256")))
                                    .scopes(scopes -> {
                                        scopes.clear();
                                        scopes.addAll(Scopes.ALL);
                                    })
                                    .claims(claims -> {
                                        // Device flow, PAR and introspection need client types
                                        // this server does not register.
                                        claims.remove("device_authorization_endpoint");
                                        claims.remove("pushed_authorization_request_endpoint");
                                        claims.remove("introspection_endpoint");
                                        claims.remove("introspection_endpoint_auth_methods_supported");
                                        claims.remove("tls_client_certificate_bound_access_tokens");
                                        claims.remove("dpop_signing_alg_values_supported");
                                    })
                                    .claim("client_id_metadata_document_supported", true)
                                    .claim("authorization_response_iss_parameter_supported", true)));
        });
        http
                // Spring exempts its endpoints from CSRF; the consent POST still needs the token.
                .addFilterAfter(new ConsentCsrfFilter(), CsrfFilter.class)
                // A client_id that is a metadata document URL is resolved before Spring looks it up.
                .addFilterAfter(new MetadataDocumentResolutionFilter(AUTHORIZATION_ENDPOINT, documents, signIn),
                        CsrfFilter.class)
                .addFilterAfter(new RegistrationRateLimitFilter(REGISTRATION_ENDPOINT, registration, clock),
                        CsrfFilter.class)
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.POST, REGISTRATION_ENDPOINT).permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        // Not signed in at the authorization endpoint: the sign-in page, then back.
                        .defaultAuthenticationEntryPointFor(signIn,
                                PathPatternRequestMatcher.withDefaults().matcher(AUTHORIZATION_ENDPOINT))
                        // Every other endpoint is for machines: an OAuth error, never a redirect.
                        .defaultAuthenticationEntryPointFor(new InvalidClientEntryPoint(), AnyRequestMatcher.INSTANCE));
        return http.build();
    }

    /** The issuer from configuration: never derived from the Host header of a request. */
    @Bean
    AuthorizationServerSettings authorizationServerSettings(AuthorizationServerProperties settings) {
        return AuthorizationServerSettings.builder()
                .issuer(settings.issuer().toString())
                .multipleIssuersAllowed(false)
                .build();
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcOperations jdbc) {
        return new JdbcRegisteredClientRepository(jdbc);
    }

    /** Spring's JDBC store, with refresh token reuse detection around it. */
    @Bean
    OAuth2AuthorizationService authorizationService(JdbcOperations jdbc, RegisteredClientRepository clients,
            RefreshTokenHistory history) {
        return new ReuseDetectingAuthorizationService(new JdbcOAuth2AuthorizationService(jdbc, clients), history);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbc,
            RegisteredClientRepository clients, ClientMetadataDocuments documents) {
        // The first consent to a client from a metadata document makes it permanent.
        return new ConfirmingConsentService(new JdbcOAuth2AuthorizationConsentService(jdbc, clients), documents);
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenCustomizer(UserRepository users) {
        return new AccessTokenCustomizer(users);
    }

    @Bean
    RefreshTokenPolicy refreshTokenPolicy(AuthorizationServerProperties settings, Clock clock) {
        return new RefreshTokenPolicy(settings, clock);
    }

    /**
     * JWT access tokens (signed with the current key, shaped by the customizer) and rotating refresh tokens, for public clients too. No opaque access tokens.
     */
    @Bean
    OAuth2TokenGenerator<OAuth2Token> tokenGenerator(JwtEncoder encoder, OAuth2TokenCustomizer<JwtEncodingContext> customizer,
            RefreshTokenPolicy refreshTokens) {
        JwtGenerator jwt = new JwtGenerator(encoder);
        jwt.setJwtCustomizer(customizer);
        return new DelegatingOAuth2TokenGenerator(jwt, refreshTokens);
    }
}
