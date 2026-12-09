package dev.securemcp.auth.server;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.UUID;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.securemcp.auth.users.UserRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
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

    /** The OAuth endpoints: their own chain, ahead of the browser pages. */
    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurity(HttpSecurity http, AuthorizationServerProperties settings,
            OAuth2AuthorizationService authorizations) throws Exception {
        ResourceIndicators resources = new ResourceIndicators(settings.resourceIds());
        IssuerOnRedirects issuerOnRedirects = new IssuerOnRedirects(settings.issuer().toString());

        http.oauth2AuthorizationServer(server -> {
            http.securityMatcher(server.getEndpointsMatcher());
            server
                    .authorizationEndpoint(endpoint -> endpoint
                            // Spring's checks first (client, redirect_uri, scope, PKCE), then ours.
                            .authorizationCodeRequestAuthenticationValidator(
                                    new OAuth2AuthorizationCodeRequestAuthenticationValidator()
                                            .andThen(resources.authorizationRequestValidator()))
                            .authorizationResponseHandler(issuerOnRedirects)
                            .errorResponseHandler(issuerOnRedirects))
                    .tokenEndpoint(token -> token.authenticationProviders(providers -> providers.replaceAll(
                            provider -> provider instanceof OAuth2AuthorizationCodeAuthenticationProvider
                                    ? new ResourceBoundAuthorizationCodeProvider(provider, authorizations, resources)
                                    : provider)))
                    .authorizationServerMetadataEndpoint(metadata -> metadata
                            .authorizationServerMetadataCustomizer(builder -> builder
                                    // Only what this server actually supports for its clients.
                                    .responseTypes(types -> types.retainAll(List.of("code")))
                                    .grantTypes(types -> types.retainAll(
                                            List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))
                                    .tokenEndpointAuthenticationMethods(methods -> {
                                        methods.clear();
                                        methods.add(ClientAuthenticationMethod.NONE.getValue());
                                    })
                                    .codeChallengeMethods(methods -> methods.retainAll(List.of("S256")))
                                    .scopes(scopes -> {
                                        scopes.clear();
                                        scopes.addAll(Scopes.ALL);
                                    })
                                    .claims(claims -> {
                                        // Device flow, PAR, introspection and revocation need
                                        // client types this server does not register.
                                        claims.remove("device_authorization_endpoint");
                                        claims.remove("pushed_authorization_request_endpoint");
                                        claims.remove("introspection_endpoint");
                                        claims.remove("introspection_endpoint_auth_methods_supported");
                                        claims.remove("revocation_endpoint");
                                        claims.remove("revocation_endpoint_auth_methods_supported");
                                        claims.remove("tls_client_certificate_bound_access_tokens");
                                        claims.remove("dpop_signing_alg_values_supported");
                                    })
                                    .claim("authorization_response_iss_parameter_supported", true)));
        });
        http
                .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        // Not signed in at the authorization endpoint: the sign-in page, then back.
                        .defaultAuthenticationEntryPointFor(new LoginUrlAuthenticationEntryPoint(LOGIN_PAGE),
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

    @Bean
    OAuth2AuthorizationService authorizationService(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(jdbc, clients);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbc,
            RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenCustomizer(UserRepository users) {
        return new AccessTokenCustomizer(users);
    }

    /**
     * Signing key, generated at startup and held in memory: every restart invalidates every
     * token. Persisted, encrypted and rotated keys replace this (docs/adr/0008).
     */
    @Bean
    JWKSource<SecurityContext> jwkSource() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        RSAKey key = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                .privateKey((RSAPrivateKey) pair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .keyUse(KeyUse.SIGNATURE)
                .build();
        return new ImmutableJWKSet<>(new JWKSet(key));
    }
}
