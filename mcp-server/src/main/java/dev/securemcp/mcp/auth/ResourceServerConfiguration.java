package dev.securemcp.mcp.auth;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.mcp.caller.TransportContextCallerResolver;
import io.micrometer.core.instrument.MeterRegistry;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.function.HandlerFunction;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * mcp-server as an OAuth 2.1 resource server (MCP authorization spec, docs/adr/0007).
 * There is no switch to turn any of this off: locally, tokens come from the dev issuer in
 * docker-compose.yml, configured exactly like a real authorization server.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthProperties.class)
public class ResourceServerConfiguration {

    static final String MCP_PATH = "/mcp";

    /** Tolerance for clock differences between this server and the issuer (exp, nbf). */
    static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

    /** RS256 is what Spring Authorization Server signs with; ES256 for issuers using EC keys. */
    static final List<SignatureAlgorithm> ALGORITHMS = List.of(SignatureAlgorithm.RS256, SignatureAlgorithm.ES256);

    /**
     * Public discovery documents under /.well-known, in a chain of their own. Spring Security
     * 7's resource server configurer always adds a metadata filter that answers every
     * /.well-known/oauth-protected-resource/** path with a "resource" built from the request's
     * Host header and with no-store caching; keeping these paths out of the resource-server
     * chain leaves {@link #protectedResourceMetadata} as the only source, built from
     * configuration. Paths with no handler get Spring MVC's 404.
     */
    @Bean
    @Order(1)
    SecurityFilterChain wellKnownSecurity(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/.well-known/**")
                .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
                // The metadata sets its own Cache-Control (public, 1 h).
                .headers(headers -> headers.cacheControl(HeadersConfigurer.CacheControlConfig::disable))
                .sessionManagement(sessions -> sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable);
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain mcpSecurity(HttpSecurity http, AuthProperties properties, JwtDecoder jwtDecoder,
            AuditEventRepository audit, MeterRegistry meters) throws Exception {
        BearerChallengeHandler challenges = new BearerChallengeHandler(properties,
                new RefusedCallRecorder(audit, meters));
        http
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.GET, "/actuator/health", "/actuator/health/**").permitAll()
                        .requestMatchers("/error").permitAll()
                        .requestMatchers(MCP_PATH).access(new ToolScopeAuthorizationManager())
                        // Deny by default: nothing else is meant to be reachable.
                        .anyRequest().denyAll())
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(jwt -> jwt.decoder(jwtDecoder))
                        .bearerTokenResolver(new QueryStringRejectingBearerTokenResolver())
                        .authenticationEntryPoint(challenges)
                        .accessDeniedHandler(challenges))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(challenges)
                        .accessDeniedHandler(challenges))
                .addFilterBefore(new McpRequestInspectionFilter(MCP_PATH), BearerTokenAuthenticationFilter.class)
                // Bearer tokens only: no sessions, cookies, CSRF tokens, login forms or Basic auth.
                .sessionManagement(sessions -> sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable);
        return http.build();
    }

    /**
     * Validates signature, algorithm, exp/nbf, iss and aud. HS* and "none" are not in
     * {@link #ALGORITHMS}, so a token signed with a shared secret (or the public key used as
     * one) is rejected before any key is tried.
     *
     * <p>Keys come from {@link JwksKeySource}: cached, re-fetched for an unknown kid (key
     * rotation), with those re-fetches rate-limited, which Spring's own JWKS decoder does not do.
     */
    @Bean
    JwtDecoder jwtDecoder(AuthProperties properties) {
        return jwtDecoder(properties, JwksKeySource.create(properties.jwksUri()));
    }

    /** The decoder with a given key source; tests use it with short cache timings. */
    static JwtDecoder jwtDecoder(AuthProperties properties, JWKSource<SecurityContext> keys) {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
                ALGORITHMS.stream().map(algorithm -> JWSAlgorithm.parse(algorithm.getName()))
                        .collect(Collectors.toSet()), keys));
        // "JWT" or RFC 9068's "at+jwt" (or no typ at all); anything else is not an access token.
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(JOSEObjectType.JWT,
                new JOSEObjectType("at+jwt"), null));
        // Claims are checked by the Spring validators below, with this server's own clock skew.
        processor.setJWTClaimsSetVerifier((claims, context) -> {
        });
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(CLOCK_SKEW),
                new JwtIssuerValidator(properties.issuer().toString()),
                new TokenClaimsValidator(properties.resource().toString())));
        return decoder;
    }

    /**
     * Protected Resource Metadata (RFC 9728), public and cacheable, at the path-aware URL
     * (/.well-known/oauth-protected-resource/mcp) and at the root, which clients try next.
     * Built from configuration only, never from the request's Host header.
     */
    @Bean
    RouterFunction<ServerResponse> protectedResourceMetadata(AuthProperties properties) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("resource", properties.resource().toString());
        metadata.put("authorization_servers", List.of(properties.issuer().toString()));
        metadata.put("scopes_supported", ScopePolicy.BASIC_SCOPES);
        metadata.put("bearer_methods_supported", List.of("header"));
        metadata.put("resource_name", "secure-mcp-server inventory");
        Map<String, Object> document = Map.copyOf(metadata);

        HandlerFunction<ServerResponse> handler = request -> ServerResponse.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic())
                // Public metadata: browser-based clients must be able to read it cross-origin.
                .header("Access-Control-Allow-Origin", "*")
                .body(document);
        RouterFunctions.Builder routes = RouterFunctions.route().GET(AuthProperties.METADATA_PATH, handler);
        if (!properties.resourcePath().isEmpty()) {
            routes.GET(AuthProperties.METADATA_PATH + properties.resourcePath(), handler);
        }
        return routes.build();
    }

    /**
     * Hands the validated caller to the tools. Runs on the request thread inside the security
     * filter chain, where the authentication is available; the tools read it back through
     * {@link TransportContextCallerResolver}.
     */
    @Bean
    McpTransportContextExtractor<ServerRequest> callerContextExtractor() {
        return request -> {
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            if (authentication instanceof JwtAuthenticationToken jwt) {
                return McpTransportContext.create(
                        Map.of(TransportContextCallerResolver.KEY, TokenCallers.from(jwt.getToken())));
            }
            return McpTransportContext.EMPTY;
        };
    }
}
