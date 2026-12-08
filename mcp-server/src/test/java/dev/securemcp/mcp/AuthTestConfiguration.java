package dev.securemcp.mcp;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;

/**
 * Points the application at {@link TestAuthorizationServer}: the same three settings a
 * deployment provides, so tests run the production validation path.
 */
@TestConfiguration(proxyBeanMethods = false)
public class AuthTestConfiguration {

    @Bean
    static DynamicPropertyRegistrar testAuthorizationServer() {
        return registry -> {
            registry.add("securemcp.auth.resource", () -> TestAuthorizationServer.RESOURCE);
            registry.add("securemcp.auth.issuer", () -> TestAuthorizationServer.ISSUER);
            registry.add("securemcp.auth.jwks-uri", TestAuthorizationServer::jwksUri);
        };
    }
}
