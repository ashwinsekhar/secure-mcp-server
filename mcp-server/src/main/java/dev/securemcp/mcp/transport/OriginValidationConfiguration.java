package dev.securemcp.mcp.transport;

import io.modelcontextprotocol.server.transport.DefaultServerTransportSecurityValidator;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * DNS-rebinding protection for /mcp: the MCP spec requires servers to validate the
 * {@code Origin} header. The SDK's default allows no origin at all, which also refuses
 * legitimate local browser clients; this replaces it with a configured allowlist.
 * Spring AI's transport picks up the {@link ServerHttpHeaderValidator} bean.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AllowedOriginsProperties.class)
public class OriginValidationConfiguration {

    @Bean
    ServerHttpHeaderValidator originValidator(AllowedOriginsProperties properties) {
        return DefaultServerTransportSecurityValidator.builder()
                .allowedOrigins(properties.allowedOrigins())
                .build();
    }
}
