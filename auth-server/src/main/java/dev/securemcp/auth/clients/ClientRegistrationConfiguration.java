package dev.securemcp.auth.clients;

import java.security.NoSuchAlgorithmException;
import java.time.Clock;

import javax.net.ssl.SSLContext;

import dev.securemcp.auth.server.AuthorizationServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** Clients that were not pre-registered: metadata documents and dynamic registration (docs/adr/0008). */
@Configuration(proxyBeanMethods = false)
public class ClientRegistrationConfiguration {

    /** Public addresses only, trusting the JDK's certificate authorities. */
    @Bean(destroyMethod = "close")
    MetadataDocumentFetcher metadataDocumentFetcher() throws NoSuchAlgorithmException {
        return new MetadataDocumentFetcher(SSLContext.getDefault(), PublicAddresses::isPublic);
    }

    @Bean
    ClientMetadataDocuments clientMetadataDocuments(MetadataDocumentSource source, RegisteredClientRepository clients,
            JdbcClient jdbc, Clock clock, ClientRegistrationProperties settings,
            AuthorizationServerProperties authorization) {
        return new ClientMetadataDocuments(source, clients, jdbc, clock, settings, authorization);
    }

    @Bean
    DynamicRegistration dynamicRegistration(AuthorizationServerProperties authorization,
            ClientRegistrationProperties settings, JdbcClient jdbc, Clock clock) {
        return new DynamicRegistration(authorization, settings, jdbc, clock);
    }
}
