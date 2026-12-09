package dev.securemcp.auth.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

/**
 * Writes the pre-registered clients from configuration into the client table at startup
 * (a stable id per client_id, so restarts update rather than duplicate). Runs before the
 * application reports itself ready for traffic.
 */
@Component
class ConfiguredClients implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(ConfiguredClients.class);

    static final String ID_PREFIX = "config:";

    private final AuthorizationServerProperties settings;
    private final RegisteredClientRepository clients;

    ConfiguredClients(AuthorizationServerProperties settings, RegisteredClientRepository clients) {
        this.settings = settings;
        this.clients = clients;
    }

    @Override
    public void run(ApplicationArguments args) {
        for (AuthorizationServerProperties.Client client : settings.clients()) {
            clients.save(PublicClients.create(ID_PREFIX + client.clientId(), client.clientId(), client.clientName(),
                    client.redirectUris(), settings));
            log.info("Pre-registered client {} with redirect URIs {}", client.clientId(), client.redirectUris());
        }
    }
}
