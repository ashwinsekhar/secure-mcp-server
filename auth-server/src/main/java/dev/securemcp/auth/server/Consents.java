package dev.securemcp.auth.server;

import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** The consents a user has given, for the account page, and taking one back. */
@Service
public class Consents {

    private static final Logger log = LoggerFactory.getLogger(Consents.class);
    private static final String SCOPE_PREFIX = "SCOPE_";

    private final JdbcClient jdbc;
    private final RegisteredClientRepository clients;
    private final OAuth2AuthorizationConsentService consents;

    Consents(JdbcClient jdbc, RegisteredClientRepository clients, OAuth2AuthorizationConsentService consents) {
        this.jdbc = jdbc;
        this.clients = clients;
        this.consents = consents;
    }

    /**
     * A client the user has let in, and with which scopes.
     *
     * @param registeredClientId the client's internal id, which the revoke form sends back
     */
    public record Given(String registeredClientId, String clientName, String clientId, Set<String> scopes) {
    }

    public List<Given> givenBy(String username) {
        return jdbc.sql("SELECT registered_client_id, authorities FROM oauth2_authorization_consent WHERE principal_name = :p")
                .param("p", username)
                .query((rs, row) -> {
                    RegisteredClient client = clients.findById(rs.getString("registered_client_id"));
                    Set<String> scopes = new TreeSet<>();
                    Arrays.stream(rs.getString("authorities").split(","))
                            .filter(authority -> authority.startsWith(SCOPE_PREFIX))
                            .forEach(authority -> scopes.add(authority.substring(SCOPE_PREFIX.length())));
                    return client == null ? null
                            : new Given(client.getId(), client.getClientName(), client.getClientId(), scopes);
                })
                .list().stream()
                .filter(Objects::nonNull)
                .sorted(Comparator.comparing(Given::clientName))
                .toList();
    }

    /**
     * Takes back a consent: the consent itself, and every authorization the user gave that
     * client, so its refresh tokens stop working at once. Its access tokens run out within
     * their 10 minutes. The next sign-in through that client asks again.
     *
     * @return whether there was anything to revoke
     */
    @Transactional
    public boolean revoke(String username, String registeredClientId) {
        OAuth2AuthorizationConsent consent = consents.findById(registeredClientId, username);
        int authorizations = jdbc.sql("DELETE FROM oauth2_authorization WHERE registered_client_id = :c AND principal_name = :p")
                .param("c", registeredClientId).param("p", username).update();
        if (consent != null) {
            consents.remove(consent);
        }
        if (consent != null || authorizations > 0) {
            log.info("User {} revoked client {}: consent removed, {} authorization(s) deleted", username,
                    registeredClientId, authorizations);
            return true;
        }
        return false;
    }
}
