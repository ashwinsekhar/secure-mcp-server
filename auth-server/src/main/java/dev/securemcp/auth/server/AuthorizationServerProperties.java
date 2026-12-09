package dev.securemcp.auth.server;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Locale;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The authorization server's identity and policy (docs/adr/0008). issuer and resources have
 * no defaults: startup fails until they are set.
 *
 * @param issuer              this server's issuer identifier, exactly as it appears in "iss",
 *                            in the metadata and in every authorization response. Never
 *                            derived from the request's Host header.
 * @param resources           the protected resources (RFC 8707) tokens may be issued for:
 *                            each MCP server's canonical URI. A request naming anything else
 *                            gets invalid_target.
 * @param accessTokenTtl      access token lifetime: short, because a JWT stays valid at the
 *                            resource server until it expires
 * @param authorizationCodeTtl authorization code lifetime
 * @param refreshTokenIdleTimeout a refresh token unused for this long expires; each refresh
 *                            issues a new one
 * @param refreshTokenMaxLifetime no refresh token outlives this, counted from sign-in: then
 *                            the user signs in again
 * @param clients             pre-registered public clients
 */
@ConfigurationProperties("securemcp.authorization")
public record AuthorizationServerProperties(URI issuer, List<URI> resources, Duration accessTokenTtl,
        Duration authorizationCodeTtl, Duration refreshTokenIdleTimeout, Duration refreshTokenMaxLifetime,
        List<Client> clients) {

    public AuthorizationServerProperties {
        requireUrl("issuer", issuer);
        if (issuer.getRawQuery() != null || issuer.getRawPath().endsWith("/")) {
            throw new IllegalArgumentException(
                    "securemcp.authorization.issuer must have no query and no trailing slash: " + issuer);
        }
        if (resources == null || resources.isEmpty()) {
            throw new IllegalArgumentException("securemcp.authorization.resources is required: the canonical URI "
                    + "of each MCP server tokens may be issued for, e.g. https://mcp.example.com/mcp");
        }
        resources.forEach(resource -> requireUrl("resources", resource));
        resources = List.copyOf(resources);
        accessTokenTtl = positive("access-token-ttl", accessTokenTtl);
        authorizationCodeTtl = positive("authorization-code-ttl", authorizationCodeTtl);
        refreshTokenIdleTimeout = positive("refresh-token-idle-timeout", refreshTokenIdleTimeout);
        refreshTokenMaxLifetime = positive("refresh-token-max-lifetime", refreshTokenMaxLifetime);
        if (refreshTokenMaxLifetime.compareTo(refreshTokenIdleTimeout) < 0) {
            throw new IllegalArgumentException(
                    "securemcp.authorization.refresh-token-max-lifetime must not be shorter than the idle timeout");
        }
        clients = clients == null ? List.of() : List.copyOf(clients);
    }

    /** The resources as the strings requests must match exactly. */
    public List<String> resourceIds() {
        return resources.stream().map(URI::toString).toList();
    }

    /**
     * A pre-registered public client.
     *
     * @param clientId     the client_id it sends
     * @param clientName   the name shown on the consent screen
     * @param redirectUris redirect URIs, matched exactly (loopback IP literals on any port)
     */
    public record Client(String clientId, String clientName, List<String> redirectUris) {

        public Client {
            if (clientId == null || !clientId.matches("[A-Za-z0-9._-]{1,64}")) {
                throw new IllegalArgumentException("securemcp.authorization.clients[].client-id must be 1-64 "
                        + "characters of A-Z a-z 0-9 . _ -: " + clientId);
            }
            if (clientName == null || clientName.isBlank()) {
                clientName = clientId;
            }
            if (redirectUris == null || redirectUris.isEmpty()) {
                throw new IllegalArgumentException("Client " + clientId + " needs at least one redirect URI");
            }
            for (String redirectUri : redirectUris) {
                URI uri = URI.create(redirectUri);
                if (!uri.isAbsolute() || uri.getRawFragment() != null) {
                    throw new IllegalArgumentException(
                            "Client " + clientId + ": redirect URIs must be absolute, without a fragment: " + redirectUri);
                }
            }
            redirectUris = List.copyOf(redirectUris);
        }
    }

    private static void requireUrl(String name, URI value) {
        if (value == null) {
            throw new IllegalArgumentException("securemcp.authorization." + name + " is required");
        }
        String scheme = value.getScheme() == null ? "" : value.getScheme().toLowerCase(Locale.ROOT);
        if (!(scheme.equals("https") || scheme.equals("http")) || value.getHost() == null
                || value.getRawFragment() != null || value.getRawUserInfo() != null) {
            throw new IllegalArgumentException("securemcp.authorization." + name
                    + " must be an absolute http(s) URL without user info or fragment: " + value);
        }
    }

    private static Duration positive(String name, Duration value) {
        if (value == null || value.isNegative() || value.isZero()) {
            throw new IllegalArgumentException("securemcp.authorization." + name + " must be a positive duration");
        }
        return value;
    }
}
