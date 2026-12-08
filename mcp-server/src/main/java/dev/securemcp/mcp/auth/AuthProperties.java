package dev.securemcp.mcp.auth;

import java.net.URI;
import java.net.URISyntaxException;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Where tokens come from and who they must be for (docs/adr/0007). There are deliberately no
 * defaults: a server that silently picked an issuer or audience could accept tokens it should
 * not, so a missing or malformed value fails startup.
 *
 * @param resource the server's canonical URI (RFC 8707 resource indicator), e.g.
 *        {@code https://mcp.example.com/mcp}. Tokens must carry it in {@code aud}.
 * @param issuer   the authorization server's issuer identifier; {@code iss} must equal it exactly
 * @param jwksUri  where the issuer publishes its signing keys (JWKS)
 */
@ConfigurationProperties("securemcp.auth")
public record AuthProperties(URI resource, URI issuer, URI jwksUri) {

    static final String METADATA_PATH = "/.well-known/oauth-protected-resource";

    public AuthProperties {
        require("resource", resource);
        require("issuer", issuer);
        require("jwks-uri", jwksUri);
        if (resource.getRawQuery() != null) {
            // RFC 8707 2: a resource indicator must not have a query (or a fragment, checked above).
            throw invalid("resource", resource, "must not have a query");
        }
    }

    /** RFC 9728 3.1: the metadata URL inserts the well-known path between host and resource path. */
    public URI metadataUri() {
        return withPath(resource, METADATA_PATH + resourcePath());
    }

    /** The resource's path, e.g. "/mcp"; empty when the resource is a bare origin. */
    String resourcePath() {
        String path = resource.getRawPath();
        return path == null || path.equals("/") ? "" : path;
    }

    private static void require(String name, URI value) {
        if (value == null) {
            throw new IllegalArgumentException("securemcp.auth." + name + " is required: the server will not "
                    + "start without knowing which tokens to accept (see docs/adr/0007)");
        }
        String scheme = value.getScheme();
        if (!value.isAbsolute() || !("https".equals(scheme) || "http".equals(scheme)) || value.getHost() == null) {
            throw invalid(name, value, "must be an absolute http(s) URL");
        }
        if (value.getRawFragment() != null || value.getRawUserInfo() != null) {
            throw invalid(name, value, "must not have a fragment or user info");
        }
    }

    private static IllegalArgumentException invalid(String name, URI value, String reason) {
        return new IllegalArgumentException("securemcp.auth." + name + ": '" + value + "' " + reason);
    }

    private static URI withPath(URI base, String path) {
        try {
            return new URI(base.getScheme(), null, base.getHost(), base.getPort(), path, null, null);
        }
        catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }
}
