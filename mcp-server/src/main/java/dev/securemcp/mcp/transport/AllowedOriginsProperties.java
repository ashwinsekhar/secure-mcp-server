package dev.securemcp.mcp.transport;

import java.util.List;
import java.util.regex.Pattern;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Browser origins allowed to call /mcp (docs/adr/0006). Requests without an {@code Origin}
 * header (non-browser clients) are not affected; a request from any other origin gets 403.
 *
 * <p>Each entry is an exact origin, {@code scheme://host[:port]}, or {@code scheme://host:*}
 * for any port. Malformed entries fail startup: an entry with a path or a trailing slash
 * would otherwise never match and silently allow nothing.
 *
 * @param allowedOrigins property {@code securemcp.mcp.allowed-origins}; defaults to
 *        localhost and 127.0.0.1 on any port, over http only
 */
@ConfigurationProperties("securemcp.mcp")
public record AllowedOriginsProperties(List<String> allowedOrigins) {

    static final List<String> LOCAL_ORIGINS = List.of("http://localhost:*", "http://127.0.0.1:*");

    // scheme://host[:port|:*], host being a name, an IPv4 address or a bracketed IPv6 address.
    private static final Pattern ORIGIN = Pattern.compile(
            "^https?://(\\[[0-9A-Fa-f:.]+]|[A-Za-z0-9.-]+)(:([0-9]{1,5}|\\*))?$");

    public AllowedOriginsProperties {
        allowedOrigins = allowedOrigins == null ? LOCAL_ORIGINS : List.copyOf(allowedOrigins);
        for (String origin : allowedOrigins) {
            if (!ORIGIN.matcher(origin).matches()) {
                throw new IllegalArgumentException("securemcp.mcp.allowed-origins: '" + origin
                        + "' is not an origin; expected scheme://host[:port] or scheme://host:*");
            }
        }
    }
}
