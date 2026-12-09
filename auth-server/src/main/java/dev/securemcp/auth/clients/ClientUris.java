package dev.securemcp.auth.clients;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * The rules for the URLs clients bring with them (docs/adr/0008): client IDs that are
 * metadata document URLs, and redirect URIs from documents and dynamic registrations.
 */
public final class ClientUris {

    static final int MAX_CLIENT_ID_LENGTH = 2048;
    static final int MAX_REDIRECT_URI_LENGTH = 2000;

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    private ClientUris() {
    }

    /** True if a client_id is meant as a metadata document URL (whether or not it is a valid one). */
    public static boolean looksLikeDocumentUrl(String clientId) {
        return clientId != null && clientId.regionMatches(true, 0, "https://", 0, 8);
    }

    /**
     * A client_id that is a Client ID Metadata Document URL: https, with a path, no
     * fragment, no user info, no query, no dot segments, and a host name rather than an IP
     * literal. Empty if it is not one.
     */
    public static Optional<URI> documentUrl(String clientId) {
        if (clientId == null || clientId.length() > MAX_CLIENT_ID_LENGTH) {
            return Optional.empty();
        }
        URI uri;
        try {
            uri = new URI(clientId);
        }
        catch (URISyntaxException e) {
            return Optional.empty();
        }
        String path = uri.getRawPath();
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || (uri.getPort() != -1 && uri.getPort() != 443)
                || uri.getRawQuery() != null || uri.getRawFragment() != null || path == null || path.length() < 2
                || isIpLiteral(uri.getHost()) || hasDotSegment(path)) {
            return Optional.empty();
        }
        return Optional.of(uri);
    }

    /**
     * A redirect URI a client may register: https anywhere, or http on the loopback interface
     * (RFC 8252 7.3), absolute, without a fragment or user info.
     */
    public static boolean isAcceptableRedirectUri(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_REDIRECT_URI_LENGTH) {
            return false;
        }
        URI uri;
        try {
            uri = new URI(value);
        }
        catch (URISyntaxException e) {
            return false;
        }
        if (!uri.isAbsolute() || uri.getRawFragment() != null || uri.getRawUserInfo() != null || uri.getHost() == null) {
            return false;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("https")
                || (scheme.equals("http") && LOOPBACK_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT)));
    }

    private static boolean isIpLiteral(String host) {
        return host.startsWith("[") || host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (segment.equals(".") || segment.equals("..") || segment.equalsIgnoreCase("%2e")
                    || segment.equalsIgnoreCase("%2e%2e") || segment.equalsIgnoreCase(".%2e")
                    || segment.equalsIgnoreCase("%2e.")) {
                return true;
            }
        }
        return false;
    }
}
