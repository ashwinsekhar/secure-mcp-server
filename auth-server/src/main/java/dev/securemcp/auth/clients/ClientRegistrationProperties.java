package dev.securemcp.auth.clients;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How clients that were not pre-registered get in (docs/adr/0008).
 *
 * @param metadataDocuments Client ID Metadata Documents, the preferred way
 * @param dynamic           Dynamic Client Registration (RFC 7591), the deprecated fallback
 */
@ConfigurationProperties("securemcp.client-registration")
public record ClientRegistrationProperties(MetadataDocuments metadataDocuments, Dynamic dynamic) {

    public ClientRegistrationProperties {
        if (metadataDocuments == null || dynamic == null) {
            throw new IllegalArgumentException("securemcp.client-registration needs metadata-documents and dynamic");
        }
    }

    /**
     * @param minCache        a document is cached at least this long, whatever the server says
     * @param maxCache        and at most this long
     * @param failureCache    a document that could not be fetched or used is not tried again
     *                        for this long
     * @param unconfirmedTtl  a client no user has consented to is deleted after this long
     * @param maxConcurrentFetches fetches in flight at once; more get 503
     */
    public record MetadataDocuments(Duration minCache, Duration maxCache, Duration failureCache,
            Duration unconfirmedTtl, int maxConcurrentFetches) {

        public MetadataDocuments {
            if (minCache == null || maxCache == null || failureCache == null || unconfirmedTtl == null
                    || minCache.compareTo(maxCache) > 0 || maxConcurrentFetches < 1) {
                throw new IllegalArgumentException("securemcp.client-registration.metadata-documents needs "
                        + "min-cache <= max-cache, failure-cache, unconfirmed-ttl and max-concurrent-fetches >= 1");
            }
        }
    }

    /**
     * @param enabled           whether /oauth2/register accepts registrations at all
     * @param maxPerAddress     registrations one address may make per window
     * @param maxTotal          registrations all addresses together may make per window
     * @param window            the rate-limit window
     * @param unusedTtl         a registered client never used for an authorization is deleted
     *                          after this long
     */
    public record Dynamic(boolean enabled, int maxPerAddress, int maxTotal, Duration window, Duration unusedTtl) {

        public Dynamic {
            if (maxPerAddress < 1 || maxTotal < maxPerAddress || window == null || unusedTtl == null) {
                throw new IllegalArgumentException("securemcp.client-registration.dynamic needs 1 <= max-per-address "
                        + "<= max-total, window and unused-ttl");
            }
        }
    }
}
