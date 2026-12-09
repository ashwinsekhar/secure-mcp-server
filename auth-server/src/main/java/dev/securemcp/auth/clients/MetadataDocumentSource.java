package dev.securemcp.auth.clients;

import java.net.URI;

/** Where metadata documents come from: {@link MetadataDocumentFetcher} in production. */
@FunctionalInterface
public interface MetadataDocumentSource {

    MetadataDocumentFetcher.Fetched fetch(URI url) throws MetadataDocumentFetcher.FetchException;
}
