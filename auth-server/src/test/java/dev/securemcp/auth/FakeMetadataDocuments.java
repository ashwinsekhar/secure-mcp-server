package dev.securemcp.auth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import dev.securemcp.auth.clients.MetadataDocumentFetcher;
import dev.securemcp.auth.clients.MetadataDocumentSource;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/**
 * Metadata documents served from memory, so tests need neither TLS nor the internet. URLs on
 * "localhost" go to the real fetcher, which must refuse them.
 */
public final class FakeMetadataDocuments implements MetadataDocumentSource {

    private final MetadataDocumentFetcher real;
    private final Map<String, MetadataDocumentFetcher.Fetched> documents = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> fetches = new ConcurrentHashMap<>();
    private final Map<String, CountDownLatch> holds = new ConcurrentHashMap<>();

    FakeMetadataDocuments(MetadataDocumentFetcher real) {
        this.real = real;
    }

    /** Serves a document with the given Cache-Control max-age (null: none). */
    public void serveJson(String url, String json, Duration maxAge) {
        documents.put(url, new MetadataDocumentFetcher.Fetched(json.getBytes(StandardCharsets.UTF_8), maxAge, false));
    }

    /** A document for a public client with one redirect URI. */
    public void serve(String url, String clientName, String redirectUri) {
        serveJson(url, document(url, clientName, redirectUri), null);
    }

    public static String document(String clientId, String clientName, String redirectUri) {
        return """
                {"client_id": "%s", "client_name": "%s", "redirect_uris": ["%s"],
                 "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                 "token_endpoint_auth_method": "none"}""".formatted(clientId, clientName, redirectUri);
    }

    /** Makes the next fetch of this URL wait until the returned latch is counted down. */
    public CountDownLatch hold(String url) {
        CountDownLatch latch = new CountDownLatch(1);
        holds.put(url, latch);
        return latch;
    }

    public int fetches(String url) {
        return fetches.computeIfAbsent(url, key -> new AtomicInteger()).get();
    }

    @Override
    public MetadataDocumentFetcher.Fetched fetch(URI url) throws MetadataDocumentFetcher.FetchException {
        String key = url.toString();
        fetches.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
        if ("localhost".equals(url.getHost())) {
            return real.fetch(url);
        }
        CountDownLatch hold = holds.remove(key);
        if (hold != null) {
            try {
                hold.await(10, TimeUnit.SECONDS);
            }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        MetadataDocumentFetcher.Fetched document = documents.get(key);
        if (document == null) {
            throw new MetadataDocumentFetcher.FetchException("status 404");
        }
        return document;
    }

    @TestConfiguration(proxyBeanMethods = false)
    public static class Config {

        @Bean
        @Primary
        FakeMetadataDocuments fakeMetadataDocuments(MetadataDocumentFetcher real) {
            return new FakeMetadataDocuments(real);
        }
    }
}
