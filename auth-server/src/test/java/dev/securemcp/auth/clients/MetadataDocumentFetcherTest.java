package dev.securemcp.auth.clients;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The fetcher against a real HTTP server on the loopback interface. Loopback is exactly what
 * production refuses, so these tests use a policy that allows it, except where the policy
 * itself is under test.
 */
class MetadataDocumentFetcherTest {

    private static final byte[] DOCUMENT = "{\"client_id\":\"x\"}".getBytes(StandardCharsets.UTF_8);

    private HttpServer server;
    private MetadataDocumentFetcher fetcher;
    private final AtomicInteger requests = new AtomicInteger();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.createContext("/ok", exchange -> respond(exchange, 200, "application/json; charset=utf-8",
                "public, max-age=600", DOCUMENT));
        server.createContext("/no-store", exchange -> respond(exchange, 200, "application/json", "no-store", DOCUMENT));
        server.createContext("/missing", exchange -> respond(exchange, 404, "application/json", null, DOCUMENT));
        server.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", url("/ok").toString());
            respond(exchange, 302, "application/json", null, DOCUMENT);
        });
        server.createContext("/html", exchange -> respond(exchange, 200, "text/html", null, DOCUMENT));
        server.createContext("/big", exchange -> respond(exchange, 200, "application/json", null,
                new byte[MetadataDocumentFetcher.MAX_BYTES + 1]));
        server.createContext("/big-chunked", exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);   // chunked: no length announced
            try (OutputStream out = exchange.getResponseBody()) {
                for (int i = 0; i < 100; i++) {
                    out.write(new byte[1024]);
                }
            }
            catch (IOException ignored) {
                // the client hung up, as it should
            }
        });
        server.createContext("/trickle", exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);
            // One byte every half second: never idle long enough for a socket timeout.
            try (OutputStream out = exchange.getResponseBody()) {
                for (int i = 0; i < 40; i++) {
                    out.write(' ');
                    out.flush();
                    Thread.sleep(500);
                }
            }
            catch (IOException | InterruptedException ignored) {
                // the client hung up, as it should
            }
        });
        server.start();
        fetcher = new MetadataDocumentFetcher(SSLContext.getDefault(), address -> true);
    }

    @AfterEach
    void stop() throws Exception {
        fetcher.close();
        server.stop(0);
    }

    @Test
    void aDocumentIsFetchedWithItsCacheLifetime() throws Exception {
        MetadataDocumentFetcher.Fetched fetched = fetcher.fetch(url("/ok"));

        assertThat(fetched.body()).isEqualTo(DOCUMENT);
        assertThat(fetched.maxAge()).isEqualTo(Duration.ofMinutes(10));
        assertThat(fetched.noStore()).isFalse();
        assertThat(fetcher.fetch(url("/no-store")).noStore()).isTrue();
    }

    @Test
    void onlyA200IsAccepted() {
        assertThatThrownBy(() -> fetcher.fetch(url("/missing"))).hasMessageContaining("status 404");
    }

    @Test
    void redirectsAreNotFollowed() {
        assertThatThrownBy(() -> fetcher.fetch(url("/redirect"))).hasMessageContaining("status 302");
    }

    @Test
    void onlyJsonIsAccepted() {
        assertThatThrownBy(() -> fetcher.fetch(url("/html"))).hasMessageContaining("application/json");
    }

    @Test
    void documentsOverTheSizeCapAreRefusedWhetherAnnouncedOrNot() {
        assertThatThrownBy(() -> fetcher.fetch(url("/big"))).hasMessageContaining("larger than 5120 bytes");
        assertThatThrownBy(() -> fetcher.fetch(url("/big-chunked"))).hasMessageContaining("larger than 5120 bytes");
    }

    @Test
    void aServerThatTricklesIsCutOffAtTheTotalDeadline() {
        long start = System.nanoTime();
        assertThatThrownBy(() -> fetcher.fetch(url("/trickle"))).hasMessageContaining("took longer than 3 s");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void theProductionPolicyNeverConnectsToLoopback() throws Exception {
        try (MetadataDocumentFetcher production = new MetadataDocumentFetcher(SSLContext.getDefault(),
                PublicAddresses::isPublic)) {
            assertThatThrownBy(() -> production.fetch(url("/ok")))
                    .hasMessageContaining("may not be fetched from");
            assertThatThrownBy(() -> production.fetch(URI.create("http://localhost:" + port() + "/ok")))
                    .hasMessageContaining("may not be fetched from");
        }
        assertThat(requests).hasValue(0);
    }

    @Test
    void oneInternalAddressAmongPublicOnesRefusesTheHost() {
        MetadataDocumentFetcher.CheckingDnsResolver resolver =
                new MetadataDocumentFetcher.CheckingDnsResolver(address -> !address.isLoopbackAddress());

        // "localhost" resolves to loopback (and possibly more): refused as a whole, not filtered.
        assertThatThrownBy(() -> resolver.resolve("localhost")).isInstanceOf(UnknownHostException.class);
    }

    private void respond(HttpExchange exchange, int status, String contentType, String cacheControl, byte[] body)
            throws IOException {
        requests.incrementAndGet();
        exchange.getResponseHeaders().add("Content-Type", contentType);
        if (cacheControl != null) {
            exchange.getResponseHeaders().add("Cache-Control", cacheControl);
        }
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private int port() {
        return server.getAddress().getPort();
    }

    private URI url(String path) {
        return URI.create("http://127.0.0.1:" + port() + path);
    }
}
