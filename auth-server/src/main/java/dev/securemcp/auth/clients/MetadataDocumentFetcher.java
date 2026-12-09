package dev.securemcp.auth.clients;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.HttpHeaders;
import org.apache.hc.core5.util.Timeout;

/**
 * Fetches a Client ID Metadata Document with every SSRF and resource limit in one place
 * (docs/adr/0008):
 *
 * <ul>
 * <li>the host must resolve only to public addresses, and the connection goes to exactly
 *     the addresses that were checked (the resolver returns them; nothing resolves twice);
 * <li>no redirects, no proxy, no cookies, no retries, no compression;
 * <li>2 seconds to connect and 3 seconds for everything, enforced by cancelling the request;
 * <li>at most 5 KiB, only {@code application/json}, only status 200.
 * </ul>
 */
public final class MetadataDocumentFetcher implements MetadataDocumentSource, AutoCloseable {

    static final int MAX_BYTES = 5 * 1024;
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    static final Duration TOTAL_TIMEOUT = Duration.ofSeconds(3);

    private static final Pattern MAX_AGE = Pattern.compile("(?:^|,)\\s*max-age\\s*=\\s*(\\d{1,10})\\s*(?:,|$)");

    private final CloseableHttpClient http;
    private final ScheduledExecutorService deadlines = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "metadata-document-deadline");
        thread.setDaemon(true);
        return thread;
    });

    /** A fetched document: its bytes, and how long the server said it may be cached (if it said). */
    public record Fetched(byte[] body, Duration maxAge, boolean noStore) {
    }

    /** Why a fetch failed, in words safe to log (never the response body). */
    public static final class FetchException extends Exception {

        public FetchException(String message) {
            super(message);
        }

        public FetchException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * @param tls           trust for the documents' TLS certificates (the JDK's by default)
     * @param addressPolicy which resolved addresses may be connected to
     */
    public MetadataDocumentFetcher(SSLContext tls, Predicate<InetAddress> addressPolicy) {
        Timeout connect = Timeout.of(CONNECT_TIMEOUT);
        Timeout total = Timeout.of(TOTAL_TIMEOUT);
        this.http = HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setDnsResolver(new CheckingDnsResolver(addressPolicy))
                        .setTlsSocketStrategy(new DefaultClientTlsStrategy(tls))
                        .setDefaultConnectionConfig(ConnectionConfig.custom()
                                .setConnectTimeout(connect)
                                .setSocketTimeout(total)
                                .build())
                        .setMaxConnTotal(16)
                        .setMaxConnPerRoute(2)
                        .build())
                .setDefaultRequestConfig(RequestConfig.custom()
                        .setConnectionRequestTimeout(connect)
                        .setResponseTimeout(total)
                        .build())
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .disableCookieManagement()
                .disableAuthCaching()
                .disableContentCompression()
                .setUserAgent("secure-mcp-server-auth (client metadata documents)")
                .build();
    }

    @Override
    public Fetched fetch(URI url) throws FetchException {
        HttpGet request = new HttpGet(url);
        request.setHeader(HttpHeaders.ACCEPT, "application/json");
        ScheduledFuture<?> deadline = deadlines.schedule(request::cancel, TOTAL_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        try {
            return http.execute(request, response -> {
                if (response.getCode() != 200) {
                    throw new IOException(new FetchException("status " + response.getCode()));
                }
                HttpEntity entity = response.getEntity();
                if (entity == null || entity.getContentType() == null || !"application/json".equals(
                        ContentType.parse(entity.getContentType()).getMimeType().toLowerCase(Locale.ROOT))) {
                    throw new IOException(new FetchException("content type is not application/json"));
                }
                if (entity.getContentLength() > MAX_BYTES) {
                    throw new IOException(new FetchException("larger than " + MAX_BYTES + " bytes"));
                }
                byte[] body = readAtMost(entity.getContent(), MAX_BYTES);
                Header cacheControl = response.getFirstHeader(HttpHeaders.CACHE_CONTROL);
                String directives = cacheControl == null ? "" : cacheControl.getValue().toLowerCase(Locale.ROOT);
                return new Fetched(body, maxAge(directives), directives.contains("no-store"));
            });
        }
        catch (IOException e) {
            if (e.getCause() instanceof FetchException reason) {
                throw reason;
            }
            if (request.isCancelled()) {
                throw new FetchException("took longer than " + TOTAL_TIMEOUT.toSeconds() + " s");
            }
            throw new FetchException(e.getClass().getSimpleName() + ": " + e.getMessage(), e);
        }
        finally {
            deadline.cancel(false);
        }
    }

    private static byte[] readAtMost(InputStream in, int limit) throws IOException {
        try (in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (out.size() + read > limit) {
                    throw new IOException(new FetchException("larger than " + limit + " bytes"));
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static Duration maxAge(String directives) {
        Matcher matcher = MAX_AGE.matcher(directives);
        return matcher.find() ? Duration.ofSeconds(Long.parseLong(matcher.group(1))) : null;
    }

    @Override
    public void close() throws IOException {
        deadlines.shutdownNow();
        http.close();
    }

    /**
     * Resolves a host and refuses it unless every address passes the policy; the client then
     * connects to exactly these addresses. Refusing on any bad address (rather than dropping
     * it) also defeats records that mix a public and an internal address.
     */
    static final class CheckingDnsResolver implements DnsResolver {

        private final Predicate<InetAddress> policy;

        CheckingDnsResolver(Predicate<InetAddress> policy) {
            this.policy = policy;
        }

        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            if (addresses.length == 0 || !Arrays.stream(addresses).allMatch(policy)) {
                throw new UnknownHostException(host + " resolves to an address that may not be fetched from");
            }
            return addresses;
        }

        @Override
        public List<InetSocketAddress> resolve(String host, int port) throws UnknownHostException {
            return Arrays.stream(resolve(host)).map(address -> new InetSocketAddress(address, port)).toList();
        }

        @Override
        public String resolveCanonicalHostname(String host) {
            return host;
        }
    }
}
