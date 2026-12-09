package dev.securemcp.auth.clients;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;

import dev.securemcp.auth.server.AuthorizationServerProperties;
import dev.securemcp.auth.server.PublicClients;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Clients identified by a Client ID Metadata Document: the client_id is an https URL, and
 * the document at that URL says who the client is and where it may be redirected (MCP
 * authorization spec; draft-ietf-oauth-client-id-metadata-document). Documents are fetched
 * only when a user starts an authorization with such a client_id, never at the token
 * endpoint, and the result is kept as an ordinary registered client (docs/adr/0008).
 */
public class ClientMetadataDocuments {

    private static final Logger log = LoggerFactory.getLogger(ClientMetadataDocuments.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static final String ID_PREFIX = "cimd:";
    static final int MAX_REDIRECT_URIS = 10;
    static final int MAX_NAME_LENGTH = 100;
    private static final int MAX_REMEMBERED_FAILURES = 10_000;

    private static final Set<String> GRANT_TYPES = Set.of("authorization_code", "refresh_token");

    private final MetadataDocumentSource fetcher;
    private final RegisteredClientRepository clients;
    private final JdbcClient jdbc;
    private final Clock clock;
    private final ClientRegistrationProperties.MetadataDocuments settings;
    private final AuthorizationServerProperties authorization;
    private final Semaphore fetches;

    /** URLs that recently failed, and until when they are not tried again. Bounded, oldest first out. */
    private final Map<String, Instant> recentFailures = new LinkedHashMap<>(16, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Instant> eldest) {
            return size() > MAX_REMEMBERED_FAILURES;
        }
    };

    public ClientMetadataDocuments(MetadataDocumentSource fetcher, RegisteredClientRepository clients,
            JdbcClient jdbc, Clock clock, ClientRegistrationProperties settings,
            AuthorizationServerProperties authorization) {
        this.fetcher = fetcher;
        this.clients = clients;
        this.jdbc = jdbc;
        this.clock = clock;
        this.settings = settings.metadataDocuments();
        this.authorization = authorization;
        this.fetches = new Semaphore(this.settings.maxConcurrentFetches());
    }

    public enum Outcome {
        /** The client is registered and its document is fresh. */
        READY,
        /** The URL or its document cannot be used; the authorization request must stop here. */
        REFUSED,
        /** Too many fetches in flight; try again shortly. */
        BUSY
    }

    /** Makes sure the client behind a document URL is registered and current. */
    public Outcome resolve(String clientId) {
        Optional<URI> url = ClientUris.documentUrl(clientId);
        if (url.isEmpty()) {
            return Outcome.REFUSED;
        }
        RegisteredClient known = clients.findByClientId(clientId);
        if (known != null && !known.getId().startsWith(ID_PREFIX)) {
            // Registered some other way (configuration): that registration stands, nothing is fetched.
            return Outcome.READY;
        }
        Instant now = clock.instant();
        Optional<Instant> fresh = jdbc.sql("SELECT cache_expires_at FROM client_metadata_documents WHERE client_id = :id")
                .param("id", clientId).query(OffsetDateTime.class).optional().map(OffsetDateTime::toInstant);
        if (fresh.isPresent() && fresh.get().isAfter(now)) {
            return Outcome.READY;
        }
        if (recentlyFailed(clientId, now)) {
            return Outcome.REFUSED;
        }
        if (!fetches.tryAcquire()) {
            return Outcome.BUSY;
        }
        try {
            MetadataDocumentFetcher.Fetched fetched = fetcher.fetch(url.get());
            Document document = parse(clientId, fetched.body());
            store(clientId, document, cacheFor(fetched), now);
            return Outcome.READY;
        }
        catch (MetadataDocumentFetcher.FetchException | InvalidDocument e) {
            log.info("Client metadata document {} refused: {}", clientId, e.getMessage());
            failed(clientId, now);
            return Outcome.REFUSED;
        }
        finally {
            fetches.release();
        }
    }

    /** A user has consented to this client: it is no longer provisional. */
    public void confirm(String registeredClientId) {
        jdbc.sql("""
                        UPDATE client_metadata_documents SET confirmed_at = :now
                        WHERE registered_client_id = :id AND confirmed_at IS NULL""")
                .param("id", registeredClientId)
                .param("now", timestamp(clock.instant()))
                .update();
    }

    /** Every 10 minutes: deletes clients no user consented to within unconfirmed-ttl. */
    @Scheduled(fixedDelayString = "PT10M", initialDelayString = "PT10M")
    @Transactional
    public void pruneUnconfirmed() {
        OffsetDateTime cutoff = timestamp(clock.instant().minus(settings.unconfirmedTtl()));
        List<String> ids = jdbc.sql("""
                        SELECT registered_client_id FROM client_metadata_documents
                        WHERE confirmed_at IS NULL AND created_at < :cutoff""")
                .param("cutoff", cutoff).query(String.class).list();
        for (String id : ids) {
            // Authorizations still pending for it would point at a client that no longer exists.
            jdbc.sql("DELETE FROM oauth2_authorization WHERE registered_client_id = :id").param("id", id).update();
            jdbc.sql("DELETE FROM oauth2_registered_client WHERE id = :id").param("id", id).update();
        }
        if (!ids.isEmpty()) {
            log.info("Deleted {} client(s) from metadata documents that no user consented to", ids.size());
        }
    }

    // --- the document ----------------------------------------------------------------------------

    /** What this server uses from a document. Everything else in it is ignored. */
    record Document(String clientName, List<String> redirectUris) {
    }

    static final class InvalidDocument extends Exception {

        InvalidDocument(String message) {
            super(message);
        }
    }

    @SuppressWarnings("unchecked")
    static Document parse(String clientId, byte[] body) throws InvalidDocument {
        Map<String, Object> document;
        try {
            Object parsed = JSON.readValue(body, Object.class);
            if (!(parsed instanceof Map<?, ?> map)) {
                throw new InvalidDocument("not a JSON object");
            }
            document = (Map<String, Object>) map;
        }
        catch (JacksonException e) {
            throw new InvalidDocument("not valid JSON");
        }
        if (!clientId.equals(document.get("client_id"))) {
            throw new InvalidDocument("its client_id is not the URL it was fetched from");
        }
        if (document.containsKey("client_secret") || document.containsKey("client_secret_expires_at")) {
            throw new InvalidDocument("it contains a client secret");
        }
        Object method = document.get("token_endpoint_auth_method");
        if (method != null && !"none".equals(method)) {
            throw new InvalidDocument("token_endpoint_auth_method must be \"none\": only public clients are supported");
        }
        if (document.get("grant_types") instanceof List<?> grants
                && (!grants.contains("authorization_code") || !GRANT_TYPES.containsAll(grants))) {
            throw new InvalidDocument("grant_types must be authorization_code, optionally with refresh_token");
        }
        if (document.containsKey("grant_types") && !(document.get("grant_types") instanceof List<?>)) {
            throw new InvalidDocument("grant_types must be an array");
        }
        Object responseTypes = document.get("response_types");
        if (responseTypes != null && !(responseTypes instanceof List<?> types && List.of("code").containsAll(types))) {
            throw new InvalidDocument("response_types may only contain \"code\"");
        }
        if (!(document.get("redirect_uris") instanceof List<?> uris) || uris.isEmpty() || uris.size() > MAX_REDIRECT_URIS) {
            throw new InvalidDocument("redirect_uris must be an array of 1 to " + MAX_REDIRECT_URIS + " URIs");
        }
        List<String> redirectUris = new ArrayList<>();
        for (Object uri : uris) {
            if (!(uri instanceof String value) || !ClientUris.isAcceptableRedirectUri(value)) {
                throw new InvalidDocument("redirect URIs must be https, or http on localhost, without a fragment");
            }
            redirectUris.add(value);
        }
        return new Document(displayName(document.get("client_name"), clientId), List.copyOf(redirectUris));
    }

    /** The client's own name, cleaned up, or its host if it gave none. */
    private static String displayName(Object name, String clientId) {
        String cleaned = name instanceof String value ? value.replaceAll("\\p{Cntrl}", "").strip() : "";
        if (cleaned.isEmpty()) {
            return URI.create(clientId).getHost();
        }
        return cleaned.length() > MAX_NAME_LENGTH ? cleaned.substring(0, MAX_NAME_LENGTH) : cleaned;
    }

    // --- storage and caching -----------------------------------------------------------------------

    private void store(String clientId, Document document, Duration cacheFor, Instant now) {
        String id = registeredClientId(clientId);
        RegisteredClient existing = clients.findById(id);
        RegisteredClient client = PublicClients.create(id, clientId, document.clientName(), document.redirectUris(),
                authorization);
        client = RegisteredClient.from(client)
                .clientIdIssuedAt(existing == null ? now : existing.getClientIdIssuedAt())
                .build();
        try {
            clients.save(client);
        }
        catch (DuplicateKeyException e) {
            // Another request registered it at the same moment; this one saves again as an update.
            clients.save(client);
        }
        jdbc.sql("""
                        INSERT INTO client_metadata_documents
                            (client_id, registered_client_id, created_at, fetched_at, cache_expires_at)
                        VALUES (:clientId, :id, :now, :now, :expires)
                        ON CONFLICT (client_id) DO UPDATE
                            SET fetched_at = EXCLUDED.fetched_at, cache_expires_at = EXCLUDED.cache_expires_at""")
                .param("clientId", clientId)
                .param("id", id)
                .param("now", timestamp(now))
                .param("expires", timestamp(now.plus(cacheFor)))
                .update();
    }

    /** The server's max-age, clamped to [min-cache, max-cache]; no-store or no max-age gets the minimum. */
    private Duration cacheFor(MetadataDocumentFetcher.Fetched fetched) {
        if (fetched.noStore() || fetched.maxAge() == null || fetched.maxAge().compareTo(settings.minCache()) < 0) {
            return settings.minCache();
        }
        return fetched.maxAge().compareTo(settings.maxCache()) > 0 ? settings.maxCache() : fetched.maxAge();
    }

    private synchronized boolean recentlyFailed(String clientId, Instant now) {
        Instant until = recentFailures.get(clientId);
        if (until != null && until.isAfter(now)) {
            return true;
        }
        recentFailures.remove(clientId);
        return false;
    }

    private synchronized void failed(String clientId, Instant now) {
        recentFailures.remove(clientId);
        recentFailures.put(clientId, now.plus(settings.failureCache()));
    }

    /** A stable id per URL, short enough for the id column. */
    static String registeredClientId(String clientId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(clientId.getBytes(StandardCharsets.UTF_8));
            return ID_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static OffsetDateTime timestamp(Instant instant) {
        return OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }
}
