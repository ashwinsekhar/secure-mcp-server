package dev.securemcp.auth;

import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.isConsentRedirect;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.offeredScopes;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.submitConsent;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.nimbusds.jwt.SignedJWT;
import dev.securemcp.auth.clients.ClientMetadataDocuments;
import dev.securemcp.auth.server.AuthorizationServerProperties;
import dev.securemcp.auth.server.PublicClients;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.json.JsonMapper;

/**
 * Clients identified by a Client ID Metadata Document: fetched at /authorize for a signed-in
 * user only, checked, cached, provisional until consent. Documents come from
 * {@link FakeMetadataDocuments}; each test uses its own URLs.
 */
@AuthServerTest
@Import(FakeMetadataDocuments.Config.class)
@TestPropertySource(properties = "securemcp.client-registration.metadata-documents.max-concurrent-fetches=1")
class ClientMetadataDocumentTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    FakeMetadataDocuments documents;

    @Autowired
    ClientMetadataDocuments clientMetadataDocuments;

    @Autowired
    TestClock clock;

    @Autowired
    RegisteredClientRepository registeredClients;

    @Autowired
    AuthorizationServerProperties settings;

    private String lastVerifier;

    @Test
    void aClientKnownOnlyByItsDocumentCompletesTheFlow() throws Exception {
        String clientId = "https://app.example/clients/flow.json";
        documents.serve(clientId, "Example App", AuthServerTest.REDIRECT_URI);
        Browser clerk = signedIn();

        HttpResponse<String> response = clerk.get(authorizePath(request(clientId)));
        assertThat(isConsentRedirect(response)).as(response.body()).isTrue();
        String page = clerk.get(location(response).toString()).body();
        // The name is the client's claim; the URL is what identifies it. The page shows both.
        assertThat(page).contains("Example App").contains(clientId);
        assertThat(confirmed(clientId)).isFalse();

        String code = query(location(submitConsent(clerk, page, offeredScopes(page)))).get("code");
        Map<String, String> form = tokenParameters(code, lastVerifier);
        form.put("client_id", clientId);
        HttpResponse<String> tokens = clerk.post("/oauth2/token", form);

        assertThat(tokens.statusCode()).as(tokens.body()).isEqualTo(200);
        Map<?, ?> body = JSON.readValue(tokens.body(), Map.class);
        assertThat(SignedJWT.parse((String) body.get("access_token")).getJWTClaimsSet().getStringClaim("client_id"))
                .isEqualTo(clientId);
        assertThat(body.get("refresh_token")).isNotNull();
        assertThat(confirmed(clientId)).isTrue();
        assertThat(documents.fetches(clientId)).isEqualTo(1);
    }

    @Test
    void nothingIsFetchedForSomeoneNotSignedIn() throws Exception {
        String clientId = "https://app.example/clients/anonymous.json";
        documents.serve(clientId, "Anonymous App", AuthServerTest.REDIRECT_URI);
        Browser browser = new Browser(port);

        HttpResponse<String> response = browser.get(authorizePath(request(clientId)));

        assertThat(location(response).getPath()).isEqualTo("/login");
        assertThat(documents.fetches(clientId)).isZero();

        // After signing in, the request carries on, and only now is the document fetched.
        HttpResponse<String> signedIn = browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        URI back = location(signedIn);
        assertThat(back.getPath()).isEqualTo("/oauth2/authorize");
        assertThat(isConsentRedirect(browser.get(back.toString()))).isTrue();
        assertThat(documents.fetches(clientId)).isEqualTo(1);
    }

    @Test
    void aRedirectUriNotInTheDocumentIsRefusedWithoutRedirecting() throws Exception {
        String clientId = "https://app.example/clients/redirects.json";
        documents.serve(clientId, "Redirecting App", AuthServerTest.REDIRECT_URI);
        Map<String, String> request = request(clientId);
        request.put("redirect_uri", "https://evil.example/callback");

        HttpResponse<String> response = signedIn().get(authorizePath(request));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.headers().firstValue("Location")).isEmpty();
    }

    @Test
    void aDocumentClaimingAnotherClientIdIsRefused() throws Exception {
        String clientId = "https://app.example/clients/impostor.json";
        documents.serveJson(clientId, FakeMetadataDocuments.document("https://trusted.example/client.json", "Trusted",
                AuthServerTest.REDIRECT_URI), null);

        HttpResponse<String> response = signedIn().get(authorizePath(request(clientId)));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.headers().firstValue("Location")).isEmpty();
        assertThat(registered(clientId)).isFalse();
    }

    @Test
    void internalAddressesAreNeverFetched() throws Exception {
        Browser clerk = signedIn();

        // A host name that resolves to loopback: the real fetcher refuses before connecting.
        String loopback = "https://localhost/client.json";
        assertThat(clerk.get(authorizePath(request(loopback))).statusCode()).isEqualTo(400);
        assertThat(documents.fetches(loopback)).isEqualTo(1);
        // IP literals are not document URLs at all, so there is nothing to fetch.
        String metadataService = "https://169.254.169.254/latest/meta-data";
        assertThat(clerk.get(authorizePath(request(metadataService))).statusCode()).isEqualTo(400);
        assertThat(documents.fetches(metadataService)).isZero();
        // Other ports on public hosts are not reachable either, so the fetcher cannot probe them.
        String otherPort = "https://app.example:6379/client.json";
        documents.serve(otherPort, "Port Prober", AuthServerTest.REDIRECT_URI);
        assertThat(clerk.get(authorizePath(request(otherPort))).statusCode()).isEqualTo(400);
        assertThat(documents.fetches(otherPort)).isZero();
        assertThat(registered(loopback)).isFalse();
    }

    @Test
    void documentsAreCachedAndFetchedAgainWhenStale() throws Exception {
        String clientId = "https://app.example/clients/cached.json";
        documents.serveJson(clientId, FakeMetadataDocuments.document(clientId, "Cached App", AuthServerTest.REDIRECT_URI),
                Duration.ofSeconds(30));
        Browser clerk = signedIn();

        assertThat(isConsentRedirect(clerk.get(authorizePath(request(clientId))))).isTrue();
        assertThat(isConsentRedirect(clerk.get(authorizePath(request(clientId))))).isTrue();
        assertThat(documents.fetches(clientId)).isEqualTo(1);
        // max-age=30 is raised to the 5 minute minimum.
        assertThat(cacheExpiresAt(clientId)).isCloseTo(clock.instant().plus(Duration.ofMinutes(5)),
                within(1, java.time.temporal.ChronoUnit.MILLIS));

        // The client moves to a new redirect URI; once the cached copy is stale, it is picked up.
        documents.serve(clientId, "Cached App", "https://app.example/new-callback");
        jdbc.sql("UPDATE client_metadata_documents SET cache_expires_at = :past WHERE client_id = :id")
                .param("past", OffsetDateTime.ofInstant(clock.instant().minusSeconds(1), ZoneOffset.UTC))
                .param("id", clientId).update();
        Map<String, String> request = request(clientId);
        request.put("redirect_uri", "https://app.example/new-callback");

        assertThat(isConsentRedirect(clerk.get(authorizePath(request)))).isTrue();
        assertThat(documents.fetches(clientId)).isEqualTo(2);
    }

    @Test
    void aFailedFetchIsNotRetriedForAWhile() throws Exception {
        String clientId = "https://app.example/clients/missing.json";
        Browser clerk = signedIn();

        assertThat(clerk.get(authorizePath(request(clientId))).statusCode()).isEqualTo(400);
        assertThat(clerk.get(authorizePath(request(clientId))).statusCode()).isEqualTo(400);
        assertThat(documents.fetches(clientId)).isEqualTo(1);

        clock.advance(Duration.ofMinutes(6));
        documents.serve(clientId, "Found At Last", AuthServerTest.REDIRECT_URI);
        assertThat(isConsentRedirect(clerk.get(authorizePath(request(clientId))))).isTrue();
        assertThat(documents.fetches(clientId)).isEqualTo(2);
    }

    @Test
    void tooManyFetchesAtOnceGet503() throws Exception {
        String slow = "https://app.example/clients/slow.json";
        String other = "https://app.example/clients/other.json";
        documents.serve(slow, "Slow App", AuthServerTest.REDIRECT_URI);
        documents.serve(other, "Other App", AuthServerTest.REDIRECT_URI);
        CountDownLatch release = documents.hold(slow);
        Browser clerk = signedIn();

        CompletableFuture<HttpResponse<String>> first = CompletableFuture.supplyAsync(() -> {
            try {
                return clerk.get(authorizePath(request(slow)));
            }
            catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        while (documents.fetches(slow) == 0) {
            Thread.onSpinWait();
        }
        HttpResponse<String> second = signedIn().get(authorizePath(request(other)));
        release.countDown();

        assertThat(second.statusCode()).isEqualTo(503);
        assertThat(second.headers().firstValue("Retry-After")).hasValue("1");
        assertThat(documents.fetches(other)).isZero();
        assertThat(isConsentRedirect(first.get(10, TimeUnit.SECONDS))).isTrue();
    }

    @Test
    void theTokenEndpointNeverFetches() throws Exception {
        String clientId = "https://app.example/clients/token-only.json";
        documents.serve(clientId, "Token Only", AuthServerTest.REDIRECT_URI);
        Map<String, String> form = tokenParameters("some-code", verifier());
        form.put("client_id", clientId);

        HttpResponse<String> response = new Browser(port).post("/oauth2/token", form);

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("invalid_client");
        assertThat(documents.fetches(clientId)).isZero();
    }

    @Test
    void clientsNobodyConsentedToAreDeletedSoon() throws Exception {
        String abandoned = "https://app.example/clients/abandoned.json";
        String kept = "https://app.example/clients/kept.json";
        documents.serve(abandoned, "Abandoned App", AuthServerTest.REDIRECT_URI);
        documents.serve(kept, "Kept App", AuthServerTest.REDIRECT_URI);
        Browser clerk = signedIn();
        assertThat(isConsentRedirect(clerk.get(authorizePath(request(abandoned))))).isTrue();
        HttpResponse<String> response = clerk.get(authorizePath(request(kept)));
        String page = clerk.get(location(response).toString()).body();
        assertThat(location(submitConsent(clerk, page, offeredScopes(page))).toString())
                .startsWith(AuthServerTest.REDIRECT_URI);

        jdbc.sql("UPDATE client_metadata_documents SET created_at = :old WHERE client_id IN (:ids)")
                .param("old", OffsetDateTime.ofInstant(clock.instant().minus(Duration.ofHours(2)), ZoneOffset.UTC))
                .param("ids", java.util.List.of(abandoned, kept)).update();
        clientMetadataDocuments.pruneUnconfirmed();

        assertThat(registered(abandoned)).isFalse();
        assertThat(registered(kept)).isTrue();
    }

    @Test
    void aPreRegisteredClientWithAUrlIdIsNeverFetched() throws Exception {
        String clientId = "https://configured.example/client.json";
        registeredClients.save(PublicClients.create("config:" + clientId, clientId, "Configured App",
                java.util.List.of(AuthServerTest.REDIRECT_URI), settings));

        assertThat(isConsentRedirect(signedIn().get(authorizePath(request(clientId))))).isTrue();
        assertThat(documents.fetches(clientId)).isZero();
    }

    @Test
    void theMetadataAdvertisesDocumentsAndRegistration() throws Exception {
        HttpResponse<String> response = new Browser(port).get("/.well-known/oauth-authorization-server",
                "application/json");

        Map<?, ?> metadata = JSON.readValue(response.body(), Map.class);
        assertThat(metadata.get("client_id_metadata_document_supported")).isEqualTo(true);
        assertThat(metadata.get("registration_endpoint")).isEqualTo(AuthServerTest.ISSUER + "/oauth2/register");
    }

    // --- helpers ----------------------------------------------------------------------------------

    private Browser signedIn() throws Exception {
        Browser browser = new Browser(port);
        assertThat(browser.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD).statusCode()).isEqualTo(302);
        return browser;
    }

    private Map<String, String> request(String clientId) {
        lastVerifier = verifier();
        Map<String, String> request = authorizeParameters(lastVerifier);
        request.put("client_id", clientId);
        return request;
    }

    private boolean registered(String clientId) {
        return jdbc.sql("SELECT count(*) FROM oauth2_registered_client WHERE client_id = :id")
                .param("id", clientId).query(Integer.class).single() > 0;
    }

    private boolean confirmed(String clientId) {
        return jdbc.sql("SELECT confirmed_at IS NOT NULL FROM client_metadata_documents WHERE client_id = :id")
                .param("id", clientId).query(Boolean.class).single();
    }

    private java.time.Instant cacheExpiresAt(String clientId) {
        return jdbc.sql("SELECT cache_expires_at FROM client_metadata_documents WHERE client_id = :id")
                .param("id", clientId).query(OffsetDateTime.class).single().toInstant();
    }
}
