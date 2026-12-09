package dev.securemcp.auth;

import static dev.securemcp.auth.OAuthClient.authorize;
import static dev.securemcp.auth.OAuthClient.authorizeParameters;
import static dev.securemcp.auth.OAuthClient.authorizePath;
import static dev.securemcp.auth.OAuthClient.location;
import static dev.securemcp.auth.OAuthClient.query;
import static dev.securemcp.auth.OAuthClient.tokenParameters;
import static dev.securemcp.auth.OAuthClient.verifier;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

import dev.securemcp.auth.clients.DynamicRegistration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.json.JsonMapper;

/**
 * Dynamic Client Registration (RFC 7591), the deprecated fallback: open, public clients
 * only, rate-limited, and pruned if never used. Every test starts a fresh rate-limit window.
 */
@AuthServerTest
@TestPropertySource(properties = {
        "securemcp.client-registration.dynamic.max-per-address=5",
        "securemcp.client-registration.dynamic.max-total=5"})
class DynamicRegistrationTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TestClock clock;

    @Autowired
    DynamicRegistration dynamicRegistration;

    @BeforeEach
    void freshRateLimitWindow() {
        clock.advance(Duration.ofHours(2));
    }

    @Test
    void aPublicClientRegistersAndCompletesTheFlow() throws Exception {
        HttpResponse<String> response = register("""
                {"client_name": "Registered Tool", "redirect_uris": ["%s"], "token_endpoint_auth_method": "none",
                 "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}"""
                .formatted(AuthServerTest.REDIRECT_URI));

        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
        Map<?, ?> client = JSON.readValue(response.body(), Map.class);
        String clientId = (String) client.get("client_id");
        assertThat(client.get("token_endpoint_auth_method")).isEqualTo("none");
        assertThat(client.containsKey("client_secret")).isFalse();

        Browser clerk = new Browser(port);
        clerk.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        String verifier = verifier();
        Map<String, String> request = authorizeParameters(verifier);
        request.put("client_id", clientId);
        String code = query(location(authorize(clerk, authorizePath(request)))).get("code");
        Map<String, String> form = tokenParameters(code, verifier);
        form.put("client_id", clientId);
        HttpResponse<String> tokens = clerk.post("/oauth2/token", form);

        assertThat(tokens.statusCode()).as(tokens.body()).isEqualTo(200);
    }

    @Test
    void confidentialClientsAreRefused() throws Exception {
        HttpResponse<String> response = register("""
                {"client_name": "Secret Keeper", "redirect_uris": ["%s"],
                 "token_endpoint_auth_method": "client_secret_basic"}""".formatted(AuthServerTest.REDIRECT_URI));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("invalid_client_metadata");
    }

    @Test
    void omittingTheAuthMethodMeansASecretAndIsRefused() throws Exception {
        // RFC 7591's default is client_secret_basic.
        HttpResponse<String> response = register("""
                {"redirect_uris": ["%s"]}""".formatted(AuthServerTest.REDIRECT_URI));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("invalid_client_metadata");
        assertThat(JSON.readValue(response.body(), Map.class).get("error_description").toString())
                .contains("send token_endpoint_auth_method \"none\"");
    }

    @Test
    void redirectUrisMustBeHttpsOrLocalhost() throws Exception {
        for (String uri : new String[] {"http://app.example/callback", "javascript:alert(1)",
                "https://app.example/callback#fragment"}) {
            HttpResponse<String> response = register("""
                    {"redirect_uris": ["%s"], "token_endpoint_auth_method": "none"}""".formatted(uri));

            assertThat(response.statusCode()).as(uri).isEqualTo(400);
            assertThat(response.body()).as(uri).contains("invalid_redirect_uri");
        }
        assertThat(register("""
                {"redirect_uris": ["http://127.0.0.1:33418/callback"], "token_endpoint_auth_method": "none"}""")
                .statusCode()).isEqualTo(201);
    }

    @Test
    void aRequestedScopeThisServerKnowsIsAccepted() throws Exception {
        // Exactly what MCP Inspector 2.18.0 sends: the scope from the protected resource metadata.
        HttpResponse<String> response = register("""
                {"redirect_uris": ["http://127.0.0.1:6276/oauth/callback"], "token_endpoint_auth_method": "none",
                 "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                 "client_name": "MCP Inspector", "client_uri": "https://github.com/modelcontextprotocol/inspector",
                 "scope": "inventory:read", "application_type": "native"}""");

        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    }

    @Test
    void aScopeThisServerDoesNotKnowIsRefused() throws Exception {
        HttpResponse<String> response = register("""
                {"redirect_uris": ["%s"], "token_endpoint_auth_method": "none",
                 "scope": "inventory:read admin"}""".formatted(AuthServerTest.REDIRECT_URI));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("invalid_scope");
    }

    @Test
    void otherGrantTypesAreRefused() throws Exception {
        HttpResponse<String> response = register("""
                {"redirect_uris": ["%s"], "token_endpoint_auth_method": "none",
                 "grant_types": ["client_credentials"]}""".formatted(AuthServerTest.REDIRECT_URI));

        assertThat(response.statusCode()).isEqualTo(400);
    }

    @Test
    void registrationsAreRateLimited() throws Exception {
        String body = """
                {"redirect_uris": ["%s"], "token_endpoint_auth_method": "none"}""".formatted(AuthServerTest.REDIRECT_URI);
        for (int i = 0; i < 5; i++) {
            assertThat(register(body).statusCode()).isEqualTo(201);
        }

        HttpResponse<String> refused = register(body);

        assertThat(refused.statusCode()).isEqualTo(429);
        assertThat(refused.headers().firstValue("Retry-After")).isPresent();
    }

    @Test
    void clientsNeverUsedAreDeleted() throws Exception {
        String body = """
                {"redirect_uris": ["%s"], "token_endpoint_auth_method": "none"}""".formatted(AuthServerTest.REDIRECT_URI);
        String unused = (String) JSON.readValue(register(body).body(), Map.class).get("client_id");
        String used = (String) JSON.readValue(register(body).body(), Map.class).get("client_id");
        Browser clerk = new Browser(port);
        clerk.signIn("demo-clerk", AuthServerTest.CLERK_PASSWORD);
        Map<String, String> request = authorizeParameters(verifier());
        request.put("client_id", used);
        assertThat(location(authorize(clerk, authorizePath(request))).toString()).startsWith(AuthServerTest.REDIRECT_URI);

        clock.advance(Duration.ofHours(25));
        dynamicRegistration.pruneUnused();

        assertThat(registered(unused)).isFalse();
        assertThat(registered(used)).isTrue();
    }

    private HttpResponse<String> register(String json) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/register"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    private boolean registered(String clientId) {
        return jdbc.sql("SELECT count(*) FROM oauth2_registered_client WHERE client_id = :id")
                .param("id", clientId).query(Integer.class).single() > 0;
    }
}
