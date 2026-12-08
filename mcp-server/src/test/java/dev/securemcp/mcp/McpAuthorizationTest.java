package dev.securemcp.mcp;

import static dev.securemcp.mcp.TestAuthorizationServer.token;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.jwk.RSAKey;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.TypeRef;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;

/**
 * The resource server end to end (docs/adr/0007): real RSA-signed JWTs, a real JWKS fetched
 * over HTTP, and every request over HTTP to the running application. Nothing in token
 * validation is mocked.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import({PostgresTestConfiguration.class, AuthTestConfiguration.class})
class McpAuthorizationTest {

    private static final String PROTOCOL_VERSION = "2026-07-28";
    private static final String METADATA_URL = "http://localhost:8080/.well-known/oauth-protected-resource/mcp";
    private static final McpJsonMapper JSON = McpJsonDefaults.getMapper();
    private static final TypeRef<Map<String, Object>> OBJECT = new TypeRef<>() {
    };

    private static final Map<String, Object> SEARCH = Map.of("query", "hammer");

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newHttpClient();
    private final AtomicInteger ids = new AtomicInteger();

    private static String subject() {
        return "authz-" + UUID.randomUUID();
    }

    private static String valid(String scope) {
        return token(subject(), scope).sign();
    }

    // --- 401: no token or an invalid one ------------------------------------------------------

    @Nested
    class WithoutAValidToken {

        @Test
        void noTokenIs401WithResourceMetadataAndScopeButNoErrorCode() throws Exception {
            HttpResponse<String> response = callTool(null, "search_items", SEARCH);

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(challenges(response)).containsExactly(
                    "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"inventory:read\"");
        }

        @Test
        void discoveryAlsoNeedsATokenAndIsAskedForTheBasicScope() throws Exception {
            for (String method : List.of("server/discover", "tools/list")) {
                HttpResponse<String> response = rpc(null, method, null, Map.of());
                assertThat(response.statusCode()).as(method).isEqualTo(401);
                assertThat(challenges(response)).as(method).containsExactly(
                        "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"inventory:read\"");
            }
        }

        @Test
        void expiredTokenIsInvalid() throws Exception {
            // Beyond the 30 s clock skew.
            String expired = token(subject(), "inventory:read").notBefore(Instant.now().minus(Duration.ofHours(1)))
                    .expiresAt(Instant.now().minus(Duration.ofMinutes(2))).sign();
            assertInvalidToken(callTool(expired, "search_items", SEARCH));
        }

        @Test
        void tokenThatIsNotYetValidIsInvalid() throws Exception {
            String early = token(subject(), "inventory:read").notBefore(Instant.now().plus(Duration.ofMinutes(2)))
                    .sign();
            assertInvalidToken(callTool(early, "search_items", SEARCH));
        }

        @Test
        void tokenWithoutExpiryIsInvalid() throws Exception {
            assertInvalidToken(callTool(token(subject(), "inventory:read").expiresAt(null).sign(), "search_items",
                    SEARCH));
        }

        @Test
        void tokenFromAnotherIssuerIsInvalid() throws Exception {
            String token = token(subject(), "inventory:read").issuer("https://other-issuer.test").sign();
            assertInvalidToken(callTool(token, "search_items", SEARCH));
        }

        @Test
        void issuerMustMatchExactlyNotJustByPrefixOrSlash() throws Exception {
            assertInvalidToken(callTool(token(subject(), "inventory:read").issuer(TestAuthorizationServer.ISSUER + "/")
                    .sign(), "search_items", SEARCH));
        }

        @Test
        void tokenForAnotherResourceIsInvalid() throws Exception {
            // RFC 8707: a token the user granted to another MCP server must not work here.
            String token = token(subject(), "inventory:read").audience("https://other-server.test/mcp").sign();
            assertInvalidToken(callTool(token, "search_items", SEARCH));
        }

        @Test
        void audienceMayListSeveralResourcesIncludingThisOne() throws Exception {
            String token = token(subject(), "inventory:read")
                    .audience("https://other-server.test/mcp", TestAuthorizationServer.RESOURCE).sign();
            assertThat(callTool(token, "search_items", SEARCH).statusCode()).isEqualTo(200);
        }

        @Test
        void unsignedTokenWithAlgNoneIsInvalid() throws Exception {
            assertInvalidToken(callTool(token(subject(), "inventory:read").unsigned(), "search_items", SEARCH));
        }

        @Test
        void hs256TokenSignedWithThePublicKeyIsInvalid() throws Exception {
            // Key confusion: a verifier that let the token pick HS256 would check the HMAC with
            // the RSA public key as the secret, and anyone can compute that.
            byte[] publicKey = TestAuthorizationServer.SIGNING_KEY.toRSAPublicKey().getEncoded();
            assertInvalidToken(callTool(token(subject(), "inventory:read").signHs256(publicKey), "search_items",
                    SEARCH));
        }

        @Test
        void tokenSignedByAKeyNotInTheJwksIsInvalid() throws Exception {
            RSAKey stranger = TestAuthorizationServer.generate("unknown-kid");
            assertInvalidToken(callTool(token(subject(), "inventory:read").sign(stranger), "search_items", SEARCH));
        }

        @Test
        void manyUnknownKidsAreEach401AndCannotMakeTheServerHammerTheJwksEndpoint() throws Exception {
            RSAKey stranger = TestAuthorizationServer.generate("stranger");
            int before = TestAuthorizationServer.jwksRequests();

            for (int i = 0; i < 20; i++) {
                RSAKey withRandomKid = new RSAKey.Builder(stranger).keyID("random-" + UUID.randomUUID()).build();
                assertInvalidToken(callTool(token(subject(), "inventory:read").sign(withRandomKid), "search_items",
                        SEARCH));
            }

            // At most two refetches per 30 s (docs/adr/0007), whatever the attacker sends.
            assertThat(TestAuthorizationServer.jwksRequests() - before).isLessThanOrEqualTo(2);
        }

        @Test
        void tokenSignedByAnotherKeyClaimingAKnownKidIsInvalid() throws Exception {
            RSAKey impostor = TestAuthorizationServer.generate(TestAuthorizationServer.SIGNING_KEY.getKeyID());
            assertInvalidToken(callTool(token(subject(), "inventory:read").sign(impostor), "search_items", SEARCH));
        }

        @Test
        void garbageIsInvalid() throws Exception {
            assertInvalidToken(callTool("not-a-jwt", "search_items", SEARCH));
        }

        @Test
        void tokenInTheQueryStringIsRefused() throws Exception {
            String token = valid("inventory:read");

            HttpResponse<String> withoutHeader = post("/mcp?access_token=" + token, toolHeaders(null, "search_items"),
                    toolCallBody("search_items", SEARCH));
            HttpResponse<String> withHeaderToo = post("/mcp?access_token=" + token,
                    toolHeaders(token, "search_items"), toolCallBody("search_items", SEARCH));

            for (HttpResponse<String> response : List.of(withoutHeader, withHeaderToo)) {
                assertThat(response.statusCode()).isEqualTo(400);
                assertThat(challenges(response)).singleElement().asString()
                        .contains("error=\"invalid_request\"").contains("resource_metadata=\"" + METADATA_URL + "\"");
            }
        }

        private void assertInvalidToken(HttpResponse<String> response) {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(401);
            assertThat(challenges(response)).containsExactly("Bearer resource_metadata=\"" + METADATA_URL
                    + "\", scope=\"inventory:read\", error=\"invalid_token\", error_description=\"The access token "
                    + "is invalid, expired or not issued for this resource\"");
        }
    }

    // --- Protected Resource Metadata (RFC 9728) ------------------------------------------------

    @Nested
    class ProtectedResourceMetadata {

        @Test
        void servedAtThePathAwareAndTheRootUrlWithoutAToken() throws Exception {
            for (String path : List.of("/.well-known/oauth-protected-resource/mcp",
                    "/.well-known/oauth-protected-resource")) {
                HttpResponse<String> response = get(path);

                assertThat(response.statusCode()).as(path).isEqualTo(200);
                assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
                        type -> assertThat(type).startsWith("application/json"));
                assertThat(response.headers().firstValue("Cache-Control")).hasValue("max-age=3600, public");
                assertThat(JSON.readValue(response.body(), OBJECT)).isEqualTo(Map.of(
                        "resource", TestAuthorizationServer.RESOURCE,
                        "authorization_servers", List.of(TestAuthorizationServer.ISSUER),
                        "scopes_supported", List.of("inventory:read"),
                        "bearer_methods_supported", List.of("header"),
                        "resource_name", "secure-mcp-server inventory"));
            }
        }

        @Test
        void otherWellKnownPathsAreNotMetadata() throws Exception {
            assertThat(get("/.well-known/oauth-protected-resource/other").statusCode()).isEqualTo(404);
        }

        @Test
        void healthStaysPublic() throws Exception {
            assertThat(get("/actuator/health").statusCode()).isEqualTo(200);
        }
    }

    // --- helpers -------------------------------------------------------------------------------

    private static List<String> challenges(HttpResponse<String> response) {
        return response.headers().allValues("WWW-Authenticate");
    }

    private HttpResponse<String> callTool(String token, String name, Map<String, Object> arguments) throws Exception {
        return post("/mcp", toolHeaders(token, name), toolCallBody(name, arguments));
    }

    private HttpResponse<String> rpc(String token, String method, String toolName, Map<String, Object> params)
            throws Exception {
        Map<String, String> headers = toolName == null ? baseHeaders(token, method) : toolHeaders(token, toolName);
        return post("/mcp", headers, body(method, params));
    }

    private static Map<String, String> baseHeaders(String token, String method) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json, text/event-stream");
        headers.put("MCP-Protocol-Version", PROTOCOL_VERSION);
        headers.put("Mcp-Method", method);
        if (token != null) {
            headers.put("Authorization", "Bearer " + token);
        }
        return headers;
    }

    private static Map<String, String> toolHeaders(String token, String toolName) {
        Map<String, String> headers = baseHeaders(token, "tools/call");
        headers.put("Mcp-Name", toolName);
        return headers;
    }

    private String toolCallBody(String name, Map<String, Object> arguments) throws Exception {
        return body("tools/call", Map.of("name", name, "arguments", arguments));
    }

    private String body(String method, Map<String, Object> params) throws Exception {
        Map<String, Object> withMeta = new LinkedHashMap<>(params);
        withMeta.put("_meta", Map.of(
                "io.modelcontextprotocol/protocolVersion", PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities", Map.of()));
        return JSON.writeValueAsString(Map.of("jsonrpc", "2.0", "id", ids.incrementAndGet(), "method", method,
                "params", withMeta));
    }

    private HttpResponse<String> post(String path, Map<String, String> headers, String body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        headers.forEach(request::header);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

}
