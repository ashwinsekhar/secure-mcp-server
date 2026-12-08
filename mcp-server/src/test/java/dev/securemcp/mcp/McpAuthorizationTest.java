package dev.securemcp.mcp;

import static dev.securemcp.mcp.TestAuthorizationServer.token;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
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
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.TypeRef;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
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
    private static final Map<String, Object> AUDIT = Map.of("limit", 1);

    private static final String METRIC = "securemcp.auth.refused";

    @LocalServerPort
    int port;

    @Autowired
    MeterRegistry meters;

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
        void a401ForAToolCallAsksForThatToolsScope() throws Exception {
            // So the client gets the right token the first time, instead of a 403 and a second round.
            assertThat(challenges(callTool(null, "reserve_stock", reservation()))).containsExactly(
                    "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"inventory:write\"");
            assertThat(challenges(callTool(null, "list_audit_events", AUDIT))).containsExactly(
                    "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"audit:read\"");
            assertThat(challenges(callTool(null, "get_stock_level", Map.of("sku", "TL-2001")))).containsExactly(
                    "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"inventory:read\"");
        }

        @Test
        void a401ForAnInvalidTokenAlsoAsksForTheToolsScope() throws Exception {
            HttpResponse<String> response = callTool("not-a-jwt", "reserve_stock", reservation());

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(challenges(response)).singleElement().asString()
                    .contains("scope=\"inventory:write\"").contains("error=\"invalid_token\"");
        }

        @Test
        void a401ForAnUnknownToolAsksForTheBasicScope() throws Exception {
            assertThat(challenges(callTool(null, "no_such_tool", Map.of()))).containsExactly(
                    "Bearer resource_metadata=\"" + METADATA_URL + "\", scope=\"inventory:read\"");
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

    // --- scopes -------------------------------------------------------------------------------

    @Nested
    class Scopes {

        @Test
        void eachToolWorksWithItsOwnScope() throws Exception {
            assertThat(callTool(valid("inventory:read"), "search_items", SEARCH).statusCode()).isEqualTo(200);
            assertThat(callTool(valid("inventory:read"), "get_stock_level", Map.of("sku", "TL-2001")).statusCode())
                    .isEqualTo(200);
            assertThat(callTool(valid("inventory:write"), "reserve_stock", reservation()).statusCode())
                    .isEqualTo(200);
            assertThat(callTool(valid("audit:read"), "list_audit_events", AUDIT).statusCode()).isEqualTo(200);
        }

        @Test
        void discoveryAndToolsListNeedAValidTokenButNoScope() throws Exception {
            String noScopes = valid("");
            assertThat(rpc(noScopes, "server/discover", null, Map.of()).statusCode()).isEqualTo(200);
            assertThat(rpc(noScopes, "tools/list", null, Map.of()).statusCode()).isEqualTo(200);
        }

        @Test
        void writeImpliesRead() throws Exception {
            String writeOnly = valid("inventory:write");
            assertThat(callTool(writeOnly, "search_items", SEARCH).statusCode()).isEqualTo(200);
            assertThat(callTool(writeOnly, "get_stock_level", Map.of("sku", "TL-2001")).statusCode()).isEqualTo(200);
        }

        @Test
        void readDoesNotImplyWrite() throws Exception {
            assertInsufficientScope(callTool(valid("inventory:read"), "reserve_stock", reservation()),
                    "inventory:write");
        }

        @Test
        void auditReadDoesNotImplyInventoryRead() throws Exception {
            assertInsufficientScope(callTool(valid("audit:read"), "search_items", SEARCH), "inventory:read");
        }

        @Test
        void inventoryWriteDoesNotImplyAuditRead() throws Exception {
            assertInsufficientScope(callTool(valid("inventory:write"), "list_audit_events", AUDIT), "audit:read");
        }

        @Test
        void scopesAreReadFromAnScpArrayToo() throws Exception {
            String token = token(subject(), null).claim("scp", List.of("inventory:read")).sign();
            assertThat(callTool(token, "search_items", SEARCH).statusCode()).isEqualTo(200);
        }

        @Test
        void insufficientScopeIsOneChallengeListingEveryScopeTheCallNeeds() throws Exception {
            HttpResponse<String> response = callTool(valid("inventory:read"), "reserve_stock", reservation());

            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(challenges(response)).containsExactly("Bearer error=\"insufficient_scope\", "
                    + "scope=\"inventory:write\", resource_metadata=\"" + METADATA_URL + "\", "
                    + "error_description=\"This call needs scope inventory:write\"");
        }

        @Test
        void refusedReservationReservesNothing() throws Exception {
            int before = reserved("TL-2001", "SOUTH");
            callTool(valid("inventory:read"), "reserve_stock", reservation());
            assertThat(reserved("TL-2001", "SOUTH")).isEqualTo(before);
        }
    }

    // --- the scope is decided from the body, not the headers ------------------------------------

    @Nested
    class HeadersMustMatchTheBody {

        @Test
        void mcpNameClaimingAReadToolCannotSmuggleAWriteCall() throws Exception {
            // The attack: a read-only token, a harmless tool name in the header, reserve_stock in the body.
            int before = reserved("TL-2001", "SOUTH");

            HttpResponse<String> response = post("/mcp", toolHeaders(valid("inventory:read"), "search_items"),
                    toolCallBody("reserve_stock", reservation()));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(error(response)).containsEntry("code", -32600)
                    .containsEntry("message", "Mcp-Name header does not match the tool name in the request body");
            assertThat(reserved("TL-2001", "SOUTH")).isEqualTo(before);
        }

        @Test
        void mismatchIsRejectedEvenWhenTheTokenWouldAllowBoth() throws Exception {
            HttpResponse<String> response = post("/mcp", toolHeaders(valid("inventory:write"), "search_items"),
                    toolCallBody("get_stock_level", Map.of("sku", "TL-2001")));
            assertThat(response.statusCode()).isEqualTo(400);
        }

        @Test
        void mcpMethodMustMatchTheBody() throws Exception {
            Map<String, String> headers = baseHeaders(valid("inventory:read"), "tools/list");
            HttpResponse<String> response = post("/mcp", headers, toolCallBody("reserve_stock", reservation()));

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(error(response)).containsEntry("message", "Mcp-Method header does not match the request body");
        }

        @Test
        void duplicateKeysAreRejectedSoNoParserCanReadADifferentToolName() throws Exception {
            String body = """
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "search_items", "name": "reserve_stock", "arguments": {}}}""";
            HttpResponse<String> response = post("/mcp", toolHeaders(valid("inventory:read"), "search_items"), body);

            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(error(response)).containsEntry("code", -32700);
        }

        @Test
        void batchesAreRejected() throws Exception {
            String body = "[" + toolCallBody("search_items", SEARCH) + "]";
            HttpResponse<String> response = post("/mcp", toolHeaders(valid("inventory:read"), "search_items"), body);
            assertThat(response.statusCode()).isEqualTo(400);
        }

        @Test
        void bodyAbove64KibIsRejectedBeforeAuthentication() throws Exception {
            String body = toolCallBody("search_items", Map.of("query", "x".repeat(64 * 1024)));
            assertThat(body.length()).isGreaterThan(64 * 1024);

            assertThat(post("/mcp", toolHeaders(valid("inventory:read"), "search_items"), body).statusCode())
                    .isEqualTo(413);
            // Size is checked before the token: an anonymous caller cannot make us read more.
            assertThat(post("/mcp", toolHeaders(null, "search_items"), body).statusCode()).isEqualTo(413);
        }

        @Test
        void bodyAbove64KibWithoutAContentLengthIsRejectedToo() throws Exception {
            // Chunked: the limit is enforced while reading, not only from Content-Length.
            byte[] body = toolCallBody("search_items", Map.of("query", "x".repeat(64 * 1024)))
                    .getBytes(StandardCharsets.UTF_8);
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                    .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body)));
            toolHeaders(valid("inventory:read"), "search_items").forEach(request::header);

            assertThat(http.send(request.build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(413);
        }

        @Test
        void bodyJustUnderTheLimitIsAccepted() throws Exception {
            // Reaches the tool, whose own schema (query at most 100 characters) refuses it.
            String body = toolCallBody("search_items", Map.of("query", "x".repeat(60 * 1024)));
            assertThat(body.length()).isLessThan(64 * 1024);

            HttpResponse<String> response = post("/mcp", toolHeaders(valid("inventory:read"), "search_items"), body);

            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(map(JSON.readValue(response.body(), OBJECT).get("result"))).containsEntry("isError", true);
        }
    }

    // --- caller identity, DENIED audit events, and counting refusals -------------------------

    @Nested
    class Identity {

        @Test
        void reservationsAndAuditEventsRecordTheTokenSubjectAndClient() throws Exception {
            String user = subject();
            String token = token(user, "inventory:write").claim("client_id", "https://client.test/cimd.json").sign();

            callTool(token, "reserve_stock", reservation());

            Map<String, Object> event = latestEventOf(user);
            assertThat(event).containsEntry("actor", user).containsEntry("client_id", "https://client.test/cimd.json")
                    .containsEntry("action", "reserve_stock").containsEntry("outcome", "SUCCESS");
        }

        @Test
        void azpIsTheClientWhenThereIsNoClientIdClaim() throws Exception {
            String user = subject();
            String token = token(user, "inventory:write").claim("client_id", null).claim("azp", "oidc-client").sign();

            callTool(token, "reserve_stock", reservation());

            assertThat(latestEventOf(user)).containsEntry("client_id", "oidc-client");
        }

        @Test
        void insufficientScopeWritesADeniedEventForTheCaller() throws Exception {
            String user = subject();
            String token = token(user, "inventory:read").sign();

            callTool(token, "reserve_stock", reservation());

            Map<String, Object> event = latestEventOf(user);
            assertThat(event).containsEntry("actor", user).containsEntry("client_id", "test-client")
                    .containsEntry("action", "reserve_stock").containsEntry("outcome", "DENIED");
            assertThat(map(event.get("details"))).isEqualTo(Map.of("reason", "insufficient_scope",
                    "required_scope", "inventory:write", "granted_scope", "inventory:read"));
            assertThat(event.toString()).doesNotContain(token);
        }

        @Test
        void insufficientScopeIsAlsoCounted() throws Exception {
            double before = refused("403", "insufficient_scope", "list_audit_events");

            callTool(valid("inventory:write"), "list_audit_events", AUDIT);

            assertThat(refused("403", "insufficient_scope", "list_audit_events")).isEqualTo(before + 1);
        }

        @Test
        void invalidTokenIsCountedButWritesNoAuditRow() throws Exception {
            // Anyone can send these, so a database row each would let anyone flood audit_events.
            String claimedUser = subject();
            String forged = token(claimedUser, "inventory:write").sign(TestAuthorizationServer.generate("forged"));
            Map<String, Object> newestBefore = newestEvent();
            double countedBefore = refused("401", "invalid_token", "reserve_stock");

            callTool(forged, "reserve_stock", reservation());

            assertThat(newestEvent()).isEqualTo(newestBefore);
            assertThat(events(claimedUser)).isEmpty();
            assertThat(refused("401", "invalid_token", "reserve_stock")).isEqualTo(countedBefore + 1);
        }

        @Test
        void missingTokenIsCountedButWritesNoAuditRow() throws Exception {
            Map<String, Object> newestBefore = newestEvent();
            double countedBefore = refused("401", "missing_token", "reserve_stock");

            for (int i = 0; i < 5; i++) {
                callTool(null, "reserve_stock", reservation());
            }

            assertThat(newestEvent()).isEqualTo(newestBefore);
            assertThat(refused("401", "missing_token", "reserve_stock")).isEqualTo(countedBefore + 5);
        }

        @Test
        void clientSuppliedToolNamesDoNotBecomeMetricTags() throws Exception {
            String invented = "invented_" + UUID.randomUUID().toString().substring(0, 8);
            double before = refused("401", "missing_token", "unknown");

            callTool(null, invented, Map.of());

            assertThat(refused("401", "missing_token", "unknown")).isEqualTo(before + 1);
            assertThat(meters.find(METRIC).tag("tool", invented).counters()).isEmpty();
        }

        @Test
        void tokenInTheQueryStringIsCountedButWritesNoAuditRow() throws Exception {
            Map<String, Object> newestBefore = newestEvent();
            double countedBefore = refused("400", "invalid_request", "search_items");

            post("/mcp?access_token=" + valid("inventory:read"), toolHeaders(null, "search_items"),
                    toolCallBody("search_items", SEARCH));

            assertThat(newestEvent()).isEqualTo(newestBefore);
            assertThat(refused("400", "invalid_request", "search_items")).isEqualTo(countedBefore + 1);
        }

        private double refused(String status, String reason, String tool) {
            Counter counter = meters.find(METRIC).tags("status", status, "reason", reason, "tool", tool).counter();
            return counter == null ? 0 : counter.count();
        }

        /** The newest audit event of anyone (list_audit_events itself writes none). */
        private Map<String, Object> newestEvent() throws Exception {
            HttpResponse<String> response = callTool(valid("audit:read"), "list_audit_events", Map.of("limit", 1));
            List<Map<String, Object>> events = list(map(map(JSON.readValue(response.body(), OBJECT).get("result"))
                    .get("structuredContent")).get("events"));
            return events.isEmpty() ? null : events.getFirst();
        }

        private Map<String, Object> latestEventOf(String actor) throws Exception {
            List<Map<String, Object>> events = events(actor);
            assertThat(events).as("audit events of %s", actor).isNotEmpty();
            return events.getFirst();
        }

        private List<Map<String, Object>> events(String actor) throws Exception {
            HttpResponse<String> response = callTool(valid("audit:read"), "list_audit_events",
                    Map.of("actor", actor, "limit", 100));
            assertThat(response.statusCode()).isEqualTo(200);
            return list(map(map(JSON.readValue(response.body(), OBJECT).get("result")).get("structuredContent"))
                    .get("events"));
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

    private static Map<String, Object> reservation() {
        return Map.of("sku", "TL-2001", "warehouse", "SOUTH", "quantity", 1,
                "idempotency_key", UUID.randomUUID().toString());
    }

    private int reserved(String sku, String warehouse) throws Exception {
        HttpResponse<String> response = callTool(valid("inventory:read"), "get_stock_level",
                Map.of("sku", sku, "warehouse", warehouse));
        Map<String, Object> structured = map(map(JSON.readValue(response.body(), OBJECT).get("result"))
                .get("structuredContent"));
        return ((Number) list(structured.get("levels")).getFirst().get("reserved")).intValue();
    }

    private static void assertInsufficientScope(HttpResponse<String> response, String scope) {
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(challenges(response)).singleElement().asString()
                .startsWith("Bearer error=\"insufficient_scope\", scope=\"" + scope + "\", ");
    }

    private static List<String> challenges(HttpResponse<String> response) {
        return response.headers().allValues("WWW-Authenticate");
    }

    private static Map<String, Object> error(HttpResponse<String> response) throws Exception {
        return map(JSON.readValue(response.body(), OBJECT).get("error"));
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

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object value) {
        return (List<Map<String, Object>>) value;
    }
}
