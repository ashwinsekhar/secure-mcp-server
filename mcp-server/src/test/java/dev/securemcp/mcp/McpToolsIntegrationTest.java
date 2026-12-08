package dev.securemcp.mcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.TypeRef;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

/**
 * Starts the application with a real Postgres and calls every tool over HTTP exactly as a
 * 2026-07-28 client would: one stateless POST per call, no initialize handshake, no session,
 * the method and tool name repeated in headers, and the protocol version in both a header
 * and the request's _meta, with a Bearer token that has every scope.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import({PostgresTestConfiguration.class, AuthTestConfiguration.class})
class McpToolsIntegrationTest {

    private static final String PROTOCOL_VERSION = "2026-07-28";

    /** Unique per run, so the audit assertions see only this class's events. */
    private static final String SUBJECT = "tools-it-" + UUID.randomUUID();

    /** Every scope, so these tests exercise the tools; McpAuthorizationTest covers the scope checks. */
    private static final String TOKEN = TestAuthorizationServer
            .token(SUBJECT, "inventory:write audit:read").expiresAt(Instant.now().plus(Duration.ofHours(1))).sign();
    private static final McpJsonMapper JSON = McpJsonDefaults.getMapper();
    private static final TypeRef<Map<String, Object>> OBJECT = new TypeRef<>() {
    };

    @Value("${local.server.port}")
    int port;

    private final HttpClient http = HttpClient.newHttpClient();
    private final AtomicInteger ids = new AtomicInteger();

    // --- discovery ---------------------------------------------------------------------------

    @Test
    void listsTheToolsWithInputAndOutputSchemas() throws Exception {
        Map<String, Object> result = rpcResult("tools/list", null, Map.of());

        List<Map<String, Object>> tools = list(result.get("tools"));
        assertThat(tools).extracting(tool -> tool.get("name"))
                .containsExactlyInAnyOrder("search_items", "get_stock_level", "reserve_stock", "list_audit_events");
        assertThat(tools).allSatisfy(tool -> assertThat(tool).containsKeys("inputSchema", "outputSchema", "description"));
    }

    // --- read-only tools ---------------------------------------------------------------------

    @Test
    void searchItemsReturnsStructuredContentAndTheSameJsonAsText() throws Exception {
        Map<String, Object> result = callTool("search_items", Map.of("query", "hammer"));

        assertThat(result.get("isError")).isNotEqualTo(true);
        Map<String, Object> structured = map(result.get("structuredContent"));
        assertThat(list(structured.get("items"))).extracting(item -> item.get("sku")).containsExactly("TL-2001");
        // Clients that ignore structured content get the same data as text (added by the SDK).
        String text = (String) list(result.get("content")).getFirst().get("text");
        assertThat(JSON.readValue(text, OBJECT)).isEqualTo(structured);
    }

    @Test
    void getStockLevelListsTheWarehousesThatCarryTheItem() throws Exception {
        // FST-1007 is seeded in NORTH (75) and SOUTH (45) only, and no test reserves it.
        Map<String, Object> structured = map(callTool("get_stock_level", Map.of("sku", "FST-1007")).get("structuredContent"));

        assertThat(structured).containsEntry("unit", "pack");
        assertThat(list(structured.get("levels"))).containsExactly(
                Map.of("warehouse", "NORTH", "on_hand", 75, "reserved", 0, "available", 75),
                Map.of("warehouse", "SOUTH", "on_hand", 45, "reserved", 0, "available", 45));
    }

    @Test
    void unknownSkuIsAToolErrorNotAProtocolError() throws Exception {
        Map<String, Object> result = callTool("get_stock_level", Map.of("sku", "TL-9999"));

        assertThat(result).containsEntry("isError", true);
        assertThat((String) list(result.get("content")).getFirst().get("text")).startsWith("Unknown SKU 'TL-9999'");
    }

    @Test
    void argumentsThatBreakTheInputSchemaAreRejectedByTheSdkAsAToolError() throws Exception {
        Map<String, Object> result = callTool("search_items", Map.of("query", "pen", "limit", 500));

        assertThat(result).containsEntry("isError", true);
        assertThat((String) list(result.get("content")).getFirst().get("text")).startsWith("Invalid arguments");
    }

    // --- reserve_stock -----------------------------------------------------------------------

    @Test
    void reserveIsIdempotentPerKeyAndRefusesAKeyReusedForADifferentRequest() throws Exception {
        String key = UUID.randomUUID().toString();
        Map<String, Object> request = Map.of("sku", "OF-4005", "warehouse", "CENTRAL", "quantity", 2,
                "idempotency_key", key);
        int reservedBefore = reservedOf("OF-4005", "CENTRAL");

        Map<String, Object> first = map(callTool("reserve_stock", request).get("structuredContent"));
        Map<String, Object> retry = map(callTool("reserve_stock", request).get("structuredContent"));
        Map<String, Object> reused = callTool("reserve_stock", Map.of("sku", "OF-4005", "warehouse", "CENTRAL",
                "quantity", 3, "idempotency_key", key));

        assertThat(first).containsEntry("status", "RESERVED").containsEntry("replayed", false);
        assertThat(retry).containsEntry("replayed", true).containsEntry("reserved_at", first.get("reserved_at"));
        assertThat(reused).containsEntry("isError", true);
        assertThat((String) list(reused.get("content")).getFirst().get("text"))
                .contains("already used for a different reservation request");
        assertThat(reservedOf("OF-4005", "CENTRAL")).isEqualTo(reservedBefore + 2);
    }

    @Test
    void insufficientStockIsAToolError() throws Exception {
        Map<String, Object> result = callTool("reserve_stock", Map.of("sku", "OF-4012", "warehouse", "NORTH",
                "quantity", 10_000, "idempotency_key", UUID.randomUUID().toString()));

        assertThat(result).containsEntry("isError", true);
        assertThat((String) list(result.get("content")).getFirst().get("text")).startsWith("Not enough stock");
    }

    // --- list_audit_events -------------------------------------------------------------------

    @Test
    void reserveCallsAppearInTheAuditLogWithACursorForOlderPages() throws Exception {
        String key = UUID.randomUUID().toString();
        callTool("reserve_stock", Map.of("sku", "PPR-5001", "warehouse", "SOUTH", "quantity", 1, "idempotency_key", key));
        callTool("reserve_stock", Map.of("sku", "PPR-5001", "warehouse", "SOUTH", "quantity", 1, "idempotency_key", key));

        Map<String, Object> page = map(callTool("list_audit_events", Map.of("actor", SUBJECT, "limit", 2))
                .get("structuredContent"));

        List<Map<String, Object>> events = list(page.get("events"));
        assertThat(events).extracting(event -> map(event.get("details")).get("replayed")).containsExactly(true, false);
        assertThat(events).allSatisfy(event -> {
            assertThat(event).containsEntry("action", "reserve_stock").containsEntry("target", "PPR-5001@SOUTH")
                    .containsEntry("outcome", "SUCCESS").containsEntry("actor", SUBJECT)
                    .containsEntry("client_id", "test-client");
            assertThat(map(event.get("details"))).containsEntry("idempotency_key", key);
        });
        assertThat(page.get("next_before_id")).isInstanceOf(Number.class);

        Map<String, Object> older = map(callTool("list_audit_events", Map.of("actor", SUBJECT, "limit", 2,
                "before_id", page.get("next_before_id"))).get("structuredContent"));
        assertThat(list(older.get("events"))).noneSatisfy(event ->
                assertThat(map(event.get("details")).get("idempotency_key")).isEqualTo(key));
    }

    // --- protocol: what 2026-07-28 requires of every request --------------------------------

    @Test
    void requestWithoutProtocolVersionHeaderIsRejected() throws Exception {
        Map<String, String> headers = toolHeaders("search_items");
        headers.remove("MCP-Protocol-Version");

        HttpResponse<String> response = post(headers, toolCallBody("search_items", Map.of("query", "pen")));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(JSON.readValue(response.body(), OBJECT)).containsKey("error").doesNotContainKey("result");
    }

    @Test
    void toolNameHeaderMustMatchTheBody() throws Exception {
        HttpResponse<String> response = post(toolHeaders("list_audit_events"),
                toolCallBody("search_items", Map.of("query", "pen")));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(map(JSON.readValue(response.body(), OBJECT).get("error")).get("message"))
                .isEqualTo("Mcp-Name header does not match the tool name in the request body");
    }

    // --- Origin: DNS-rebinding protection (docs/adr/0006) -------------------------------------

    @Test
    void localBrowserOriginIsAllowed() throws Exception {
        Map<String, String> headers = baseHeaders("tools/list");
        headers.put("Origin", "http://localhost:6274");

        assertThat(post(headers, body("tools/list", Map.of())).statusCode()).isEqualTo(200);
    }

    @Test
    void foreignOriginIsRejectedWith403() throws Exception {
        Map<String, String> headers = baseHeaders("tools/list");
        headers.put("Origin", "http://evil.example");

        assertThat(post(headers, body("tools/list", Map.of())).statusCode()).isEqualTo(403);
    }

    // --- helpers -----------------------------------------------------------------------------

    private int reservedOf(String sku, String warehouse) throws Exception {
        Map<String, Object> structured = map(callTool("get_stock_level", Map.of("sku", sku, "warehouse", warehouse))
                .get("structuredContent"));
        return ((Number) list(structured.get("levels")).getFirst().get("reserved")).intValue();
    }

    private Map<String, Object> callTool(String name, Map<String, Object> arguments) throws Exception {
        return rpcResult("tools/call", name, Map.of("name", name, "arguments", arguments));
    }

    /** Sends one JSON-RPC request with the headers 2026-07-28 requires and returns its result. */
    private Map<String, Object> rpcResult(String method, String toolName, Map<String, Object> params) throws Exception {
        Map<String, String> headers = toolName == null ? baseHeaders(method) : toolHeaders(toolName);
        HttpResponse<String> response = post(headers, body(method, params));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        Map<String, Object> envelope = JSON.readValue(response.body(), OBJECT);
        assertThat(envelope).as(response.body()).containsKey("result");
        return map(envelope.get("result"));
    }

    private static Map<String, String> baseHeaders(String method) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json, text/event-stream");
        headers.put("MCP-Protocol-Version", PROTOCOL_VERSION);
        headers.put("Mcp-Method", method);
        headers.put("Authorization", "Bearer " + TOKEN);
        return headers;
    }

    private static Map<String, String> toolHeaders(String toolName) {
        Map<String, String> headers = baseHeaders("tools/call");
        headers.put("Mcp-Name", toolName);
        return headers;
    }

    private String toolCallBody(String name, Map<String, Object> arguments) throws IOException {
        return body("tools/call", Map.of("name", name, "arguments", arguments));
    }

    private String body(String method, Map<String, Object> params) throws IOException {
        Map<String, Object> withMeta = new LinkedHashMap<>(params);
        // Stateless: every request carries what the initialize handshake used to establish.
        withMeta.put("_meta", Map.of(
                "io.modelcontextprotocol/protocolVersion", PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities", Map.of()));
        return JSON.writeValueAsString(Map.of("jsonrpc", "2.0", "id", ids.incrementAndGet(), "method", method,
                "params", withMeta));
    }

    private HttpResponse<String> post(Map<String, String> headers, String body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                .POST(HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(request::header);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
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
