package dev.securemcp.mcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcModernServerTransport;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;

/**
 * Guards decisions about how the app runs: the 2026-07-28 (stateless) transport from
 * docs/adr/0001, and the actuator exposure from docs/adr/0006.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import({PostgresTestConfiguration.class, AuthTestConfiguration.class})
class McpServerApplicationTest {

    private final HttpClient http = HttpClient.newHttpClient();

    @Autowired
    ApplicationContext context;

    @LocalServerPort
    int port;

    @Test
    void startsOnModernStatelessTransport() {
        assertThat(context.getBeansOfType(WebMvcModernServerTransport.class)).hasSize(1);
    }

    @Test
    void healthIsUpAndRevealsNoDetails() throws Exception {
        HttpResponse<String> response = get("/actuator/health");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"status\":\"UP\"").doesNotContain("db").doesNotContain("components");
    }

    @Test
    void otherActuatorEndpointsAreNotExposed() throws Exception {
        // /actuator/env would leak configuration, including the datasource settings. It is not
        // exposed (docs/adr/0006), and everything except /mcp, health and the protected resource
        // metadata is denied before routing (docs/adr/0007): 401 without a token, 403 with one.
        assertThat(get("/actuator/env").statusCode()).isEqualTo(401);
        String token = TestAuthorizationServer.token("app-test", "inventory:write audit:read").sign();
        assertThat(http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/actuator/env"))
                .header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofString())
                .statusCode()).isEqualTo(403);
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
