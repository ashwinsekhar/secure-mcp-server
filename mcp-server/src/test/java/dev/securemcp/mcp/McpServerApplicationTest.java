package dev.securemcp.mcp;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcModernServerTransport;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;

/**
 * Guards the protocol decision in docs/adr/0001: the app must start on the
 * 2026-07-28 (stateless) transport, not the legacy session-based one.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(PostgresTestConfiguration.class)
class McpServerApplicationTest {

    @Autowired
    ApplicationContext context;

    @Test
    void startsOnModernStatelessTransport() {
        assertThat(context.getBeansOfType(WebMvcModernServerTransport.class)).hasSize(1);
    }
}
