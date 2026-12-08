package dev.securemcp.mcp.tools;

import java.util.List;

import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Registers every {@link InventoryTool} with the MCP server (protocol 2026-07-28). */
@Configuration(proxyBeanMethods = false)
public class ToolsConfiguration {

    // Spring AI's MODERN auto-configuration builds its tool repository from all
    // List<McpSyncTool> beans.
    @Bean
    List<McpSyncTool> inventoryTools(List<InventoryTool> tools) {
        return tools.stream().map(InventoryTool::toMcpSyncTool).toList();
    }
}
