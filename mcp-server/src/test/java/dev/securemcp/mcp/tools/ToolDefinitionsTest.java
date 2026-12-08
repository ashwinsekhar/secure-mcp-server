package dev.securemcp.mcp.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.util.List;

import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.inventory.ReservationService;
import dev.securemcp.inventory.StockLevelRepository;
import dev.securemcp.inventory.WarehouseRepository;
import dev.securemcp.mcp.caller.AnonymousCallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.schema.JsonSchemaValidator.ValidationResponse;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import org.junit.jupiter.api.Test;

/** What clients see in tools/list: names from CLAUDE.md, valid schemas, honest hints. */
class ToolDefinitionsTest {

    private final List<InventoryTool> tools = List.of(
            new SearchItemsTool(new AnonymousCallerResolver(), mock(ItemRepository.class)),
            new GetStockLevelTool(new AnonymousCallerResolver(), mock(ItemRepository.class),
                    mock(WarehouseRepository.class), mock(StockLevelRepository.class)),
            new ReserveStockTool(new AnonymousCallerResolver(), mock(ReservationService.class),
                    mock(ItemRepository.class), mock(WarehouseRepository.class), mock(StockLevelRepository.class),
                    mock(AuditEventRepository.class)),
            new ListAuditEventsTool(new AnonymousCallerResolver(), mock(AuditEventRepository.class)));

    @Test
    void namesMatchTheProjectGuide() {
        assertThat(tools).extracting(InventoryTool::name)
                .containsExactly("search_items", "get_stock_level", "reserve_stock", "list_audit_events");
    }

    @Test
    void everySchemaIsValidJsonSchema() {
        for (InventoryTool tool : tools) {
            Tool definition = tool.definition();
            assertValid(definition.name() + " input", McpJsonDefaults.getSchemaValidator()
                    .validateSchema(definition.inputSchema()));
            assertThat(definition.outputSchema()).as(definition.name() + " output schema").isNotNull();
            assertValid(definition.name() + " output", McpJsonDefaults.getSchemaValidator()
                    .validateSchema(definition.outputSchema()));
        }
    }

    @Test
    void everyToolHasATitleAndADescriptionWithAnExample() {
        for (InventoryTool tool : tools) {
            assertThat(tool.definition().title()).as(tool.name()).isNotBlank();
            assertThat(tool.definition().description()).as(tool.name()).contains("Example:");
        }
    }

    @Test
    void onlyReserveStockWritesAndItDeclaresItselfIdempotentAndNotDestructive() {
        for (InventoryTool tool : tools) {
            boolean writes = tool.name().equals("reserve_stock");
            var hints = tool.definition().annotations();
            assertThat(hints.readOnlyHint()).as(tool.name()).isEqualTo(!writes);
            assertThat(hints.openWorldHint()).as(tool.name()).isFalse();
            if (writes) {
                assertThat(hints.destructiveHint()).isFalse();
                assertThat(hints.idempotentHint()).isTrue();
            }
        }
    }

    private static void assertValid(String what, ValidationResponse response) {
        assertThat(response.valid()).as(what + ": " + response.errorMessage()).isTrue();
    }
}
