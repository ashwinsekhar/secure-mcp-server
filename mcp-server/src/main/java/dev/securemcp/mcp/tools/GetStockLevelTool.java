package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolResults.object;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import dev.securemcp.inventory.Item;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.inventory.StockLevel;
import dev.securemcp.inventory.StockLevelRepository;
import dev.securemcp.inventory.Warehouse;
import dev.securemcp.inventory.WarehouseRepository;
import dev.securemcp.mcp.caller.Caller;
import dev.securemcp.mcp.caller.CallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ToolAnnotations;
import org.springframework.stereotype.Component;

/** get_stock_level: stock of one item per warehouse. Scope inventory:read. */
@Component
public class GetStockLevelTool extends InventoryTool {

    private static final String DESCRIPTION = """
            Get the stock of one item, per warehouse. Use it to check whether an item can be \
            reserved, and where.

            For each warehouse that carries the item you get on_hand (units physically in the \
            warehouse), reserved (units already promised by earlier reservations) and available \
            (on_hand minus reserved: what reserve_stock can still take). Quantities count the \
            item's unit, which is returned too.

            Pass `warehouse` to see one warehouse only. An empty `levels` list means the item is \
            not stocked there (or anywhere, without `warehouse`); that is an answer, not an error. \
            An unknown SKU or warehouse code is an error: find SKUs with search_items.

            Example: {"sku": "TL-2001", "warehouse": "NORTH"} returns \
            {"sku": "TL-2001", "unit": "each", "levels": [{"warehouse": "NORTH", "on_hand": 25, \
            "reserved": 10, "available": 15}]}""";

    private static final String INPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "sku": {
                  "type": "string",
                  "pattern": "%s",
                  "description": "The item's SKU, e.g. \\"TL-2001\\". Find it with search_items."
                },
                "warehouse": {
                  "type": "string",
                  "pattern": "%s",
                  "description": "Optional warehouse code, e.g. \\"NORTH\\". Leave out to list every warehouse."
                }
              },
              "required": ["sku"],
              "additionalProperties": false
            }
            """.formatted(Formats.SKU_JSON, Formats.WAREHOUSE_JSON);

    private static final String OUTPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "sku": {"type": "string"},
                "unit": {"type": "string", "description": "What the quantities count, e.g. each, box, ream."},
                "levels": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "properties": {
                      "warehouse": {"type": "string"},
                      "on_hand": {"type": "integer", "minimum": 0},
                      "reserved": {"type": "integer", "minimum": 0},
                      "available": {"type": "integer", "minimum": 0}
                    },
                    "required": ["warehouse", "on_hand", "reserved", "available"],
                    "additionalProperties": false
                  }
                }
              },
              "required": ["sku", "unit", "levels"],
              "additionalProperties": false
            }
            """;

    private final ItemRepository items;
    private final WarehouseRepository warehouses;
    private final StockLevelRepository stock;

    public GetStockLevelTool(CallerResolver callers, ItemRepository items, WarehouseRepository warehouses,
            StockLevelRepository stock) {
        super(callers, tool("get_stock_level", INPUT_SCHEMA)
                .title("Get stock level")
                .description(DESCRIPTION)
                .outputSchema(McpJsonDefaults.getMapper(), OUTPUT_SCHEMA)
                .annotations(ToolAnnotations.builder()
                        .readOnlyHint(true)
                        .openWorldHint(false)
                        .build()));
        this.items = items;
        this.warehouses = warehouses;
        this.stock = stock;
    }

    @Override
    protected CallToolResult execute(Caller caller, ToolArguments arguments) {
        String sku = arguments.requiredMatching("sku", Formats.SKU, Formats.SKU_RULE);
        Optional<String> warehouse = arguments.optionalMatching("warehouse", Formats.WAREHOUSE,
                Formats.WAREHOUSE_RULE);

        Optional<Item> item = items.findBySku(sku);
        if (item.isEmpty()) {
            return ToolResults.error(unknownSku(sku));
        }
        if (warehouse.isPresent() && warehouses.findByCode(warehouse.get()).isEmpty()) {
            return ToolResults.error(unknownWarehouse(warehouse.get(), warehouses));
        }

        List<StockLevel> levels = warehouse.isPresent()
                ? stock.find(sku, warehouse.get()).stream().toList()
                : stock.findBySku(sku);
        List<Map<String, Object>> json = levels.stream()
                .map(level -> object("warehouse", level.warehouseCode(), "on_hand", level.onHand(),
                        "reserved", level.reserved(), "available", level.available()))
                .toList();
        return ToolResults.success(object("sku", sku, "unit", item.get().unit(), "levels", json));
    }

    // Both messages echo only values that already passed the format check.
    static String unknownSku(String sku) {
        return "Unknown SKU '" + sku + "'. Use search_items to find the right SKU.";
    }

    static String unknownWarehouse(String code, WarehouseRepository warehouses) {
        String valid = warehouses.findAll().stream().map(Warehouse::code).collect(Collectors.joining(", "));
        return "Unknown warehouse '" + code + "'. Valid warehouse codes: " + valid + ".";
    }
}
