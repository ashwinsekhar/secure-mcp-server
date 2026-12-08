package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolResults.object;

import java.util.List;
import java.util.Map;

import dev.securemcp.inventory.Item;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.mcp.caller.Caller;
import dev.securemcp.mcp.caller.CallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ToolAnnotations;
import org.springframework.stereotype.Component;

/** search_items: find items by SKU, name or category. Scope inventory:read. */
@Component
public class SearchItemsTool extends InventoryTool {

    static final int MAX_QUERY_LENGTH = 100;
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_LIMIT = 100;

    private static final String DESCRIPTION = """
            Search the inventory catalogue by SKU, item name or category. Use it first when you \
            do not know an item's SKU: the other inventory tools need the SKU.

            Matching is case-insensitive and finds the query anywhere in the SKU, name or category \
            ("tape" finds "Tape measure 5 m" and "Packing tape 48 mm, clear"). The query is matched \
            literally: % and _ are not wildcards. A blank query is rejected.

            Returns at most `limit` items (default 20, maximum 100), ordered by SKU. If you get \
            exactly `limit` items there may be more: use a more specific query. An empty list means \
            nothing matched and is not an error.

            Each item has a sku (e.g. "TL-2001"), name, category and unit. The unit is what stock \
            quantities count: for a unit of "box", a quantity of 3 means 3 boxes.

            Example: {"query": "hammer"} returns \
            {"items": [{"sku": "TL-2001", "name": "Claw hammer 450 g", "category": "Hand tools", \
            "unit": "each"}], "count": 1}""";

    // The JSON regex \\S ("contains a non-space character") needs \\\\S inside a Java text block.
    private static final String INPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "query": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": %d,
                  "pattern": "\\\\S",
                  "description": "Text to find in the SKU, name or category, e.g. \\"hammer\\" or \\"TL-20\\"."
                },
                "limit": {
                  "type": "integer",
                  "minimum": 1,
                  "maximum": %d,
                  "default": %d,
                  "description": "Maximum number of items to return."
                }
              },
              "required": ["query"],
              "additionalProperties": false
            }
            """.formatted(MAX_QUERY_LENGTH, MAX_LIMIT, DEFAULT_LIMIT);

    private static final String OUTPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "items": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "properties": {
                      "sku": {"type": "string"},
                      "name": {"type": "string"},
                      "category": {"type": "string"},
                      "unit": {"type": "string", "description": "What quantities of this item count, e.g. each, box, ream."}
                    },
                    "required": ["sku", "name", "category", "unit"],
                    "additionalProperties": false
                  }
                },
                "count": {"type": "integer", "description": "Number of items returned."}
              },
              "required": ["items", "count"],
              "additionalProperties": false
            }
            """;

    private final ItemRepository items;

    public SearchItemsTool(CallerResolver callers, ItemRepository items) {
        super(callers, tool("search_items", INPUT_SCHEMA)
                .title("Search items")
                .description(DESCRIPTION)
                .outputSchema(McpJsonDefaults.getMapper(), OUTPUT_SCHEMA)
                .annotations(ToolAnnotations.builder()
                        .readOnlyHint(true)
                        .openWorldHint(false)
                        .build()));
        this.items = items;
    }

    @Override
    protected CallToolResult execute(Caller caller, ToolArguments arguments) {
        String query = arguments.requiredString("query");
        if (query.isBlank()) {
            throw new ToolArgumentException("'query' must not be blank. Pass part of a SKU, name or category.");
        }
        if (query.length() > MAX_QUERY_LENGTH) {
            throw new ToolArgumentException("'query' must be at most " + MAX_QUERY_LENGTH + " characters.");
        }
        int limit = arguments.optionalInt("limit", DEFAULT_LIMIT, 1, MAX_LIMIT);

        List<Map<String, Object>> found = items.search(query, limit).stream()
                .map(SearchItemsTool::toJson)
                .toList();
        return ToolResults.success(object("items", found, "count", found.size()));
    }

    private static Map<String, Object> toJson(Item item) {
        return object("sku", item.sku(), "name", item.name(), "category", item.category(), "unit", item.unit());
    }
}
