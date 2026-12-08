package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolTestSupport.error;
import static dev.securemcp.mcp.tools.ToolTestSupport.success;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import dev.securemcp.inventory.Item;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.inventory.StockLevel;
import dev.securemcp.inventory.StockLevelRepository;
import dev.securemcp.inventory.Warehouse;
import dev.securemcp.inventory.WarehouseRepository;
import dev.securemcp.mcp.caller.AnonymousCallerResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class GetStockLevelToolTest {

    private static final Item HAMMER = new Item("TL-2001", "Claw hammer 450 g", "Hand tools", "each");
    private static final Instant NOW = Instant.parse("2026-12-07T10:00:00Z");

    @Mock
    ItemRepository items;

    @Mock
    WarehouseRepository warehouses;

    @Mock
    StockLevelRepository stock;

    GetStockLevelTool tool;

    @BeforeEach
    void setUp() {
        tool = new GetStockLevelTool(new AnonymousCallerResolver(), items, warehouses, stock);
    }

    @Test
    void listsEveryWarehouseThatCarriesTheItem() {
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(HAMMER));
        when(stock.findBySku("TL-2001")).thenReturn(List.of(
                new StockLevel("TL-2001", "NORTH", 25, 10, 15, NOW),
                new StockLevel("TL-2001", "SOUTH", 18, 0, 18, NOW)));

        Map<String, Object> output = success(tool, tool.call(null, Map.of("sku", "TL-2001")));

        assertThat(output).containsEntry("sku", "TL-2001").containsEntry("unit", "each");
        assertThat(output.get("levels")).isEqualTo(List.of(
                Map.of("warehouse", "NORTH", "on_hand", 25, "reserved", 10, "available", 15),
                Map.of("warehouse", "SOUTH", "on_hand", 18, "reserved", 0, "available", 18)));
    }

    @Test
    void filtersToOneWarehouse() {
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(HAMMER));
        when(warehouses.findByCode("NORTH")).thenReturn(Optional.of(new Warehouse("NORTH", "North Warehouse")));
        when(stock.find("TL-2001", "NORTH")).thenReturn(Optional.of(new StockLevel("TL-2001", "NORTH", 25, 0, 25, NOW)));

        Map<String, Object> output = success(tool, tool.call(null, Map.of("sku", "TL-2001", "warehouse", "NORTH")));

        assertThat((List<?>) output.get("levels")).hasSize(1);
    }

    @Test
    void notStockedInThatWarehouseIsAnEmptyListNotAnError() {
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(HAMMER));
        when(warehouses.findByCode("CENTRAL")).thenReturn(Optional.of(new Warehouse("CENTRAL", "Central Warehouse")));
        when(stock.find("TL-2001", "CENTRAL")).thenReturn(Optional.empty());

        Map<String, Object> output = success(tool, tool.call(null, Map.of("sku", "TL-2001", "warehouse", "CENTRAL")));

        assertThat((List<?>) output.get("levels")).isEmpty();
    }

    @Test
    void unknownSkuPointsToSearchItems() {
        when(items.findBySku("TL-9999")).thenReturn(Optional.empty());

        assertThat(error(tool.call(null, Map.of("sku", "TL-9999"))))
                .isEqualTo("Unknown SKU 'TL-9999'. Use search_items to find the right SKU.");
    }

    @Test
    void unknownWarehouseListsTheValidCodes() {
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(HAMMER));
        when(warehouses.findByCode("EAST")).thenReturn(Optional.empty());
        when(warehouses.findAll()).thenReturn(List.of(new Warehouse("CENTRAL", "Central Warehouse"),
                new Warehouse("NORTH", "North Warehouse"), new Warehouse("SOUTH", "South Warehouse")));

        assertThat(error(tool.call(null, Map.of("sku", "TL-2001", "warehouse", "EAST"))))
                .isEqualTo("Unknown warehouse 'EAST'. Valid warehouse codes: CENTRAL, NORTH, SOUTH.");
    }

    @Test
    void rejectsMalformedSku() {
        assertThat(error(tool.call(null, Map.of("sku", "tl-2001")))).isEqualTo("'sku' " + Formats.SKU_RULE);
        verifyNoInteractions(items, warehouses, stock);
    }

    @Test
    void rejectsMalformedWarehouse() {
        assertThat(error(tool.call(null, Map.of("sku", "TL-2001", "warehouse", "north"))))
                .isEqualTo("'warehouse' " + Formats.WAREHOUSE_RULE);
    }

    @Test
    void rejectsMissingSku() {
        assertThat(error(tool.call(null, Map.of("warehouse", "NORTH")))).isEqualTo("Missing required argument 'sku'.");
    }
}
