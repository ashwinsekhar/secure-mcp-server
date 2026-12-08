package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolTestSupport.error;
import static dev.securemcp.mcp.tools.ToolTestSupport.success;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.inventory.AuditOutcome;
import dev.securemcp.inventory.Item;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.inventory.NewAuditEvent;
import dev.securemcp.inventory.Reservation;
import dev.securemcp.inventory.ReservationOutcome;
import dev.securemcp.inventory.ReservationRequest;
import dev.securemcp.inventory.ReservationResult;
import dev.securemcp.inventory.ReservationService;
import dev.securemcp.inventory.StockLevel;
import dev.securemcp.inventory.StockLevelRepository;
import dev.securemcp.inventory.Warehouse;
import dev.securemcp.inventory.WarehouseRepository;
import dev.securemcp.mcp.caller.AnonymousCallerResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.QueryTimeoutException;

@ExtendWith(MockitoExtension.class)
class ReserveStockToolTest {

    private static final String KEY = "6f1c2a9e-0b7d-4c1e-9a55-2f0d8c3b7e41";
    private static final Instant AT = Instant.parse("2026-12-07T10:15:30Z");

    @Mock
    ReservationService reservations;

    @Mock
    ItemRepository items;

    @Mock
    WarehouseRepository warehouses;

    @Mock
    StockLevelRepository stock;

    @Mock
    AuditEventRepository audit;

    ReserveStockTool tool;

    @BeforeEach
    void setUp() {
        tool = new ReserveStockTool(new AnonymousCallerResolver(), reservations, items, warehouses, stock, audit);
    }

    private static Map<String, Object> threeHammers() {
        return Map.of("sku", "TL-2001", "warehouse", "NORTH", "quantity", 3, "idempotency_key", KEY);
    }

    private static Reservation reservation(ReservationResult result, int quantity) {
        return new Reservation(KEY, "TL-2001", "NORTH", quantity, result, AT);
    }

    @Test
    void reservesAsTheAnonymousCallerAndReturnsTheReservation() {
        when(reservations.reserve(any())).thenReturn(
                new ReservationOutcome.Completed(reservation(ReservationResult.RESERVED, 3), false));

        Map<String, Object> output = success(tool, tool.call(null, threeHammers()));

        assertThat(output).isEqualTo(Map.of("status", "RESERVED", "sku", "TL-2001", "warehouse", "NORTH",
                "quantity", 3, "idempotency_key", KEY, "replayed", false, "reserved_at", "2026-12-07T10:15:30Z"));
        ArgumentCaptor<ReservationRequest> request = ArgumentCaptor.forClass(ReservationRequest.class);
        verify(reservations).reserve(request.capture());
        assertThat(request.getValue())
                .isEqualTo(new ReservationRequest("anonymous", null, KEY, "TL-2001", "NORTH", 3));
        // The service audits reservations in its own transaction; the tool must not add a second event.
        verifyNoInteractions(audit);
    }

    @Test
    void replayIsReportedAsSuch() {
        when(reservations.reserve(any())).thenReturn(
                new ReservationOutcome.Completed(reservation(ReservationResult.RESERVED, 3), true));

        assertThat(success(tool, tool.call(null, threeHammers()))).containsEntry("replayed", true);
    }

    @Test
    void insufficientStockIsAToolErrorWithTheAvailableQuantity() {
        when(reservations.reserve(any())).thenReturn(
                new ReservationOutcome.Completed(reservation(ReservationResult.INSUFFICIENT_STOCK, 3), false));
        when(stock.find("TL-2001", "NORTH")).thenReturn(Optional.of(new StockLevel("TL-2001", "NORTH", 2, 0, 2, AT)));

        assertThat(error(tool.call(null, threeHammers()))).isEqualTo("Not enough stock: requested 3 of TL-2001 "
                + "at NORTH, but only 2 available. Nothing was reserved. Reserve a smaller quantity or another "
                + "warehouse, with a new idempotency key.");
    }

    @Test
    void replayedInsufficientStockExplainsThatANewKeyIsNeeded() {
        when(reservations.reserve(any())).thenReturn(
                new ReservationOutcome.Completed(reservation(ReservationResult.INSUFFICIENT_STOCK, 3), true));

        assertThat(error(tool.call(null, threeHammers())))
                .contains("first used at 2026-12-07T10:15:30Z", "original result", "use a new idempotency key");
        verify(stock, never()).find(any(), any());
    }

    @Test
    void unknownSku() {
        when(reservations.reserve(any())).thenReturn(new ReservationOutcome.NotStocked("TL-2001", "NORTH"));
        when(items.findBySku("TL-2001")).thenReturn(Optional.empty());

        assertThat(error(tool.call(null, threeHammers())))
                .isEqualTo("Unknown SKU 'TL-2001'. Use search_items to find the right SKU.");
    }

    @Test
    void unknownWarehouse() {
        when(reservations.reserve(any())).thenReturn(new ReservationOutcome.NotStocked("TL-2001", "NORTH"));
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(new Item("TL-2001", "Claw hammer", "Hand tools", "each")));
        when(warehouses.findByCode("NORTH")).thenReturn(Optional.empty());
        when(warehouses.findAll()).thenReturn(List.of(new Warehouse("SOUTH", "South Warehouse")));

        assertThat(error(tool.call(null, threeHammers())))
                .isEqualTo("Unknown warehouse 'NORTH'. Valid warehouse codes: SOUTH.");
    }

    @Test
    void notStockedInThatWarehouse() {
        when(reservations.reserve(any())).thenReturn(new ReservationOutcome.NotStocked("TL-2001", "NORTH"));
        when(items.findBySku("TL-2001")).thenReturn(Optional.of(new Item("TL-2001", "Claw hammer", "Hand tools", "each")));
        when(warehouses.findByCode("NORTH")).thenReturn(Optional.of(new Warehouse("NORTH", "North Warehouse")));

        assertThat(error(tool.call(null, threeHammers())))
                .isEqualTo("TL-2001 is not stocked in warehouse NORTH. Nothing was reserved. "
                        + "Use get_stock_level to see which warehouses carry it.");
    }

    @Test
    void keyReusedForADifferentRequestIsAToolErrorThatRevealsNothingAboutTheOriginal() {
        when(reservations.reserve(any())).thenReturn(new ReservationOutcome.IdempotencyKeyConflict(KEY));

        assertThat(error(tool.call(null, threeHammers()))).isEqualTo("Idempotency key '" + KEY
                + "' was already used for a different reservation request. Nothing was reserved. "
                + "Use a new idempotency key for a new request.");
    }

    static List<Object[]> invalidArguments() {
        return List.of(
                new Object[] {with("sku", null), "Missing required argument 'sku'."},
                new Object[] {with("sku", "hammer"), "'sku' " + Formats.SKU_RULE},
                new Object[] {with("warehouse", null), "Missing required argument 'warehouse'."},
                new Object[] {with("warehouse", "north"), "'warehouse' " + Formats.WAREHOUSE_RULE},
                new Object[] {with("quantity", null), "Missing required argument 'quantity'."},
                new Object[] {with("quantity", 0), "'quantity' must be between 1 and 10000."},
                new Object[] {with("quantity", -3), "'quantity' must be between 1 and 10000."},
                new Object[] {with("quantity", 10_001), "'quantity' must be between 1 and 10000."},
                new Object[] {with("quantity", 1.5), "'quantity' must be a whole number."},
                new Object[] {with("idempotency_key", null), "Missing required argument 'idempotency_key'."},
                new Object[] {with("idempotency_key", "short"), "'idempotency_key' " + Formats.IDEMPOTENCY_KEY_RULE},
                new Object[] {with("idempotency_key", "has spaces in it"), "'idempotency_key' " + Formats.IDEMPOTENCY_KEY_RULE},
                new Object[] {with("idempotency_key", "x".repeat(129)), "'idempotency_key' " + Formats.IDEMPOTENCY_KEY_RULE},
                new Object[] {with("note", "rush"), "Unknown argument 'note'. Allowed arguments: idempotency_key, "
                        + "quantity, sku, warehouse."});
    }

    private static Map<String, Object> with(String name, Object value) {
        Map<String, Object> arguments = new HashMap<>(threeHammers());
        if (value == null) {
            arguments.remove(name);
        }
        else {
            arguments.put(name, value);
        }
        return arguments;
    }

    @ParameterizedTest
    @MethodSource("invalidArguments")
    void invalidArgumentsAreToolErrorsAndAreAudited(Map<String, Object> arguments, String expectedMessage) {
        assertThat(error(tool.call(null, arguments))).isEqualTo(expectedMessage);

        verifyNoInteractions(reservations);
        ArgumentCaptor<NewAuditEvent> event = ArgumentCaptor.forClass(NewAuditEvent.class);
        verify(audit).append(event.capture());
        assertThat(event.getValue().actor()).isEqualTo("anonymous");
        assertThat(event.getValue().clientId()).isNull();
        assertThat(event.getValue().action()).isEqualTo("reserve_stock");
        assertThat(event.getValue().outcome()).isEqualTo(AuditOutcome.FAILED);
        assertThat(event.getValue().details())
                .containsEntry("reason", "INVALID_ARGUMENT")
                .containsEntry("message", expectedMessage);
    }

    @Test
    void unexpectedFailureIsAuditedAndSaysRetryingIsSafe() {
        when(reservations.reserve(any())).thenThrow(new QueryTimeoutException("canceling statement due to lock timeout"));

        String message = error(tool.call(null, threeHammers()));

        assertThat(message).contains("Nothing was reserved", "safe to retry with the same idempotency key")
                .doesNotContain("lock timeout");
        ArgumentCaptor<NewAuditEvent> event = ArgumentCaptor.forClass(NewAuditEvent.class);
        verify(audit).append(event.capture());
        assertThat(event.getValue().details()).containsEntry("reason", "INTERNAL_ERROR");
        // The reference in the message is the one in the audit event (and the server log).
        assertThat(message).contains((String) event.getValue().details().get("reference"));
    }

    @Test
    void aFailingAuditWriteDoesNotChangeTheAnswer() {
        when(audit.append(any())).thenThrow(new QueryTimeoutException("audit down"));

        assertThat(error(tool.call(null, with("quantity", 0)))).isEqualTo("'quantity' must be between 1 and 10000.");
    }
}
