package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolResults.object;

import java.util.Map;

import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.inventory.AuditOutcome;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.inventory.NewAuditEvent;
import dev.securemcp.inventory.Reservation;
import dev.securemcp.inventory.ReservationOutcome;
import dev.securemcp.inventory.ReservationRequest;
import dev.securemcp.inventory.ReservationResult;
import dev.securemcp.inventory.ReservationService;
import dev.securemcp.inventory.StockLevelRepository;
import dev.securemcp.inventory.WarehouseRepository;
import dev.securemcp.mcp.caller.Caller;
import dev.securemcp.mcp.caller.CallerResolver;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.ToolAnnotations;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * reserve_stock: idempotent stock reservation. Scope inventory:write.
 *
 * <p>Every call that reaches this tool writes one audit event: the reservation service
 * writes it in the same transaction as the reservation, and this class writes it for calls
 * that never get that far (invalid arguments, unexpected errors).
 */
@Component
public class ReserveStockTool extends InventoryTool {

    static final int MAX_QUANTITY = 10_000;

    private static final Logger log = LoggerFactory.getLogger(ReserveStockTool.class);

    private static final String DESCRIPTION = """
            Reserve units of one item in one warehouse, so they are held for an order. A \
            reservation lowers `available` by `quantity`; `on_hand` does not change until the \
            goods ship. Check availability first with get_stock_level.

            `quantity` counts the item's unit (see search_items): 1 to 10000 per call. The \
            reservation succeeds in full or not at all.

            `idempotency_key` makes retries safe. Generate a new unique key (a UUID is ideal) for \
            every new reservation. If a call times out or fails and you are not sure whether it \
            worked, repeat it with the SAME key and the same arguments: you get the original \
            result back with "replayed": true, and nothing is reserved twice. Never reuse a key \
            for a different request: that is refused. A key whose request failed for lack of \
            stock keeps returning that failure; to try again later, use a new key.

            Errors you can fix: unknown SKU or warehouse, item not stocked in that warehouse, \
            not enough available stock, idempotency key reused for a different request, and \
            invalid arguments. Each error message says what to do.

            Example: {"sku": "TL-2001", "warehouse": "NORTH", "quantity": 3, \
            "idempotency_key": "6f1c2a9e-0b7d-4c1e-9a55-2f0d8c3b7e41"} returns \
            {"status": "RESERVED", "sku": "TL-2001", "warehouse": "NORTH", "quantity": 3, \
            "idempotency_key": "6f1c2a9e-0b7d-4c1e-9a55-2f0d8c3b7e41", "replayed": false, \
            "reserved_at": "2026-12-07T10:15:30Z"}""";

    private static final String INPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "sku": {
                  "type": "string",
                  "pattern": "%s",
                  "description": "The item's SKU, e.g. \\"TL-2001\\"."
                },
                "warehouse": {
                  "type": "string",
                  "pattern": "%s",
                  "description": "Warehouse code, e.g. \\"NORTH\\"."
                },
                "quantity": {
                  "type": "integer",
                  "minimum": 1,
                  "maximum": %d,
                  "description": "Units to reserve, counted in the item's unit."
                },
                "idempotency_key": {
                  "type": "string",
                  "pattern": "%s",
                  "description": "New unique key per reservation (e.g. a UUID); reuse it only to retry the same request."
                }
              },
              "required": ["sku", "warehouse", "quantity", "idempotency_key"],
              "additionalProperties": false
            }
            """.formatted(Formats.SKU_JSON, Formats.WAREHOUSE_JSON, MAX_QUANTITY, Formats.IDEMPOTENCY_KEY_JSON);

    private static final String OUTPUT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "status": {"type": "string", "const": "RESERVED"},
                "sku": {"type": "string"},
                "warehouse": {"type": "string"},
                "quantity": {"type": "integer", "minimum": 1},
                "idempotency_key": {"type": "string"},
                "replayed": {
                  "type": "boolean",
                  "description": "True if this key was used before for the same request: this is the original result and nothing new was reserved."
                },
                "reserved_at": {"type": "string", "format": "date-time", "description": "When the reservation was made (UTC)."}
              },
              "required": ["status", "sku", "warehouse", "quantity", "idempotency_key", "replayed", "reserved_at"],
              "additionalProperties": false
            }
            """;

    private final ReservationService reservations;
    private final ItemRepository items;
    private final WarehouseRepository warehouses;
    private final StockLevelRepository stock;
    private final AuditEventRepository audit;

    public ReserveStockTool(CallerResolver callers, ReservationService reservations, ItemRepository items,
            WarehouseRepository warehouses, StockLevelRepository stock, AuditEventRepository audit) {
        super(callers, tool("reserve_stock", INPUT_SCHEMA)
                .title("Reserve stock")
                .description(DESCRIPTION)
                .outputSchema(McpJsonDefaults.getMapper(), OUTPUT_SCHEMA)
                .annotations(ToolAnnotations.builder()
                        .readOnlyHint(false)
                        // Additive: it holds stock, it does not delete or overwrite anything.
                        .destructiveHint(false)
                        // Repeating a call with the same arguments, key included, has no further effect.
                        .idempotentHint(true)
                        .openWorldHint(false)
                        .build()));
        this.reservations = reservations;
        this.items = items;
        this.warehouses = warehouses;
        this.stock = stock;
        this.audit = audit;
    }

    @Override
    protected CallToolResult execute(Caller caller, ToolArguments arguments) {
        String sku = arguments.requiredMatching("sku", Formats.SKU, Formats.SKU_RULE);
        String warehouse = arguments.requiredMatching("warehouse", Formats.WAREHOUSE, Formats.WAREHOUSE_RULE);
        int quantity = arguments.requiredInt("quantity", 1, MAX_QUANTITY);
        String key = arguments.requiredMatching("idempotency_key", Formats.IDEMPOTENCY_KEY,
                Formats.IDEMPOTENCY_KEY_RULE);

        ReservationOutcome outcome = reservations.reserve(
                new ReservationRequest(caller.actor(), caller.clientId(), key, sku, warehouse, quantity));

        return switch (outcome) {
            case ReservationOutcome.Completed completed
                    when completed.reservation().result() == ReservationResult.RESERVED ->
                    ToolResults.success(toJson(completed.reservation(), completed.replayed()));
            case ReservationOutcome.Completed completed -> ToolResults.error(
                    insufficientStock(completed.reservation(), completed.replayed()));
            case ReservationOutcome.NotStocked notStocked -> ToolResults.error(notStocked(notStocked));
            case ReservationOutcome.IdempotencyKeyConflict conflict -> ToolResults.error("Idempotency key '"
                    + conflict.idempotencyKey() + "' was already used for a different reservation request. "
                    + "Nothing was reserved. Use a new idempotency key for a new request.");
        };
    }

    private static Map<String, Object> toJson(Reservation reservation, boolean replayed) {
        return object("status", "RESERVED", "sku", reservation.sku(), "warehouse", reservation.warehouseCode(),
                "quantity", reservation.quantity(), "idempotency_key", reservation.idempotencyKey(),
                "replayed", replayed, "reserved_at", reservation.createdAt().toString());
    }

    private String insufficientStock(Reservation reservation, boolean replayed) {
        if (replayed) {
            return "This idempotency key was first used at " + reservation.createdAt() + " for the same request, "
                    + "which failed for lack of stock; this is that original result. Nothing was reserved. "
                    + "Repeating this key always returns this failure: to try again, check get_stock_level "
                    + "and use a new idempotency key.";
        }
        int available = stock.find(reservation.sku(), reservation.warehouseCode()).map(level -> level.available())
                .orElse(0);
        return "Not enough stock: requested " + reservation.quantity() + " of " + reservation.sku() + " at "
                + reservation.warehouseCode() + ", but only " + available + " available. Nothing was reserved. "
                + "Reserve a smaller quantity or another warehouse, with a new idempotency key.";
    }

    private String notStocked(ReservationOutcome.NotStocked notStocked) {
        if (items.findBySku(notStocked.sku()).isEmpty()) {
            return GetStockLevelTool.unknownSku(notStocked.sku());
        }
        if (warehouses.findByCode(notStocked.warehouseCode()).isEmpty()) {
            return GetStockLevelTool.unknownWarehouse(notStocked.warehouseCode(), warehouses);
        }
        return notStocked.sku() + " is not stocked in warehouse " + notStocked.warehouseCode()
                + ". Nothing was reserved. Use get_stock_level to see which warehouses carry it.";
    }

    @Override
    protected void onInvalidArguments(Caller caller, ToolArgumentException e) {
        appendAudit(caller, object("reason", "INVALID_ARGUMENT", "message", e.getMessage()));
    }

    @Override
    protected void onUnexpectedError(Caller caller, String reference) {
        appendAudit(caller, object("reason", "INTERNAL_ERROR", "reference", reference));
    }

    @Override
    protected String unexpectedErrorMessage(String reference) {
        // The reservation transaction rolled back, so the retry advice is accurate.
        return "The reservation failed because of a server error, not because of your request (reference "
                + reference + "). Nothing was reserved. It is safe to retry with the same idempotency key.";
    }

    // Outside any transaction: the reservation (if any) already rolled back. If the audit
    // write fails too, the server log still has the event.
    private void appendAudit(Caller caller, Map<String, Object> details) {
        try {
            audit.append(new NewAuditEvent(caller.actor(), caller.clientId(), name(), null, AuditOutcome.FAILED,
                    details));
        }
        catch (RuntimeException auditFailure) {
            log.error("Could not write audit event for failed {} call by {}: {}", name(), caller.actor(), details,
                    auditFailure);
        }
    }
}
