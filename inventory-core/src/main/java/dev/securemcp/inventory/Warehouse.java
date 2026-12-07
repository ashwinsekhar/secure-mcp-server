package dev.securemcp.inventory;

/** A stock location. Callers refer to it by {@code code}; {@code id} is internal. */
public record Warehouse(long id, String code, String name) {
}
