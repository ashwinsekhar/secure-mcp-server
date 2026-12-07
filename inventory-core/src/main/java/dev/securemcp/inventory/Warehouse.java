package dev.securemcp.inventory;

/** A stock location, identified by its {@code code}. The database's surrogate key stays internal. */
public record Warehouse(String code, String name) {
}
