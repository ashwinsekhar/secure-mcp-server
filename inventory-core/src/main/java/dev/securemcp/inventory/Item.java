package dev.securemcp.inventory;

/** A stock-keeping unit, identified by its {@code sku}. The database's surrogate key stays internal. */
public record Item(String sku, String name, String category, String unit) {
}
