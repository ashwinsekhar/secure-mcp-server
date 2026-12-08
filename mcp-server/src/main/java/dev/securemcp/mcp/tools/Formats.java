package dev.securemcp.mcp.tools;

import java.util.regex.Pattern;

import dev.securemcp.inventory.ReservationRequest;

/**
 * Input formats shared by the tools. They match the database CHECK constraints, so a value
 * that passes here is never rejected by the database for its format.
 */
final class Formats {

    static final Pattern SKU = Pattern.compile("^[A-Z]{2,4}-[0-9]{4,6}$");
    static final String SKU_JSON = "^[A-Z]{2,4}-[0-9]{4,6}$";
    static final String SKU_RULE = "must look like TL-2001: 2-4 uppercase letters, a hyphen and 4-6 digits.";

    static final Pattern WAREHOUSE = Pattern.compile("^[A-Z][A-Z0-9-]{1,19}$");
    static final String WAREHOUSE_JSON = "^[A-Z][A-Z0-9-]{1,19}$";
    static final String WAREHOUSE_RULE = "must be a warehouse code such as NORTH: an uppercase letter followed by "
            + "1-19 uppercase letters, digits or hyphens.";

    static final Pattern IDEMPOTENCY_KEY = ReservationRequest.IDEMPOTENCY_KEY;
    static final String IDEMPOTENCY_KEY_JSON = "^[A-Za-z0-9-]{8,128}$";
    static final String IDEMPOTENCY_KEY_RULE = "must be 8-128 characters, using only letters, digits and hyphens "
            + "(a UUID works).";

    private Formats() {
    }
}
