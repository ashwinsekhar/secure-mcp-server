package dev.securemcp.inventory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * A request to reserve stock, made by {@code actor} through OAuth client {@code clientId}
 * (null until authorization exists).
 */
public record ReservationRequest(String actor, String clientId, String idempotencyKey, String sku,
        String warehouseCode, int quantity) {

    /** 8 to 128 letters, digits and hyphens: fits a UUID, and leaves no room for injection. */
    public static final Pattern IDEMPOTENCY_KEY = Pattern.compile("^[A-Za-z0-9-]{8,128}$");

    public ReservationRequest {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(sku, "sku");
        Objects.requireNonNull(warehouseCode, "warehouseCode");
        if (idempotencyKey == null || !IDEMPOTENCY_KEY.matcher(idempotencyKey).matches()) {
            throw new IllegalArgumentException("idempotencyKey must be 8-128 letters, digits or hyphens");
        }
        if (quantity < 1) {
            throw new IllegalArgumentException("quantity must be positive, was " + quantity);
        }
    }

    /**
     * SHA-256 (hex) of the parameters that define the request. A retry must produce the same
     * value; any change of SKU, warehouse or quantity must not. Each field is length-prefixed,
     * so no two different requests can encode to the same text, whatever characters they
     * contain. The "v1" prefix lets the encoding change later without matching old hashes.
     * Actor and client are deliberately not part of it: they are compared separately.
     */
    public String fingerprint() {
        String canonical = "v1|" + field(sku) + field(warehouseCode) + field(Integer.toString(quantity));
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    private static String field(String value) {
        return value.length() + ":" + value + "|";
    }
}
