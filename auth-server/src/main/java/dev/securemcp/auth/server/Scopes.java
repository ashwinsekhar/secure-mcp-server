package dev.securemcp.auth.server;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import dev.securemcp.auth.users.Role;

/**
 * The scopes this server issues (exactly the ones mcp-server checks, docs/adr/0007), what
 * the consent page says about each, and who may grant them (docs/adr/0008).
 */
public final class Scopes {

    public static final String INVENTORY_READ = "inventory:read";
    public static final String INVENTORY_WRITE = "inventory:write";
    public static final String AUDIT_READ = "audit:read";

    public static final List<String> ALL = List.of(INVENTORY_READ, INVENTORY_WRITE, AUDIT_READ);

    private static final Map<String, String> DESCRIPTIONS = new LinkedHashMap<>();

    static {
        DESCRIPTIONS.put(INVENTORY_READ, "Search items and see stock levels");
        DESCRIPTIONS.put(INVENTORY_WRITE, "Reserve stock");
        DESCRIPTIONS.put(AUDIT_READ, "Read the audit log, including other users' actions");
    }

    private Scopes() {
    }

    /**
     * What a user with this role may grant. Anyone may grant the inventory scopes; only an
     * auditor or an admin may grant audit:read. Anything else a client asks for is dropped.
     */
    public static Set<String> grantableBy(Role role) {
        return switch (role) {
            case USER -> Set.of(INVENTORY_READ, INVENTORY_WRITE);
            case AUDITOR, ADMIN -> Set.of(INVENTORY_READ, INVENTORY_WRITE, AUDIT_READ);
        };
    }

    /** The plain-language description shown on the consent page. */
    public static String describe(String scope) {
        return DESCRIPTIONS.getOrDefault(scope, scope);
    }
}
