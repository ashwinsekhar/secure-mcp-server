package dev.securemcp.auth.server;

import java.util.List;

/** The scopes this server issues: exactly the ones mcp-server checks (docs/adr/0007). */
public final class Scopes {

    public static final String INVENTORY_READ = "inventory:read";
    public static final String INVENTORY_WRITE = "inventory:write";
    public static final String AUDIT_READ = "audit:read";

    public static final List<String> ALL = List.of(INVENTORY_READ, INVENTORY_WRITE, AUDIT_READ);

    private Scopes() {
    }
}
