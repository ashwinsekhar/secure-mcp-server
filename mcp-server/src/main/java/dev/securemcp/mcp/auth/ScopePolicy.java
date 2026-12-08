package dev.securemcp.mcp.auth;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The one place that says which scope each MCP operation needs and which scopes imply others
 * (docs/adr/0007). Everything else (the authorization check, the 401/403 challenges, the
 * protected resource metadata) asks this class.
 */
public final class ScopePolicy {

    public static final String INVENTORY_READ = "inventory:read";
    public static final String INVENTORY_WRITE = "inventory:write";
    public static final String AUDIT_READ = "audit:read";

    /**
     * Scope each tool needs. Startup fails if a registered tool is missing here
     * ({@link #requireEveryToolMapped}), so a new tool cannot ship without a scope.
     */
    static final Map<String, Set<String>> TOOL_SCOPES = Map.of(
            "search_items", Set.of(INVENTORY_READ),
            "get_stock_level", Set.of(INVENTORY_READ),
            "reserve_stock", Set.of(INVENTORY_WRITE),
            "list_audit_events", Set.of(AUDIT_READ));

    /**
     * Scopes a granted scope also confers. Reserving stock means looking at it first, so
     * inventory:write implies inventory:read. audit:read implies nothing: the audit log is a
     * separate, more sensitive permission, not a superset of inventory access.
     */
    static final Map<String, Set<String>> IMPLIES = Map.of(
            INVENTORY_WRITE, Set.of(INVENTORY_READ));

    /**
     * Advertised in protected resource metadata and in 401 challenges: the minimal set for
     * basic use. Clients ask for more when a 403 tells them to (step-up), so a user is not
     * asked up front for write or audit access they may never use. offline_access is an
     * authorization server concern and is not listed.
     */
    public static final List<String> BASIC_SCOPES = List.of(INVENTORY_READ);

    private ScopePolicy() {
    }

    /**
     * Scopes the call needs; empty when any valid token will do (discovery, tools/list, and a
     * call to a tool that does not exist, which the MCP server answers with an error).
     */
    public static Set<String> requiredScopes(McpCall call) {
        if (call == null || !call.isToolCall()) {
            return Set.of();
        }
        return TOOL_SCOPES.getOrDefault(call.toolName(), Set.of());
    }

    /**
     * The scope a 401 challenge asks for: what this call needs if it is a call to a known tool
     * (so a client asking for reserve_stock gets a token with inventory:write the first time),
     * otherwise the basic set (discovery, tools/list, unknown tools, anything else).
     */
    public static Set<String> challengeScopes(McpCall call) {
        Set<String> required = requiredScopes(call);
        return required.isEmpty() ? Set.copyOf(BASIC_SCOPES) : required;
    }

    /** The granted scopes plus everything they imply. */
    public static Set<String> effectiveScopes(Collection<String> granted) {
        Set<String> effective = new LinkedHashSet<>(granted);
        for (String scope : granted) {
            effective.addAll(IMPLIES.getOrDefault(scope, Set.of()));
        }
        return effective;
    }

    public static boolean isSatisfied(Set<String> required, Collection<String> granted) {
        return effectiveScopes(granted).containsAll(required);
    }

    /** Fails startup if a registered tool has no scope: it would be callable with any valid token. */
    public static void requireEveryToolMapped(Collection<String> registeredTools) {
        List<String> unmapped = registeredTools.stream().filter(name -> !TOOL_SCOPES.containsKey(name)).toList();
        if (!unmapped.isEmpty()) {
            throw new IllegalStateException("Tools without a required scope in ScopePolicy.TOOL_SCOPES: " + unmapped);
        }
    }
}
