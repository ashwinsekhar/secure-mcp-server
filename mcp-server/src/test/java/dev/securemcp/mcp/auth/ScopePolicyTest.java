package dev.securemcp.mcp.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

class ScopePolicyTest {

    private static McpCall tool(String name) {
        return new McpCall("tools/call", name);
    }

    @Test
    void eachToolNeedsItsScope() {
        assertThat(ScopePolicy.requiredScopes(tool("search_items"))).containsExactly("inventory:read");
        assertThat(ScopePolicy.requiredScopes(tool("get_stock_level"))).containsExactly("inventory:read");
        assertThat(ScopePolicy.requiredScopes(tool("reserve_stock"))).containsExactly("inventory:write");
        assertThat(ScopePolicy.requiredScopes(tool("list_audit_events"))).containsExactly("audit:read");
    }

    @Test
    void discoveryNeedsNoScope() {
        assertThat(ScopePolicy.requiredScopes(new McpCall("server/discover", null))).isEmpty();
        assertThat(ScopePolicy.requiredScopes(new McpCall("tools/list", null))).isEmpty();
        assertThat(ScopePolicy.requiredScopes(null)).isEmpty();
    }

    @Test
    void a401AsksForTheToolsScopeOrTheBasicSet() {
        assertThat(ScopePolicy.challengeScopes(tool("reserve_stock"))).containsExactly("inventory:write");
        assertThat(ScopePolicy.challengeScopes(tool("list_audit_events"))).containsExactly("audit:read");
        assertThat(ScopePolicy.challengeScopes(tool("search_items"))).containsExactly("inventory:read");
        assertThat(ScopePolicy.challengeScopes(tool("no_such_tool"))).containsExactly("inventory:read");
        assertThat(ScopePolicy.challengeScopes(new McpCall("tools/list", null))).containsExactly("inventory:read");
        assertThat(ScopePolicy.challengeScopes(null)).containsExactly("inventory:read");
    }

    @Test
    void writeImpliesReadButNothingImpliesAudit() {
        assertThat(ScopePolicy.effectiveScopes(List.of("inventory:write")))
                .containsExactlyInAnyOrder("inventory:write", "inventory:read");
        assertThat(ScopePolicy.effectiveScopes(List.of("audit:read"))).containsExactly("audit:read");
        assertThat(ScopePolicy.isSatisfied(Set.of("inventory:read"), List.of("inventory:write"))).isTrue();
        assertThat(ScopePolicy.isSatisfied(Set.of("inventory:write"), List.of("inventory:read"))).isFalse();
        assertThat(ScopePolicy.isSatisfied(Set.of("inventory:read"), List.of("audit:read"))).isFalse();
        assertThat(ScopePolicy.isSatisfied(Set.of("audit:read"), List.of("inventory:write"))).isFalse();
    }

    @Test
    void impliedScopesAreNotTransitivelyInventedFromUnknownScopes() {
        assertThat(ScopePolicy.effectiveScopes(List.of("inventory:*", "admin"))).containsExactly("inventory:*", "admin");
    }

    @Test
    void basicScopesAreReadOnlyAndExcludeOfflineAccess() {
        assertThat(ScopePolicy.BASIC_SCOPES).containsExactly("inventory:read");
    }

    @Test
    void aToolWithoutAScopeStopsStartup() {
        assertThatCode(() -> ScopePolicy.requireEveryToolMapped(ScopePolicy.TOOL_SCOPES.keySet()))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> ScopePolicy.requireEveryToolMapped(List.of("search_items", "delete_everything")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("[delete_everything]");
    }
}
