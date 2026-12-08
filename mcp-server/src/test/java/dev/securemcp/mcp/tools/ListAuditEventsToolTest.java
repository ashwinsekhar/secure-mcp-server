package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolTestSupport.error;
import static dev.securemcp.mcp.tools.ToolTestSupport.success;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import dev.securemcp.inventory.AuditEvent;
import dev.securemcp.inventory.AuditEventRepository;
import dev.securemcp.inventory.AuditOutcome;
import dev.securemcp.mcp.caller.AnonymousCallerResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class ListAuditEventsToolTest {

    private static final Instant AT = Instant.parse("2026-12-07T10:15:30Z");

    @Mock
    AuditEventRepository audit;

    ListAuditEventsTool tool;

    @BeforeEach
    void setUp() {
        tool = new ListAuditEventsTool(new AnonymousCallerResolver(), audit);
    }

    private static AuditEvent event(long id, String clientId, String target) {
        return new AuditEvent(id, AT, "anonymous", clientId, "reserve_stock", target, AuditOutcome.SUCCESS,
                "{\"quantity\": 3, \"replayed\": false}");
    }

    @Test
    void fullPageReturnsACursorToTheNextPage() {
        when(audit.findPage(null, null, 2)).thenReturn(List.of(event(42, null, "TL-2001@NORTH"), event(41, null, null)));

        Map<String, Object> output = success(tool, tool.call(null, Map.of("limit", 2)));

        assertThat(output).containsEntry("next_before_id", 41L);
        assertThat((List<?>) output.get("events")).hasSize(2);
    }

    @Test
    void shortPageIsTheLast() {
        when(audit.findPage(null, null, 20)).thenReturn(List.of(event(1, null, null)));

        assertThat(success(tool, tool.call(null, Map.of()))).containsEntry("next_before_id", null);
    }

    @Test
    void eventsExposeDetailsAsAnObjectAndNoIds() {
        when(audit.findPage(null, null, 20)).thenReturn(List.of(event(7, "https://client.example/cimd.json", "TL-2001@NORTH")));

        @SuppressWarnings("unchecked")
        Map<String, Object> first = ((List<Map<String, Object>>) success(tool, tool.call(null, Map.of()))
                .get("events")).getFirst();

        assertThat(first).containsOnlyKeys("occurred_at", "actor", "client_id", "action", "target", "outcome", "details");
        assertThat(first).containsEntry("occurred_at", "2026-12-07T10:15:30Z")
                .containsEntry("client_id", "https://client.example/cimd.json")
                .containsEntry("details", Map.of("quantity", 3, "replayed", false));
    }

    @Test
    void passesActorAndCursor() {
        when(audit.findPage("alice", 41L, 5)).thenReturn(List.of());

        Map<String, Object> output = success(tool, tool.call(null, Map.of("actor", "alice", "before_id", 41, "limit", 5)));

        verify(audit).findPage("alice", 41L, 5);
        assertThat(output).containsEntry("events", List.of()).containsEntry("next_before_id", null);
    }

    @Test
    void rejectsInvalidCursor() {
        assertThat(error(tool.call(null, Map.of("before_id", 0))))
                .isEqualTo("'before_id' must be between 1 and " + Long.MAX_VALUE + ".");
        assertThat(error(tool.call(null, Map.of("before_id", "41")))).isEqualTo("'before_id' must be a whole number.");
        verifyNoInteractions(audit);
    }

    @Test
    void rejectsLimitOutOfRange() {
        assertThat(error(tool.call(null, Map.of("limit", 101)))).isEqualTo("'limit' must be between 1 and 100.");
    }

    @Test
    void rejectsEmptyOrOverlongActor() {
        assertThat(error(tool.call(null, Map.of("actor", "")))).isEqualTo("'actor' must be 1 to 255 characters.");
        assertThat(error(tool.call(null, Map.of("actor", "a".repeat(256))))).isEqualTo("'actor' must be 1 to 255 characters.");
    }
}
