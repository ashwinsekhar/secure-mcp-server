package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

@RepositoryTest
class AuditEventRepositoryTest {

    @Autowired
    AuditEventRepository audit;

    @Autowired
    JdbcClient jdbc;

    @Test
    void appendAssignsIdAndTimestampAndRoundTripsFields() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("quantity", 3);
        details.put("replayed", false);
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", "https://client.example/metadata.json",
                "reserve_stock", "TL-2001@NORTH", AuditOutcome.SUCCESS, details));

        assertThat(stored.id()).isPositive();
        assertThat(stored.occurredAt()).isNotNull();
        assertThat(stored.actor()).isEqualTo("user-1");
        assertThat(stored.clientId()).isEqualTo("https://client.example/metadata.json");
        assertThat(stored.action()).isEqualTo("reserve_stock");
        assertThat(stored.target()).isEqualTo("TL-2001@NORTH");
        assertThat(stored.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(stored.detailsJson()).isEqualTo("{\"quantity\": 3, \"replayed\": false}");
    }

    @Test
    void detailsDefaultToEmptyObject() {
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", null, "search_items", null,
                AuditOutcome.SUCCESS, null));
        assertThat(stored.detailsJson()).isEqualTo("{}");
    }

    @Test
    void detailValuesAreEncodedNotInjected() {
        // If the JSON were built by string concatenation, this value would add an "admin" key.
        String hostile = "x\", \"admin\": true, \"y\": \"";
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", null, "search_items", null,
                AuditOutcome.SUCCESS, Map.of("note", hostile)));

        assertThat(jdbc.sql("SELECT details->>'note' FROM audit_events WHERE id = :id")
                .param("id", stored.id()).query(String.class).single()).isEqualTo(hostile);
        assertThat(jdbc.sql("SELECT details -> 'admin' IS NOT NULL FROM audit_events WHERE id = :id")
                .param("id", stored.id()).query(Boolean.class).single()).isFalse();
    }

    @Test
    void nullDetailValuesAreLeftOut() {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("reason", "INVALID_ARGUMENT");
        details.put("idempotency_key", null);
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", null, "reserve_stock", null,
                AuditOutcome.FAILED, details));
        assertThat(stored.detailsJson()).isEqualTo("{\"reason\": \"INVALID_ARGUMENT\"}");
    }

    @Test
    void unsupportedDetailTypesAreRejected() {
        assertThatThrownBy(() -> new NewAuditEvent("user-1", null, "x", null, AuditOutcome.SUCCESS,
                Map.of("nested", List.of(1, 2))))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void pagesNewestFirstWithKeyset() {
        // Other test classes commit audit events that can never be deleted (the table is
        // append-only), so exact paging to the last page uses an actor no other test uses.
        String actor = uniqueActor("pager");
        for (int i = 1; i <= 5; i++) {
            audit.append(new NewAuditEvent(actor, null, "action-" + i, null, AuditOutcome.SUCCESS, null));
        }

        List<AuditEvent> first = audit.findPage(actor, null, 2);
        assertThat(first).extracting(AuditEvent::action).containsExactly("action-5", "action-4");

        List<AuditEvent> second = audit.findPage(actor, first.getLast().id(), 2);
        assertThat(second).extracting(AuditEvent::action).containsExactly("action-3", "action-2");

        List<AuditEvent> third = audit.findPage(actor, second.getLast().id(), 2);
        assertThat(third).extracting(AuditEvent::action).containsExactly("action-1");
    }

    @Test
    void pagesWithoutActorFilterFollowTheSameCursor() {
        // Unfiltered, older events committed by other tests may follow ours, so only our own
        // events (always the newest) are asserted.
        String actor = uniqueActor("unfiltered");
        for (int i = 1; i <= 3; i++) {
            audit.append(new NewAuditEvent(actor, null, "action-" + i, null, AuditOutcome.SUCCESS, null));
        }

        List<AuditEvent> first = audit.findPage(null, null, 2);
        assertThat(first).extracting(AuditEvent::action).containsExactly("action-3", "action-2");

        List<AuditEvent> second = audit.findPage(null, first.getLast().id(), 1);
        assertThat(second).extracting(AuditEvent::action).containsExactly("action-1");
    }

    @Test
    void filtersByActor() {
        String alice = uniqueActor("alice");
        String bob = uniqueActor("bob");
        audit.append(new NewAuditEvent(alice, null, "search_items", null, AuditOutcome.SUCCESS, null));
        audit.append(new NewAuditEvent(bob, null, "reserve_stock", null, AuditOutcome.DENIED, null));
        audit.append(new NewAuditEvent(alice, null, "get_stock_level", null, AuditOutcome.SUCCESS, null));

        assertThat(audit.findPage(alice, null, 10)).extracting(AuditEvent::action)
                .containsExactly("get_stock_level", "search_items");
        assertThat(audit.findPage(bob, null, 10)).extracting(AuditEvent::outcome)
                .containsExactly(AuditOutcome.DENIED);
    }

    private static String uniqueActor(String name) {
        return name + "-" + UUID.randomUUID();
    }
}
