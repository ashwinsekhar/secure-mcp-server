package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;

@RepositoryTest
class AuditEventRepositoryTest {

    @Autowired
    AuditEventRepository audit;

    @Test
    void appendAssignsIdAndTimestampAndRoundTripsFields() {
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", "https://client.example/metadata.json",
                "reserve_stock", "TL-2001@NORTH", AuditOutcome.SUCCESS, "{\"quantity\": 3}"));

        assertThat(stored.id()).isPositive();
        assertThat(stored.occurredAt()).isNotNull();
        assertThat(stored.actor()).isEqualTo("user-1");
        assertThat(stored.clientId()).isEqualTo("https://client.example/metadata.json");
        assertThat(stored.action()).isEqualTo("reserve_stock");
        assertThat(stored.target()).isEqualTo("TL-2001@NORTH");
        assertThat(stored.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(stored.detailsJson()).isEqualTo("{\"quantity\": 3}");
    }

    @Test
    void detailsDefaultToEmptyObject() {
        AuditEvent stored = audit.append(new NewAuditEvent("user-1", null, "search_items", null,
                AuditOutcome.SUCCESS, null));
        assertThat(stored.detailsJson()).isEqualTo("{}");
    }

    @Test
    void detailsMustBeAJsonObject() {
        assertThatThrownBy(() -> audit.append(new NewAuditEvent("user-1", null, "search_items", null,
                AuditOutcome.SUCCESS, "[1, 2]")))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void pagesNewestFirstWithKeyset() {
        for (int i = 1; i <= 5; i++) {
            audit.append(new NewAuditEvent("user-1", null, "action-" + i, null, AuditOutcome.SUCCESS, null));
        }

        List<AuditEvent> first = audit.findPage(null, null, 2);
        assertThat(first).extracting(AuditEvent::action).containsExactly("action-5", "action-4");

        List<AuditEvent> second = audit.findPage(null, first.getLast().id(), 2);
        assertThat(second).extracting(AuditEvent::action).containsExactly("action-3", "action-2");

        List<AuditEvent> third = audit.findPage(null, second.getLast().id(), 2);
        assertThat(third).extracting(AuditEvent::action).containsExactly("action-1");
    }

    @Test
    void filtersByActor() {
        audit.append(new NewAuditEvent("alice", null, "search_items", null, AuditOutcome.SUCCESS, null));
        audit.append(new NewAuditEvent("bob", null, "reserve_stock", null, AuditOutcome.DENIED, null));
        audit.append(new NewAuditEvent("alice", null, "get_stock_level", null, AuditOutcome.SUCCESS, null));

        assertThat(audit.findPage("alice", null, 10)).extracting(AuditEvent::action)
                .containsExactly("get_stock_level", "search_items");
        assertThat(audit.findPage("bob", null, 10)).extracting(AuditEvent::outcome)
                .containsExactly(AuditOutcome.DENIED);
    }
}
