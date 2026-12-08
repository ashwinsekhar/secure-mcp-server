package dev.securemcp.inventory;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Append and read only: the table rejects UPDATE, DELETE and TRUNCATE (see V4). */
@Repository
public class AuditEventRepository {

    private static final String COLUMNS =
            "id, occurred_at, actor, client_id, action, target, outcome, details::text AS details";

    private static final RowMapper<AuditEvent> MAPPER = (rs, rowNum) -> new AuditEvent(
            rs.getLong("id"),
            rs.getObject("occurred_at", OffsetDateTime.class).toInstant(),
            rs.getString("actor"), rs.getString("client_id"), rs.getString("action"),
            rs.getString("target"), AuditOutcome.valueOf(rs.getString("outcome")),
            rs.getString("details"));

    private final JdbcClient jdbc;

    public AuditEventRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public AuditEvent append(NewAuditEvent event) {
        // jsonb_build_object(:k0, :v0, :k1, :v1, ...): keys and values travel as bind
        // parameters and Postgres does the JSON encoding, so a quote or backslash in a value
        // cannot change the document's structure.
        Map<String, Object> params = new HashMap<>();
        List<String> pairs = new ArrayList<>();
        int i = 0;
        for (Map.Entry<String, Object> detail : event.details().entrySet()) {
            pairs.add(":k" + i + ", :v" + i);
            params.put("k" + i, detail.getKey());
            params.put("v" + i, detail.getValue());
            i++;
        }
        params.put("actor", event.actor());
        params.put("clientId", event.clientId());
        params.put("action", event.action());
        params.put("target", event.target());
        params.put("outcome", event.outcome().name());
        return jdbc.sql("INSERT INTO audit_events (actor, client_id, action, target, outcome, details)"
                        + " VALUES (:actor, :clientId, :action, :target, :outcome, jsonb_build_object("
                        + String.join(", ", pairs) + "))"
                        + " RETURNING " + COLUMNS)
                .params(params)
                .query(MAPPER)
                .single();
    }

    /**
     * Newest first, using keyset pagination: pass the smallest id of the previous page as
     * {@code beforeId} (or {@code null} for the first page). Unlike OFFSET, the cost does not
     * grow with page depth and rows inserted meanwhile do not shift the pages.
     *
     * @param actor only events by this subject, or {@code null} for all
     */
    public List<AuditEvent> findPage(String actor, Long beforeId, int limit) {
        // Conditions are fixed SQL fragments chosen by which filters are present; caller input
        // only ever travels as bind parameters. Separate statements (rather than
        // "(:actor IS NULL OR actor = :actor)") let Postgres use the (actor, id) index.
        List<String> conditions = new ArrayList<>();
        Map<String, Object> params = new HashMap<>();
        if (actor != null) {
            conditions.add("actor = :actor");
            params.put("actor", actor);
        }
        if (beforeId != null) {
            conditions.add("id < :beforeId");
            params.put("beforeId", beforeId);
        }
        params.put("limit", Limits.checkPageSize(limit));
        String where = conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
        return jdbc.sql("SELECT " + COLUMNS + " FROM audit_events" + where + " ORDER BY id DESC LIMIT :limit")
                .params(params)
                .query(MAPPER)
                .list();
    }
}
