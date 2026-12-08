package dev.securemcp.inventory;

import java.time.OffsetDateTime;
import java.util.Optional;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** Package-private: callers go through {@link ReservationService}, which owns the transaction. */
@Repository
class ReservationRepository {

    /** A stored row, including the fields used to decide replay versus conflict. */
    record Stored(Reservation reservation, String actor, String requestHash) {
    }

    private static final String COLUMNS =
            "idempotency_key, sku, warehouse_code, quantity, result, created_at, actor, request_hash";

    private static final RowMapper<Stored> MAPPER = (rs, rowNum) -> new Stored(
            new Reservation(rs.getString("idempotency_key"), rs.getString("sku"), rs.getString("warehouse_code"),
                    rs.getInt("quantity"), ReservationResult.valueOf(rs.getString("result")),
                    rs.getObject("created_at", OffsetDateTime.class).toInstant()),
            rs.getString("actor"), rs.getString("request_hash"));

    private final JdbcClient jdbc;

    ReservationRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** The row for this key of this user of this client, the scope of the unique constraint. */
    Optional<Stored> find(String clientId, String actor, String idempotencyKey) {
        // "client_id = NULL" is never true in SQL, and "IS NOT DISTINCT FROM" cannot use the
        // unique index, so the NULL case gets its own fixed statement.
        String clientCondition = clientId == null ? "client_id IS NULL" : "client_id = :clientId";
        return jdbc.sql("SELECT " + COLUMNS + " FROM reservations WHERE " + clientCondition
                        + " AND actor = :actor AND idempotency_key = :key")
                .param("clientId", clientId)
                .param("actor", actor)
                .param("key", idempotencyKey)
                .query(MAPPER)
                .optional();
    }

    /**
     * Records the request under its key, unless a row for the key exists. If another
     * transaction holds an uncommitted row for the same key, Postgres makes this statement
     * wait for that transaction to finish, then either inserts (it rolled back) or does
     * nothing (it committed).
     *
     * @return the new row, or empty if the key was already taken
     */
    Optional<Reservation> insertIfAbsent(ReservationRequest request, String requestHash, ReservationResult result) {
        return jdbc.sql("""
                        INSERT INTO reservations
                            (client_id, idempotency_key, actor, sku, warehouse_code, quantity, request_hash, result)
                        VALUES (:clientId, :key, :actor, :sku, :code, :quantity, :hash, :result)
                        ON CONFLICT ON CONSTRAINT reservations_client_actor_key_unique DO NOTHING
                        RETURNING\s""" + COLUMNS)
                .param("clientId", request.clientId())
                .param("key", request.idempotencyKey())
                .param("actor", request.actor())
                .param("sku", request.sku())
                .param("code", request.warehouseCode())
                .param("quantity", request.quantity())
                .param("hash", requestHash)
                .param("result", result.name())
                .query(MAPPER)
                .optional()
                .map(Stored::reservation);
    }
}
