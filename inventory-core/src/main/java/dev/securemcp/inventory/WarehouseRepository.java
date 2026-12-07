package dev.securemcp.inventory;

import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class WarehouseRepository {

    private static final RowMapper<Warehouse> MAPPER = (rs, rowNum) -> new Warehouse(
            rs.getLong("id"), rs.getString("code"), rs.getString("name"));

    private final JdbcClient jdbc;

    public WarehouseRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public List<Warehouse> findAll() {
        return jdbc.sql("SELECT id, code, name FROM warehouses ORDER BY code")
                .query(MAPPER)
                .list();
    }

    public Optional<Warehouse> findByCode(String code) {
        return jdbc.sql("SELECT id, code, name FROM warehouses WHERE code = :code")
                .param("code", code)
                .query(MAPPER)
                .optional();
    }
}
