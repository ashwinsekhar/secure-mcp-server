package dev.securemcp.inventory;

import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class ItemRepository {

    private static final RowMapper<Item> MAPPER = (rs, rowNum) -> new Item(
            rs.getString("sku"), rs.getString("name"),
            rs.getString("category"), rs.getString("unit"));

    private final JdbcClient jdbc;

    public ItemRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Item> findBySku(String sku) {
        return jdbc.sql("SELECT sku, name, category, unit FROM items WHERE sku = :sku")
                .param("sku", sku)
                .query(MAPPER)
                .optional();
    }

    /**
     * Case-insensitive substring match on SKU, name or category, ordered by SKU.
     * The query text is matched literally: {@code %} and {@code _} are not wildcards.
     *
     * @throws IllegalArgumentException if {@code query} is null or blank, which would match every item
     */
    public List<Item> search(String query, int limit) {
        if (query == null || query.isBlank()) {
            throw new IllegalArgumentException("query must not be blank");
        }
        String pattern = "%" + escapeLike(query.strip()) + "%";
        return jdbc.sql("""
                        SELECT sku, name, category, unit
                        FROM items
                        WHERE sku ILIKE :pattern ESCAPE '\\'
                           OR name ILIKE :pattern ESCAPE '\\'
                           OR category ILIKE :pattern ESCAPE '\\'
                        ORDER BY sku
                        LIMIT :limit
                        """)
                .param("pattern", pattern)
                .param("limit", Limits.checkPageSize(limit))
                .query(MAPPER)
                .list();
    }

    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
