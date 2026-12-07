package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

/** The demo seed (db/demo, see docs/adr/0003) is what we claim and can safely run again. */
@RepositoryTest
class DemoSeedTest {

    @Autowired
    JdbcClient jdbc;

    @Autowired
    DataSource dataSource;

    @Test
    void hasThreeWarehousesAndFiftyItemsAllStockedSomewhere() {
        assertThat(count("SELECT count(*) FROM warehouses")).isEqualTo(3);
        assertThat(count("SELECT count(*) FROM items")).isEqualTo(50);
        assertThat(count("""
                SELECT count(*) FROM items i
                WHERE NOT EXISTS (SELECT 1 FROM stock_levels s WHERE s.item_id = i.id)
                """)).isZero();
        assertThat(count("SELECT count(*) FROM stock_levels WHERE reserved <> 0")).isZero();
    }

    @Test
    void isIdempotent() {
        long items = count("SELECT count(*) FROM items");
        long stockRows = count("SELECT count(*) FROM stock_levels");

        new ResourceDatabasePopulator(new ClassPathResource("db/demo/R__demo_seed.sql")).execute(dataSource);

        assertThat(count("SELECT count(*) FROM items")).isEqualTo(items);
        assertThat(count("SELECT count(*) FROM stock_levels")).isEqualTo(stockRows);
    }

    private long count(String sql) {
        return jdbc.sql(sql).query(Long.class).single();
    }
}
