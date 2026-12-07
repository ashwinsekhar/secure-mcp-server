package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

@RepositoryTest
class WarehouseRepositoryTest {

    @Autowired
    WarehouseRepository warehouses;

    @Test
    void findAllIsOrderedByCode() {
        assertThat(warehouses.findAll()).containsExactly(
                new Warehouse("CENTRAL", "Central Warehouse"),
                new Warehouse("NORTH", "North Warehouse"),
                new Warehouse("SOUTH", "South Warehouse"));
    }

    @Test
    void findByCode() {
        assertThat(warehouses.findByCode("NORTH")).contains(new Warehouse("NORTH", "North Warehouse"));
        assertThat(warehouses.findByCode("north")).isEmpty();
        assertThat(warehouses.findByCode("NOWHERE")).isEmpty();
    }
}
