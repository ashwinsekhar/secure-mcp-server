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
        assertThat(warehouses.findAll()).extracting(Warehouse::code)
                .containsExactly("CENTRAL", "NORTH", "SOUTH");
    }

    @Test
    void findByCode() {
        assertThat(warehouses.findByCode("NORTH")).hasValueSatisfying(
                w -> assertThat(w.name()).isEqualTo("North Warehouse"));
        assertThat(warehouses.findByCode("north")).isEmpty();
        assertThat(warehouses.findByCode("NOWHERE")).isEmpty();
    }
}
