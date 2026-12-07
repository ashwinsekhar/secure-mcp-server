package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

@RepositoryTest
class StockLevelRepositoryTest {

    @Autowired
    StockLevelRepository stock;

    @Test
    void findBySkuListsOnlyWarehousesThatCarryTheItem() {
        // FST-1007 is seeded in NORTH (75) and SOUTH (45), not CENTRAL.
        assertThat(stock.findBySku("FST-1007"))
                .extracting(StockLevel::warehouseCode, StockLevel::onHand, StockLevel::available)
                .containsExactly(
                        tuple("NORTH", 75, 75),
                        tuple("SOUTH", 45, 45));
    }

    @Test
    void findBySkuOfUnknownItemIsEmpty() {
        assertThat(stock.findBySku("FST-9999")).isEmpty();
    }

    @Test
    void tryReserveReducesAvailableButNotOnHand() {
        assertThat(stock.tryReserve("TL-2001", "NORTH", 10)).isTrue();

        assertThat(stock.find("TL-2001", "NORTH")).hasValueSatisfying(level -> {
            assertThat(level.onHand()).isEqualTo(25);
            assertThat(level.reserved()).isEqualTo(10);
            assertThat(level.available()).isEqualTo(15);
        });
    }

    @Test
    void tryReserveCanTakeExactlyAllAvailableStock() {
        assertThat(stock.tryReserve("TL-2001", "NORTH", 25)).isTrue();
        assertThat(stock.find("TL-2001", "NORTH")).hasValueSatisfying(
                level -> assertThat(level.available()).isZero());
    }

    @Test
    void tryReserveFailsWithoutChangeWhenNotEnoughAvailable() {
        assertThat(stock.tryReserve("TL-2001", "NORTH", 26)).isFalse();
        assertThat(stock.find("TL-2001", "NORTH")).hasValueSatisfying(
                level -> assertThat(level.reserved()).isZero());
    }

    @Test
    void tryReserveFailsForZeroStockItem() {
        // TL-2008 is seeded with 0 on hand in NORTH.
        assertThat(stock.tryReserve("TL-2008", "NORTH", 1)).isFalse();
    }

    @Test
    void tryReserveFailsWhereItemIsNotStockedOrUnknown() {
        assertThat(stock.tryReserve("FST-1007", "CENTRAL", 1)).isFalse();
        assertThat(stock.tryReserve("FST-9999", "NORTH", 1)).isFalse();
        assertThat(stock.tryReserve("FST-1001", "NOWHERE", 1)).isFalse();
    }

    @Test
    void tryReserveRejectsNonPositiveQuantity() {
        // A negative reservation would otherwise release stock someone else holds.
        assertThatThrownBy(() -> stock.tryReserve("TL-2001", "NORTH", 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> stock.tryReserve("TL-2001", "NORTH", -5))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
