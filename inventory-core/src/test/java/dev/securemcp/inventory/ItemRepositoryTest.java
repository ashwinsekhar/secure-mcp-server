package dev.securemcp.inventory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

@RepositoryTest
class ItemRepositoryTest {

    @Autowired
    ItemRepository items;

    @Test
    void findBySku() {
        assertThat(items.findBySku("TL-2001")).hasValueSatisfying(item -> {
            assertThat(item.name()).isEqualTo("Claw hammer 450 g");
            assertThat(item.category()).isEqualTo("Hand tools");
            assertThat(item.unit()).isEqualTo("each");
        });
        assertThat(items.findBySku("TL-9999")).isEmpty();
    }

    @Test
    void searchMatchesNameCaseInsensitively() {
        assertThat(items.search("BALLPOINT", 10)).extracting(Item::sku)
                .containsExactly("OF-4001", "OF-4002");
    }

    @Test
    void searchMatchesCategoryAndSku() {
        assertThat(items.search("safety", 100)).hasSize(5);
        assertThat(items.search("pkg-600", 100)).hasSize(5);
    }

    @Test
    void searchRespectsLimitAndOrdersBySku() {
        assertThat(items.search("fst", 3)).extracting(Item::sku)
                .containsExactly("FST-1001", "FST-1002", "FST-1003");
    }

    @Test
    void searchTreatsLikeWildcardsLiterally() {
        // Unescaped, "%" and "_" would match every item.
        assertThat(items.search("%", 100)).isEmpty();
        assertThat(items.search("_", 100)).isEmpty();
        assertThat(items.search("\\", 100)).isEmpty();
    }

    @Test
    void searchRejectsBlankQuery() {
        // A blank query would become the pattern "%%" and return every item.
        assertThatThrownBy(() -> items.search("", 10)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> items.search("   ", 10)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> items.search(null, 10)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void searchRejectsUnboundedOrNonPositiveLimit() {
        assertThatThrownBy(() -> items.search("pen", 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> items.search("pen", 101)).isInstanceOf(IllegalArgumentException.class);
    }
}
