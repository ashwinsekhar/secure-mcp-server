package dev.securemcp.mcp.tools;

import static dev.securemcp.mcp.tools.ToolTestSupport.error;
import static dev.securemcp.mcp.tools.ToolTestSupport.success;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;

import dev.securemcp.inventory.Item;
import dev.securemcp.inventory.ItemRepository;
import dev.securemcp.mcp.caller.AnonymousCallerResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataAccessResourceFailureException;

@ExtendWith(MockitoExtension.class)
class SearchItemsToolTest {

    @Mock
    ItemRepository items;

    SearchItemsTool tool;

    @BeforeEach
    void setUp() {
        tool = new SearchItemsTool(new AnonymousCallerResolver(), items);
    }

    @Test
    void returnsMatchingItemsWithSkuNameCategoryAndUnit() {
        when(items.search("hammer", 20)).thenReturn(List.of(new Item("TL-2001", "Claw hammer 450 g", "Hand tools", "each")));

        Map<String, Object> output = success(tool, tool.call(null, Map.of("query", "hammer")));

        assertThat(output).containsEntry("count", 1);
        assertThat(output.get("items")).isEqualTo(List.of(
                Map.of("sku", "TL-2001", "name", "Claw hammer 450 g", "category", "Hand tools", "unit", "each")));
    }

    @Test
    void noMatchesIsAnEmptyListNotAnError() {
        when(items.search("zzz", 20)).thenReturn(List.of());

        assertThat(success(tool, tool.call(null, Map.of("query", "zzz")))).containsEntry("count", 0);
    }

    @Test
    void passesTheRequestedLimit() {
        when(items.search("pen", 5)).thenReturn(List.of());
        tool.call(null, Map.of("query", "pen", "limit", 5));
        verify(items).search("pen", 5);
    }

    @Test
    void rejectsBlankQuery() {
        assertThat(error(tool.call(null, Map.of("query", "   ")))).contains("'query' must not be blank");
        verifyNoInteractions(items);
    }

    @Test
    void rejectsMissingQuery() {
        assertThat(error(tool.call(null, Map.of()))).isEqualTo("Missing required argument 'query'.");
    }

    @Test
    void rejectsOverlongQuery() {
        assertThat(error(tool.call(null, Map.of("query", "x".repeat(101)))))
                .isEqualTo("'query' must be at most 100 characters.");
    }

    @Test
    void rejectsLimitOutOfRange() {
        assertThat(error(tool.call(null, Map.of("query", "pen", "limit", 0)))).isEqualTo("'limit' must be between 1 and 100.");
        assertThat(error(tool.call(null, Map.of("query", "pen", "limit", 101)))).isEqualTo("'limit' must be between 1 and 100.");
    }

    @Test
    void rejectsUnknownArgument() {
        assertThat(error(tool.call(null, Map.of("query", "pen", "category", "Office"))))
                .startsWith("Unknown argument 'category'.");
    }

    @Test
    void unexpectedFailureIsAGenericErrorThatLeaksNothing() {
        when(items.search(anyString(), anyInt())).thenThrow(
                new DataAccessResourceFailureException("Connection to db.internal:5432 refused; SELECT sku FROM items"));

        String message = error(tool.call(null, Map.of("query", "pen")));

        assertThat(message).contains("server error", "reference ").doesNotContain("db.internal", "SELECT", "items");
    }
}
