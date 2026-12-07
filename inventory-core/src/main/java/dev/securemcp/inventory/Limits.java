package dev.securemcp.inventory;

/** Page-size bounds shared by the list queries, so no caller can ask for an unbounded result. */
final class Limits {

    static final int MAX_PAGE_SIZE = 100;

    private Limits() {
    }

    static int checkPageSize(int limit) {
        if (limit < 1 || limit > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("limit must be between 1 and " + MAX_PAGE_SIZE + ", was " + limit);
        }
        return limit;
    }
}
