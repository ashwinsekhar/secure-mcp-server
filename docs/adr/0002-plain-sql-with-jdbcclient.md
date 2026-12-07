# 2. Plain SQL with JdbcClient instead of JPA

Date: 2026-12-07
Status: Accepted

## Context

inventory-core needs four tables and a handful of queries. The one query that matters for
correctness is stock reservation, which must not oversell under concurrent MCP calls.
Options: Spring Data JPA (Hibernate), Spring Data JDBC, or Spring's `JdbcClient` with
hand-written SQL.

## Decision

Use `JdbcClient` with explicit SQL and explicit row mappers. Flyway owns the schema.

- Reservation is one conditional `UPDATE ... WHERE on_hand - reserved >= :quantity`. Postgres
  locks the row and re-checks the condition, so concurrent callers cannot both succeed on the
  same units. No read-modify-write in Java, no optimistic-lock retries, no `@Version`.
  A `CHECK (reserved <= on_hand)` backs this up if any other code path gets it wrong.
- Every statement that reaches the database is visible in the source, which matters for a
  security-focused project: reviewers can see that caller input only travels as bind
  parameters and that LIKE wildcards are escaped.
- No entity lifecycle, lazy loading or dirty checking to explain or debug.

## Consequences

- Row mapping is manual (a few lines per type). Acceptable at this size.
- Postgres-specific SQL (`ILIKE`, `jsonb`, generated columns) ties us to Postgres. Tests run
  against real Postgres via Testcontainers, never H2, so this is checked on every build.
- If the domain grows to many aggregates with relationships, revisit Spring Data JDBC.
