# 3. Demo seed data as a repeatable migration in a separate location

Date: 2026-12-07
Status: Accepted

## Context

The project needs about 50 invented items in three warehouses for demos, load tests and
repository tests. Putting them in a versioned migration (`V5__seed.sql`) next to the schema
would load demo data into every environment that runs migrations, including production, and
removing it later would take another migration.

## Decision

- Schema migrations live in `classpath:db/migration` and are versioned (`V1`..`V4`).
- Demo data lives in `classpath:db/demo/R__demo_seed.sql`, a repeatable migration that
  only runs when that location is added to `spring.flyway.locations`.
- The script is idempotent (`ON CONFLICT DO NOTHING`), as repeatable migrations must be:
  Flyway re-runs it whenever its checksum changes.

## Consequences

- Production leaves `db/demo` out and gets the schema only. Local runs, CI and load tests
  opt in through configuration.
- Editing the seed adds missing rows but does not change existing ones; stock that has moved
  since seeding is kept. To change existing demo rows, reset the database.
- `DemoSeedTest.isIdempotent` re-runs the script and checks nothing changes.
