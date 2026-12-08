# 6. Container image and local stack with Docker Compose

Date: 2026-12-08
Status: Accepted

## Context

Anyone evaluating the project should be able to run it with one command and check that it
works without reading the code. The same image will later run on ECS Fargate, so the local
image should already behave like a production one: non-root, sized by its container, with
a health check that means something.

## Decision

**Image** (`Dockerfile`, mcp-server only):

- Multi-stage. The build stage runs the Maven wrapper on `eclipse-temurin:21-jdk-noble`; the
  runtime stage is `eclipse-temurin:21-jre-alpine`, a JRE with no compiler or build tools.
- Base images are pinned by digest, as the CI actions are pinned by SHA: a tag can be moved.
  Updating means changing the digest in a reviewed commit.
- `unzip` is installed in the build stage because the wrapper verifies the SHA-256 of the
  Maven zip and, without `unzip`, downloads a tar.gz that fails that check.
- Tests do not run in the image build: they need Docker (Testcontainers) and already run in
  CI's `verify` job. The image build compiles and packages only.
- Spring Boot's layered jar, copied as four layers (dependencies, loader, snapshot
  dependencies, application), so a code change rebuilds and pushes only the last one.
- Runs as uid 10001, not root. Heap is `-XX:MaxRAMPercentage=75` of the container limit,
  no fixed `-Xmx`, and `-XX:+ExitOnOutOfMemoryError` so a broken JVM is restarted.

**Health:** `spring-boot-starter-actuator`, with only `/actuator/health` exposed and no
details. It reports DOWN when Postgres is unreachable, which a TCP or `/mcp` probe would
not. The compose health check calls it with BusyBox `wget`, so no curl in the image.

**Compose** (`docker-compose.yml`): Postgres 17 (the image the tests use) with a named
volume and `pg_isready` health check; mcp-server starts only once Postgres is healthy.

- The demo seed is turned on by the `demo` Spring profile (`application-demo.yml`), which
  compose sets. Without the profile only the schema is applied (ADR 0003).
- Ports are bound to `127.0.0.1`. The server has no authentication yet, and the MCP spec
  asks local servers to bind to localhost. Postgres publishes no port at all.
- Credentials come from `.env` (gitignored); `.env.example` holds obviously fake values.
  Compose refuses to start without them instead of falling back to defaults.
- No Redis: nothing uses it yet. It arrives with caching.

**Proof:** `scripts/smoke-test.sh` (and `.ps1` for Windows) starts the stack, waits for
health, and calls every tool over HTTP with the 2026-07-28 headers, including an idempotent
retry. A CI job builds the image and runs it on every push.

## Consequences

- `docker compose up` exercises the same image that will be deployed, not a dev variant.
- Base image security fixes do not arrive by themselves; the digests need regular updates
  (a job for Dependabot or Renovate later).
- The smoke test keeps state between local runs (it reserves 1 unit per run).
  `docker compose down -v` resets to the demo data.
- The MCP SDK refuses any request with an `Origin` header unless that origin is allowed,
  and none is configured. Non-browser clients send no Origin and are unaffected; a browser
  client calling the server directly gets 403 until an allow-list is configured.
