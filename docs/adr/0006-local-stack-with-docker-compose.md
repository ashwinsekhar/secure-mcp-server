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

## Addendum: Origin allowlist (2026-12-08)

**Finding.** The MCP spec requires servers to validate `Origin` to stop DNS rebinding.
The SDK's default validator allows no origin at all, so every request carrying an `Origin`
got 403, including `http://localhost:8080`. Non-browser clients send no `Origin` and were
unaffected; a local browser client (an Inspector web UI, say) could not connect.

**Decision.** `securemcp.mcp.allowed-origins` lists the allowed origins, by default
`http://localhost:*` and `http://127.0.0.1:*` (any port, http only). It is passed to the
SDK's `DefaultServerTransportSecurityValidator`, which Spring AI uses when a
`ServerHttpHeaderValidator` bean exists.

- Requests without `Origin` are still allowed: that is how non-browser clients call.
- Any other origin still gets 403, including look-alikes such as
  `http://localhost.evil.example`, `https://localhost:8080` and `null`.
- Malformed entries (`*`, a path, a trailing slash) fail startup instead of silently
  matching nothing.
- `Host` is not checked. Behind the load balancer it will be the public name, and a
  browser making a rebinding attack always sends `Origin` on these POSTs.
- A deployment that serves a browser client sets its own list; production with no browser
  clients can set an empty list.

**Conformance, scenario `dns-rebinding-protection`** (`@modelcontextprotocol/conformance`
0.1.16, `--scenario dns-rebinding-protection`):

| Check | Before | After |
|---|---|---|
| DNSRebindingRejected (foreign Host/Origin refused) | pass (403) | pass (403) |
| LocalhostHostAccepted (localhost Host/Origin accepted) | fail: 403 `Invalid Origin header` | fail: 400 `Missing required header: Mcp-Method` |

The remaining failure is not about `Origin`. The scenario sends a 2025-11-25 `initialize`,
which this 2026-07-28-only server refuses (ADR 0001). The same localhost `Origin` on a
2026-07-28 request now gets 200, and a foreign one 403. `OriginValidationTest` and
`McpToolsIntegrationTest` cover both.

## Addendum: two services, one Dockerfile (2026-12-09)

The stack now runs auth-server as well (ADR 0008). The Dockerfile builds both modules in
one build stage and has two targets, `auth-server` and `mcp-server`. mcp-server is the last
target and so the default. Both share the runtime stage described above: the same base
image, non-root user and JVM flags. Compose builds each target as its own image.

- auth-server publishes `127.0.0.1:9000` and has the same actuator health check.
  mcp-server starts only once auth-server is healthy, because it needs the JWKS.
- Both run the `demo` profile in compose and never by default. In auth-server the profile
  also creates the demo users and turns off `Secure` on the session cookie, so it is
  guarded: it refuses to start unless the issuer is `http://localhost` or
  `http://127.0.0.1`. CI proves the guard and the default profile
  (`scripts/check-demo-profile-guard.sh`).
- `.env` also holds the demo passwords and the signing-key encryption key, all with
  obviously fake example values. Compose still refuses to start without them.
- The smoke tests now sign in as the demo users and run the full code flow. They still
  reserve 1 unit per run, and `scripts/inspector-e2e.sh` reserves 1 more.
