# secure-mcp-server

A remote [MCP](https://modelcontextprotocol.io) server in Java (Spring Boot 4.2, Spring AI 2.1)
for a small warehouse inventory, built to show production-grade authorization, operations and
documentation. It speaks MCP protocol revision **2026-07-28** (stateless Streamable HTTP).

> **Status: no authentication yet.** The tools work end to end, but every caller is
> anonymous. OAuth 2.1 (resource server + authorization server) is the next milestone.
> Until then, only run it on your own machine: compose binds it to `127.0.0.1`.

## Run it locally

Prerequisites: Docker with Compose v2. For the smoke test: `curl` and `jq` on Linux/macOS,
or PowerShell on Windows. No local Java is needed.


```sh
cp .env.example .env          # fake local credentials; Windows: Copy-Item .env.example .env
docker compose up --build     # Postgres + mcp-server, with demo data
```

The server listens on `http://127.0.0.1:8080/mcp`. Health: `http://127.0.0.1:8080/actuator/health`.

Then, in another terminal, prove it works:

```sh
scripts/smoke-test.sh         # Windows: .\scripts\smoke-test.ps1
```

The smoke test starts the stack if needed, waits until it is healthy, and calls the server the
way a 2026-07-28 client does: `server/discover`, `tools/list`, each tool, and `reserve_stock`
twice with the same idempotency key (the second call must be a replay that reserves nothing).
It exits non-zero on the first wrong answer. CI runs it on every push.

Demo data is kept in a Docker volume between runs. To reset it: `docker compose down -v`.

How long it takes, measured on 2026-12-08 (Windows 11, Docker Desktop 29.10.1, Docker Compose
5.8.1) with `docker compose down -v` first, then `.\scripts\smoke-test.ps1`:

| Run | Time |
|---|---|
| Image already built; start the stack and run the smoke test | 13.6 s |
| Image rebuilt with `docker compose build --no-cache` | 37.5 s build + 13.8 s start and smoke test |

Both runs had the base images and Maven dependencies already downloaded. The very first run
also downloads those, so its time depends on your network and is not measured here.


The stack is only Postgres and mcp-server. There is no Redis yet: nothing uses it, and it
arrives with caching later.

## Tools

| Tool | What it does | Scope (once auth lands) |
|---|---|---|
| `search_items` | Find items by name, SKU or category | `inventory:read` |
| `get_stock_level` | On hand, reserved and available stock per warehouse | `inventory:read` |
| `reserve_stock` | Reserve units, idempotent per `idempotency_key` | `inventory:write` |
| `list_audit_events` | Audit trail, newest first, with a cursor | `audit:read` |

Every tool returns structured content with an output schema. Invalid arguments come back as
tool errors written for the model, never as stack traces.

## Client compatibility

The server speaks only 2026-07-28. Clients that start with the 2025 `initialize` handshake
are refused with HTTP 400 (`Missing required header: Mcp-Method`); the server does not
downgrade.

- **MCP Inspector 2.18.0** works, but not by default: it starts with the 2025 handshake.
  Set `"protocolEra": "auto"` (or `"modern"`) on the server entry:

  ```json
  { "mcpServers": { "inventory": {
      "type": "http", "url": "http://localhost:8080/mcp", "protocolEra": "auto" } } }
  ```

  ```sh
  npx @modelcontextprotocol/inspector --cli --config inventory.json --server inventory \
    --method tools/call --tool-name search_items --tool-arg query=hammer
  ```

  Checked with the CLI mode. The web UI is untested. Browser clients are allowed from
  `http://localhost:*` and `http://127.0.0.1:*` by default (`securemcp.mcp.allowed-origins`,
  see ADR 0006).
- **Conformance suite** (`@modelcontextprotocol/conformance` 0.1.16) has no 2026-07-28
  server scenarios yet; all 30 target 2025-06-18 or 2025-11-25. Result: 1 check passed,
  30 scenarios failed. 29 of them fail at their first request, the 2025 `initialize`, for
  the reason above. The 30th, `dns-rebinding-protection`, before and after the Origin
  allowlist (ADR 0006):

  | Check | Before | After |
  |---|---|---|
  | Foreign Host/Origin rejected | pass (403) | pass (403) |
  | Localhost Host/Origin accepted | fail: 403 `Invalid Origin header` | fail: 400 `Missing required header: Mcp-Method` |

  The Origin check now accepts localhost; the remaining failure is the 2025 handshake.
  Reproduce: `npx @modelcontextprotocol/conformance@0.1.16 server --url http://localhost:8080/mcp`
  (add `--scenario dns-rebinding-protection` for the one above).


## Design decisions

- [0001: Spring Boot 4.2 + Spring AI 2.1 to target MCP 2026-07-28](docs/adr/0001-spring-boot-4-for-mcp-2026-07-28.md)
- [0002: Plain SQL with JdbcClient](docs/adr/0002-plain-sql-with-jdbcclient.md)
- [0003: Demo seed as a separate repeatable migration](docs/adr/0003-demo-seed-as-separate-repeatable-migration.md)
- [0004: Idempotent stock reservation](docs/adr/0004-idempotent-stock-reservation.md)
- [0005: Programmatic tools with structured output](docs/adr/0005-programmatic-tools-with-structured-output.md)
- [0006: Container image and local stack with Docker Compose](docs/adr/0006-local-stack-with-docker-compose.md)

## Build from source

Java 21. `./mvnw verify` builds and runs all tests (Docker is needed for Testcontainers).
