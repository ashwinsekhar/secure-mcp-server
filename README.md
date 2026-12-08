# secure-mcp-server

A remote [MCP](https://modelcontextprotocol.io) server in Java (Spring Boot 4.2, Spring AI 2.1)
for a small warehouse inventory, built to show production-grade authorization, operations and
documentation. It speaks MCP protocol revision **2026-07-28** (stateless Streamable HTTP).

> **Status: OAuth 2.1 resource server, no authorization server yet.** Every request to `/mcp`
> needs a valid Bearer token with the right scope ([ADR 0007](docs/adr/0007-oauth-resource-server.md)).
> The authorization server that issues them is the next step. Until then, the local stack gets
> its tokens from a **dev-only issuer that signs a token for anyone who asks**. It runs only in
> Docker Compose, bound to `127.0.0.1`, and CI checks that it never ends up in the server image.

## Run it locally

Prerequisites: Docker with Compose v2. For the smoke test: `curl` and `jq` on Linux/macOS,
or PowerShell on Windows. No local Java is needed.


```sh
cp .env.example .env          # fake local credentials; Windows: Copy-Item .env.example .env
docker compose up --build     # Postgres, mcp-server with demo data, and the dev token issuer
```

The server listens on `http://127.0.0.1:8080/mcp`. Health: `http://127.0.0.1:8080/actuator/health`.
Without a token, `/mcp` answers 401 and points to its metadata at
`http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp`.

To call it yourself, get a token from the dev issuer (any `sub`, any scopes; it expires in 5 minutes):

```sh
curl -s -X POST http://127.0.0.1:9000/token -d sub=alice -d 'scope=inventory:read'
# {"access_token":"eyJ...","token_type":"Bearer","expires_in":300,"scope":"inventory:read"}
```

and send it as `Authorization: Bearer <access_token>`.

Then, in another terminal, prove it works:

```sh
scripts/smoke-test.sh         # Windows: .\scripts\smoke-test.ps1
```

The smoke test starts the stack if needed and waits until it is healthy. It then checks the
authorization rules:
- the protected resource metadata;
- 401 with no token or an invalid one;
- 403 `insufficient_scope` for a read-only token calling `reserve_stock`, and for a write token
  reading the audit log;
- 400 when `Mcp-Name` names a read tool but the body calls `reserve_stock`;
- that tokens carry the configured `iss` and `aud` however the issuer was reached.

Then it calls the server the way a 2026-07-28 client does: `server/discover`, `tools/list`,
each tool, and `reserve_stock` twice with the same idempotency key (the second call must be a
replay that reserves nothing). Finally it checks that the audit log records the token's user and
client, and the refused call as `DENIED`. It exits non-zero on the first wrong answer. CI runs it
on every push.

Demo data is kept in a Docker volume between runs. To reset it: `docker compose down -v`.

How long it takes, measured on 2026-12-08 (Windows 11, Docker Desktop 29.10.1, Docker Compose
5.8.1) with `docker compose down -v` first, then `.\scripts\smoke-test.ps1`:

| Run | Time |
|---|---|
| Image already built; start the stack and run the smoke test | 14.7 s (same in 3 runs) |
| Image rebuilt with `docker compose build --no-cache` | 56.3 s build + 14.8 s start and smoke test |

Both runs had the base images and Maven dependencies already downloaded. The very first run
also downloads those, so its time depends on your network and is not measured here.


The stack is Postgres, mcp-server and the dev token issuer. There is no Redis yet: nothing
uses it, and it arrives with caching later.

## Tools and scopes

| Tool | What it does | Scope |
|---|---|---|
| `search_items` | Find items by name, SKU or category | `inventory:read` |
| `get_stock_level` | On hand, reserved and available stock per warehouse | `inventory:read` |
| `reserve_stock` | Reserve units, idempotent per `idempotency_key` | `inventory:write` |
| `list_audit_events` | Audit trail, newest first, with a cursor | `audit:read` |

`inventory:write` implies `inventory:read`. `audit:read` is separate in both directions.
`server/discover` and `tools/list` need a valid token but no scope. The scope is decided from
the JSON-RPC body, not the `Mcp-Name` header, and a header that disagrees with the body is
rejected (ADR 0007). A tool call refused for a missing scope (403) is recorded in the audit
log as `DENIED`; refusals without a valid token are logged and counted, never stored.

Every tool returns structured content with an output schema. Invalid arguments come back as
tool errors written for the model, never as stack traces.

## Client compatibility

The server speaks only 2026-07-28 and requires a Bearer token on every `/mcp` request. A
request without a token gets 401 before anything else is looked at. With a token, clients that
start with the 2025 `initialize` handshake are refused with HTTP 400 (`Missing required
header: Mcp-Method`); the server does not downgrade.

- **MCP Inspector 2.18.0** works, but not by default: it starts with the 2025 handshake.
  Set `"protocolEra": "auto"` (or `"modern"`) on the server entry, and pass a token from
  the dev issuer:

  ```json
  { "mcpServers": { "inventory": {
      "type": "http", "url": "http://localhost:8080/mcp", "protocolEra": "auto" } } }
  ```

  ```sh
  TOKEN=$(curl -s -X POST http://127.0.0.1:9000/token -d sub=alice -d scope=inventory:read | jq -r .access_token)
  npx @modelcontextprotocol/inspector@2.18.0 --cli --config inventory.json --server inventory \
    --header "Authorization: Bearer $TOKEN" \
    --method tools/call --tool-name search_items --tool-arg query=hammer
  ```

  Checked with the CLI mode on 2026-12-08:
  - `search_items` returned its result;
  - `reserve_stock` with that read-only token was reported as `Insufficient scope: required
    "inventory:write"`, so Inspector reads the 403 challenge;
  - without a token, Inspector reads the 401 and starts its own OAuth flow. That cannot finish
    until the authorization server exists: the metadata names `http://dev-issuer:9000`, which
    only resolves inside the compose network (ADR 0007).

  The web UI is untested. Browser clients are allowed from `http://localhost:*` and
  `http://127.0.0.1:*` by default (`securemcp.mcp.allowed-origins`, see ADR 0006).
- **Conformance suite** (`@modelcontextprotocol/conformance` 0.1.16) has no 2026-07-28
  server scenarios yet; all 30 target 2025-06-18 or 2025-11-25, and none sends a token.
  Result: 1 check passed, 30 scenarios failed, the same totals as before authorization.
  29 scenarios fail at their first request, a token-less 2025 `initialize`, which now gets
  401 (before authorization it got the 400 above). The 30th, `dns-rebinding-protection`,
  across the three versions of the server:

  | Check | Before the Origin allowlist | With the allowlist (ADR 0006) | With authorization (ADR 0007) |
  |---|---|---|---|
  | Foreign Host/Origin rejected | pass (403) | pass (403) | pass (403) |
  | Localhost Host/Origin accepted | fail: 403 `Invalid Origin header` | fail: 400 `Missing required header: Mcp-Method` | fail: 401 (no token) |

  The Origin check still runs before authorization and still accepts localhost. The remaining
  failure is that the scenario sends neither a token nor a 2026-07-28 request.
  Reproduce: `npx @modelcontextprotocol/conformance@0.1.16 server --url http://localhost:8080/mcp`
  (add `--scenario dns-rebinding-protection` for the one above).


## Design decisions

- [0001: Spring Boot 4.2 + Spring AI 2.1 to target MCP 2026-07-28](docs/adr/0001-spring-boot-4-for-mcp-2026-07-28.md)
- [0002: Plain SQL with JdbcClient](docs/adr/0002-plain-sql-with-jdbcclient.md)
- [0003: Demo seed as a separate repeatable migration](docs/adr/0003-demo-seed-as-separate-repeatable-migration.md)
- [0004: Idempotent stock reservation](docs/adr/0004-idempotent-stock-reservation.md)
- [0005: Programmatic tools with structured output](docs/adr/0005-programmatic-tools-with-structured-output.md)
- [0006: Container image and local stack with Docker Compose](docs/adr/0006-local-stack-with-docker-compose.md)
- [0007: mcp-server as an OAuth 2.1 resource server](docs/adr/0007-oauth-resource-server.md)

## Build from source

Java 21. `./mvnw verify` builds and runs all tests (Docker is needed for Testcontainers).
