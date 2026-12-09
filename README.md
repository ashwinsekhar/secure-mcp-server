# secure-mcp-server

A remote [MCP](https://modelcontextprotocol.io) server in Java (Spring Boot 4.2, Spring AI 2.1)
for a small warehouse inventory, built to show production-grade authorization, operations and
documentation. It speaks MCP protocol revision **2026-07-28** (stateless Streamable HTTP).

Built with Claude Code as a pair programmer; every change reviewed and committed by me.

It is two services:

- **mcp-server**, an OAuth 2.1 resource server. Every request to `/mcp` needs a Bearer token
  issued for this server, with the scope the call needs ([ADR 0007](docs/adr/0007-oauth-resource-server.md)).
- **auth-server**, the authorization server that issues those tokens, built on Spring
  Authorization Server ([ADR 0008](docs/adr/0008-authorization-server.md)). It provides
  sign-in, consent, PKCE, resource indicators, client ID metadata documents, dynamic
  registration, rotating refresh tokens and revocation.

An unmodified MCP Inspector connects with nothing but the server URL, then registers, signs
in and steps up to more scopes by itself (see [Client compatibility](#client-compatibility)).

> **Status:** runs locally and in CI. The AWS deployment (Terraform, ALB, WAF), Redis, load
> tests and dashboards are not built yet. What that leaves open is listed under
> [Not done, and why](#not-done-and-why).

## Run it locally

Prerequisites: Docker with Compose v2. For the smoke test: `curl`, `jq` and `openssl` on
Linux/macOS, or PowerShell on Windows. For the Inspector check: Node.js. No local Java is
needed.

```sh
cp .env.example .env          # fake local credentials; Windows: Copy-Item .env.example .env
docker compose up --build     # Postgres, auth-server and mcp-server with demo data
```

| Service | URL |
|---|---|
| MCP endpoint | `http://localhost:8080/mcp` |
| Protected resource metadata | `http://localhost:8080/.well-known/oauth-protected-resource/mcp` |
| Authorization server (issuer) | `http://localhost:9000` |
| Your account and the clients you allowed | `http://localhost:9000/account` |

Both ports are bound to `127.0.0.1`. The stack runs the `demo` profile, which creates two
users with the passwords from `.env`:

| User | Role | May grant |
|---|---|---|
| `demo-clerk` | user | `inventory:read`, `inventory:write` |
| `demo-auditor` | auditor | all three scopes, including `audit:read` |

The demo profile refuses to start unless the issuer is `http://localhost` or
`http://127.0.0.1`, and no image turns it on by default. CI checks both
(`scripts/check-demo-profile-guard.sh`).

### Smoke test

```sh
scripts/smoke-test.sh         # Windows: .\scripts\smoke-test.ps1
```

It starts the stack if needed and waits until it is healthy. Then it plays a browser and a
client with curl, with no shortcuts into the server:

- **Sign-in and the code flow:** the metadata of both servers, sign-in with the form and its
  CSRF token, a wrong password refused, then consent and the code flow with PKCE and the
  resource indicator.
- **The access token:** `at+jwt`, RS256 with a `kid`, `iss` and `aud` as configured,
  `sub` a user id, 10 minutes.
- **Refusals:** the clerk asking for `audit:read` gets only `inventory:read`; a token for
  another resource gets `invalid_target` with `iss`.
- **At mcp-server:** 401 without a token or with an invalid one. 403 `insufficient_scope`
  for a read token calling `reserve_stock`, and for a write token reading the audit log. 400
  when `Mcp-Name` disagrees with the body.
- **Tools, as a 2026-07-28 client:** `server/discover`, `tools/list`, each tool, and
  `reserve_stock` twice with one idempotency key (the second call is a replay). The audit
  log records the token's user and client, and the refused call as `DENIED`.
- **Refresh tokens:** they rotate; a spent one ends its whole family; revocation works,
  and an unknown token gets 200.

27 checks in all (2026-12-09). It exits non-zero on the first wrong answer, and CI runs it on every push.

Demo data is kept in a Docker volume between runs. To reset it: `docker compose down -v`.

How long it takes, measured on 2026-12-09 (Windows 11, Docker 29.10.1, Docker Compose
5.8.1) with `docker compose down -v` first, then `.\scripts\smoke-test.ps1`:

| Run | Time |
|---|---|
| Images already built; start the stack and run the smoke test | 21.0 to 21.5 s (3 runs) |
| Images rebuilt with `docker compose build --no-cache` | 53.4 s build, then 21.6 s start and smoke test |

The base images and Maven dependencies were already downloaded. The very first run also
downloads those, so its time depends on your network and is not measured here.

## How a client gets in

1. The client calls `/mcp` without a token and gets `401` with
   `WWW-Authenticate: Bearer resource_metadata="…", scope="inventory:read"`.
2. It reads the protected resource metadata (RFC 9728), then the authorization server
   metadata (RFC 8414).
3. It becomes a client in one of three ways:
   - it is pre-registered;
   - its `client_id` is an https URL to a Client ID Metadata Document, which auth-server
     fetches under strict SSRF limits;
   - it registers dynamically (RFC 7591), as a public client only.
4. The user signs in and consents. The consent page names the client and lists each scope.
   A user's role decides which scopes they may grant.
5. The client exchanges the code with its PKCE verifier and the `resource` (RFC 8707), and
   checks `iss` on the redirect (RFC 9207). The access token's `aud` is mcp-server's URI.
6. If a call needs more scope, mcp-server answers `403 insufficient_scope` with every scope
   the call needs. The client asks again for the wider scope, and consent asks only for
   what is new.

The details and their reasons are in [ADR 0008](docs/adr/0008-authorization-server.md),
and the threats they address are in the [threat model](docs/threat-model.md).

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

The server speaks only 2026-07-28. With a token, clients that start with the 2025
`initialize` handshake get HTTP 400 (`Missing required header: Mcp-Method`); the server does
not downgrade.

### MCP Inspector 2.18.0: the whole login, end to end

```sh
scripts/inspector-e2e.sh      # needs the stack running, and Node.js
```

This runs the unmodified Inspector CLI (pinned, fetched with npx) against the stack. Inspector
starts with no token and does everything else itself. The script only plays the person at
the browser: it signs in as `demo-clerk` and ticks what the consent page offers. Result on
2026-12-09, 10.9 s with the stack already running:

```
ok   401 -> metadata -> DCR -> sign-in -> consent (inventory:read) -> code with PKCE and resource -> search_items returned items
ok   the stored token is reused: get_stock_level returned stock levels without a new login
ok   step-up: 403 insufficient_scope -> new login for 'inventory:read inventory:write' -> consent asked only for inventory:write -> RESERVED
ok   a clerk asking for audit:read is offered nothing, gets a token without it ("scope":"inventory:write inventory:read"), and the tool stays refused
```

Inspector needs this server entry. `protocolEra` makes it speak 2026-07-28. The two `oauth`
settings make it step up on a 403, where by default it refreshes the token, which cannot
widen it, and then gives up:

```json
{ "mcpServers": { "inventory": {
    "type": "http", "url": "http://localhost:8080/mcp", "protocolEra": "modern",
    "oauth": { "onInsufficientScope": "reauthorize", "scopeOnRefresh": true } } } }
```

Inspector also asks `Proceed with step-up authorization? [y/N]` before stepping up. Only
the CLI is checked. The web UI is untested; browser clients are allowed from
`http://localhost:*` and `http://127.0.0.1:*` by default (`securemcp.mcp.allowed-origins`,
ADR 0006). Inspector registers through DCR here. Its metadata document option
(`--client-metadata-url`) needs a public https URL and outbound https from auth-server, so it
is not part of the local check.

### Conformance suite

`@modelcontextprotocol/conformance` 0.1.16 has no 2026-07-28 server scenarios yet. All 30
target 2025-06-18 or 2025-11-25, and none sends a token. Result on 2026-12-09: 1 check
passed, 30 scenarios failed, the same totals as before authorization. 29 scenarios fail
at their first request, a token-less 2025 `initialize`, which gets 401. The 30th,
`dns-rebinding-protection`, across the versions of the server:

| Check | Before the Origin allowlist | With the allowlist (ADR 0006) | With authorization (ADR 0007, 0008) |
|---|---|---|---|
| Foreign Host/Origin rejected | pass (403) | pass (403) | pass (403) |
| Localhost Host/Origin accepted | fail: 403 `Invalid Origin header` | fail: 400 `Missing required header: Mcp-Method` | fail: 401 (no token) |

The first two columns are earlier runs (2026-12-08), recorded in ADR 0006.
The Origin check runs before authorization and accepts localhost. The remaining failure is
that the scenario sends neither a token nor a 2026-07-28 request.
Reproduce: `npx @modelcontextprotocol/conformance@0.1.16 server --url http://localhost:8080/mcp`
(add `--scenario dns-rebinding-protection` for the one above).

## Not done, and why

- **Token values are stored as plain text.** Spring Authorization Server's JDBC store keeps
  codes, access tokens and refresh tokens in `auth.oauth2_authorization` as issued. Anyone
  who can read that table can use the live refresh tokens, for up to 30 days. Only spent
  refresh tokens are kept as hashes. Fixing it means replacing Spring's authorization
  service, a larger change than this milestone. Until then, the database needs the same
  protection as the signing keys' KEK.
- **Revoked access tokens still work at mcp-server for up to 10 minutes.** mcp-server
  validates tokens locally, without asking auth-server. Revoking the refresh token stops
  new ones. Introspection on every call would cost a round trip per request.
- **Rate limits are kept in memory, per instance.** This covers the sign-in throttle, the
  registration limits and the metadata fetch cap. With several instances, each allows the
  full limit. Redis is planned for shared state.
- **Behind a load balancer, the throttles would see one address.** They key on the
  connection's address. Trusting `X-Forwarded-For` only from the load balancer's subnets
  belongs to the infrastructure milestone (ADR 0008, TODO).
- **http is accepted for the issuer and resource URLs.** The local stack needs it.
  Requiring https outside it is planned with the deployment (ADR 0007).
- **No multi-factor sign-in, password reset or user administration.** Users come from
  configuration or the database.
- **Tokens are not sender-constrained (no DPoP).** A stolen access token works until it
  expires, at most 10 minutes. Refresh tokens rotate, and reuse ends the family.
- **Key encryption key rotation is not built.** Each key row records which KEK encrypted
  it, so rotation can be added later.
- **The conformance suite cannot test this server yet** (see above). The Inspector run and
  the smoke tests cover the protocol instead.

## Design decisions

- [0001: Spring Boot 4.2 + Spring AI 2.1 to target MCP 2026-07-28](docs/adr/0001-spring-boot-4-for-mcp-2026-07-28.md)
- [0002: Plain SQL with JdbcClient](docs/adr/0002-plain-sql-with-jdbcclient.md)
- [0003: Demo seed as a separate repeatable migration](docs/adr/0003-demo-seed-as-separate-repeatable-migration.md)
- [0004: Idempotent stock reservation](docs/adr/0004-idempotent-stock-reservation.md)
- [0005: Programmatic tools with structured output](docs/adr/0005-programmatic-tools-with-structured-output.md)
- [0006: Container image and local stack with Docker Compose](docs/adr/0006-local-stack-with-docker-compose.md)
- [0007: mcp-server as an OAuth 2.1 resource server](docs/adr/0007-oauth-resource-server.md)
- [0008: auth-server, an OAuth 2.1 authorization server for MCP clients](docs/adr/0008-authorization-server.md)
- [Threat model](docs/threat-model.md)

## Build from source

Java 21. `./mvnw verify` builds and runs all tests (Docker is needed for Testcontainers).

## License and security

Apache License 2.0, see [LICENSE](LICENSE). To report a vulnerability, see
[SECURITY.md](SECURITY.md); to contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).
