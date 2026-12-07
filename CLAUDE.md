# secure-mcp-server

Open-source remote MCP server in Java with spec-complete OAuth 2.1 authorization.
Showcase project: production-grade auth, operations and documentation. The domain
(warehouse inventory) is intentionally simple.

## Ground rules (never break these)
- Clean room: no code, names, schemas, customers or data from any employer or client.
- Every number in the README must come from a run in this repo, with the command to reproduce it.
- Small commits, one logical change each, with an imperative message that says why
  (e.g. "Reject tokens with wrong audience (RFC 8707)"). Commit after each working step.
- Tests land in the same commit as the code they test.
- Do not add a dependency without saying why in the commit message.
- Record each real design decision as a short ADR in docs/adr/ when it is made.

## Target spec
- MCP protocol revision 2026-07-28 (stateless: no initialize handshake, no Mcp-Session-Id).
  If the Spring AI / MCP Java SDK version in use does not support it, fall back to
  2025-11-25 stateless Streamable HTTP and note it in docs/adr/.
- Authorization: https://modelcontextprotocol.io/specification/latest/basic/authorization
  - MCP server = OAuth 2.1 resource server; MUST serve Protected Resource Metadata (RFC 9728)
  - 401 with WWW-Authenticate: Bearer resource_metadata="...", scope="..."
  - MUST reject tokens not issued for this server's canonical URI (RFC 8707 audience)
  - 403 error="insufficient_scope" with ALL scopes the operation needs, in one challenge
  - Auth server: PKCE S256 only, Client ID Metadata Documents preferred, DCR (RFC 7591)
    as deprecated fallback, iss in authorization responses (RFC 9207), JWKS, refresh rotation

## Stack
Java 21, Spring Boot 4.2, Spring AI MCP server starter (2.1+, protocol MODERN; see
docs/adr/0001), Spring Authorization Server,
Postgres + Flyway, Redis, JUnit 5, Mockito, Testcontainers, k6, Terraform (AWS ECS Fargate,
ALB + WAF, RDS, ElastiCache), OpenTelemetry + Grafana. Maven multi-module.

## Modules
- inventory-core: domain + Postgres repositories. No MCP or auth code here.
- mcp-server: MCP tools, token validation, PRM endpoint.
- auth-server: Spring Authorization Server configuration.
- conformance/, load-tests/, infra/terraform/, docs/

## MCP tools and scopes
| Tool | Scope |
| search_items | inventory:read |
| get_stock_level | inventory:read |
| reserve_stock (idempotency key required) | inventory:write |
| list_audit_events | audit:read |

## Commands
- Build and test: ./mvnw verify
- Run locally: docker compose up --build
- Conformance: npx @modelcontextprotocol/conformance server --url http://localhost:8080/mcp
