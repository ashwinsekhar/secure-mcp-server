# 1. Spring Boot 4.2 + Spring AI 2.1 to target MCP 2026-07-28

Date: 2026-12-07
Status: Accepted

## Context

The target spec is MCP protocol revision 2026-07-28: stateless, no initialize
handshake, no `Mcp-Session-Id`. The original stack line said "Spring Boot 3.x" and
"Spring AI MCP server starter (2.1+)". Those two cannot be combined. Checked on Maven
Central on 2026-12-07:

| Option | Spring AI | MCP Java SDK | Protocol 2026-07-28 |
|---|---|---|---|
| Spring Boot 3.5.16 (latest 3.x) | 1.1.8 | 0.18.3 | No (up to 2025-11-25) |
| Spring Boot 4.2.0 | 2.1.0 | 2.2.0 | Yes |

The 2026-07-28 support was verified in the artifacts themselves, not just the release
notes. `mcp-core` 2.2.0 adds an `io.modelcontextprotocol.modern` package. Spring AI 2.1.0
enables it with `spring.ai.mcp.server.protocol=MODERN` (default: `streamable`).

## Decision

Use Spring Boot 4.2.0 and Spring AI 2.1.0, with `spring.ai.mcp.server.protocol=MODERN`.
The protocol revision is the requirement and the framework version follows from it.
`McpServerApplicationTest` fails the build if the app ever starts on another transport.

## Consequences

- The 2025-11-25 fallback described in CLAUDE.md is not needed.
- Boot 4 brings Spring Framework 7, Jakarta EE 11, Flyway 12, Testcontainers 2 and
  Spring Authorization Server within the Boot release train. Fewer tutorials and
  answers online target this line, so expect more reading of reference docs.
- Clients must speak 2026-07-28: each POST carries `Mcp-Method` and
  `MCP-Protocol-Version` headers. Older clients get HTTP 400, not a downgrade.
  Client compatibility (e.g. MCP Inspector) has to be checked rather than assumed.
