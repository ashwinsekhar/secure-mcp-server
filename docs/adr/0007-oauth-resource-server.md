# 7. mcp-server as an OAuth 2.1 resource server

Date: 2026-12-08
Status: Accepted

## Context

The MCP authorization spec (2026-07-28) makes an HTTP MCP server an OAuth 2.1 resource server.
It must publish Protected Resource Metadata (RFC 9728), answer unauthenticated requests with a
`WWW-Authenticate` challenge pointing at that metadata, reject tokens issued for any other
resource (RFC 8707 audience), and answer missing scopes with `403 insufficient_scope`. The
spec also says servers must account for scope hierarchies.

This is Part A of the auth milestone: validating tokens. Part B adds the authorization server
(the `auth-server` module) that issues them. Until then, tests and the local stack need a token
source that exercises the same validation, with no "disable auth" switch anywhere.

## Decision

### Configuration, with no defaults

`securemcp.auth.resource` (the canonical URI, e.g. `https://mcp.example.com/mcp`),
`securemcp.auth.issuer` and `securemcp.auth.jwks-uri`. All three are required, and startup
fails if one is missing or malformed. A default could make the server accept tokens from an
issuer, or for an audience, that nobody chose. The PRM URL and every challenge are built from
this configuration, never from the request's `Host` header, so a client cannot steer the
server into advertising metadata on a host of its choosing.

**Production must use an https issuer, JWKS URI and resource.** http is accepted today only
because the local stack runs on plain http (`http://localhost:9000` since ADR 0008). This is to
be enforced when we deploy to AWS: fail startup on a non-https value, with the local stack's
exception explicit, not inferred.

### Token validation

Spring Security's resource server with `NimbusJwtDecoder`. Tokens are accepted from the
`Authorization: Bearer` header only. A token in the query string is refused with
`400 invalid_request` rather than ignored, so the client sees its mistake.

- **Signature:** keys come from the JWKS URI, cached for 5 minutes. A token naming an unknown
  `kid` triggers a refetch, which is how key rotation is picked up. A key that is not in the
  JWKS never verifies, even if it claims a known `kid`.
- **Refetches are rate-limited:** at most two JWKS fetches per 30 s, however many unknown
  `kid`s arrive. This needed its own code. `NimbusJwtDecoder.withJwkSetUri` in Spring Security
  7.2 builds its Nimbus key source with rate limiting turned off, so each token with a random
  `kid` made the server call the issuer: 50 such tokens, 50 JWKS fetches (measured in
  `JwksKeyRotationTest`). An attacker needs no valid key for that. `JwksKeySource` assembles
  the Nimbus chain itself: cache, then rate limit, then fetch. When the limit refuses a refresh,
  it answers with the last JWKS that was fetched successfully. Without that, a refused refresh
  surfaced as a 500 instead of a 401, and an attacker who kept the budget spent could make the
  cache's routine 5-minute refresh fail and lock out every valid token. A real failure to reach
  the issuer is still an error.
- **Algorithms:** RS256 and ES256 only. `none` and every HS* algorithm are rejected before any
  key is tried, which closes the key-confusion attack (an HMAC "signed" with the RSA public key).
  The JOSE `typ` must be `JWT`, `at+jwt` (RFC 9068) or absent.
- **Claims:** `exp` is required, `exp`/`nbf` have 30 s of clock skew, `iss` must equal the
  configured issuer exactly, `aud` must contain the canonical resource URI, and `sub` must be
  present and fit the audit columns (255 characters).
- **JWKS fetch:** 2 s connect and 3 s read timeouts and a 50 KiB size limit, so a slow or
  oversized response cannot tie up request threads or memory.

Challenges:

| Case | Status | `WWW-Authenticate` |
|---|---|---|
| No token | 401 | `Bearer resource_metadata="…", scope="…"` (no error code, RFC 6750 3.1) |
| Invalid, expired, wrong issuer or audience | 401 | the same, plus `error="invalid_token"` and one fixed description |
| Token in the query string | 400 | the same, plus `error="invalid_request"` |
| Valid token, scope missing | 403 | `error="insufficient_scope", scope="<every scope the call needs>", resource_metadata="…"`, in one challenge |

In a 401 or 400, `scope` is what the call needs when it is a `tools/call` to one of our tools
(`inventory:write` for `reserve_stock`), so the client asks for the right token the first time
rather than collecting a 403 next. For discovery, `tools/list` and unknown tools it is the
basic set, `inventory:read`.

The invalid-token description is always the same text. Spring's message can quote claims, and
telling a caller which check failed only helps someone probing the server.

Everything except `/mcp`, `/actuator/health` and `/.well-known/**` is denied. This changes
ADR 0006's "404 for other actuator endpoints" to 401 without a token and 403 with one.

### Protected Resource Metadata

Served at the path-aware URL `/.well-known/oauth-protected-resource/mcp` and at the root
`/.well-known/oauth-protected-resource`, which clients try next. The document is the same at
both: `resource`, `authorization_servers: [issuer]`, `scopes_supported`,
`bearer_methods_supported: ["header"]` and `resource_name`. It is public, JSON, cacheable for
an hour, and readable cross-origin.

Spring Security 7.2 adds its own metadata filter to every resource-server filter chain, with no
way to turn it off. That filter answers any `/.well-known/oauth-protected-resource/**` path
and builds `resource` from the request URL. So `/.well-known/**` gets its own filter chain
without the resource-server configurer, and the configuration-driven endpoint is the only
source of metadata.

### Scopes and their hierarchy

| Operation | Needs |
|---|---|
| `search_items`, `get_stock_level` | `inventory:read` |
| `reserve_stock` | `inventory:write` |
| `list_audit_events` | `audit:read` |
| `server/discover`, `tools/list`, a call to a tool that does not exist | any valid token |

`inventory:write` implies `inventory:read`, because reserving stock means looking at it first.
`audit:read` implies nothing and nothing implies it. The audit log shows every user's activity,
which is a separate and more sensitive permission than inventory access.

The mapping and the hierarchy live in one class, `ScopePolicy`. Startup fails if a registered
tool has no scope, so a new tool cannot ship callable by any token.

`scopes_supported` and the 401 challenge list the minimal set for basic use, `inventory:read`.
Write and audit access are requested through step-up when a 403 names them, so a user is not
asked up front for permissions they may never use. `offline_access` is an authorization server
concern and is not listed.

### The scope is decided from the body, not from Mcp-Name

2026-07-28 repeats the method and tool name in the `Mcp-Method` and `Mcp-Name` headers, so
gateways can route without parsing bodies. Those headers are client-controlled. If the scope
check read `Mcp-Name`, a client could send `Mcp-Name: search_items` with a `reserve_stock` body
and pass with a read-only token.

So a filter reads every POST to `/mcp` before authentication and takes the method and tool name
from the JSON-RPC body. If `Mcp-Method` or `Mcp-Name` disagrees with the body, the request is
rejected with 400 before anything else happens. Because this read happens before
authentication, for anyone, the body is capped at 64 KiB: 413 above that, checked from
`Content-Length` and again while reading a chunked body. The tools' arguments are a few
hundred bytes.
The parser rejects duplicate keys and trailing content, so it and the SDK's parser cannot read
two different tool names from one body (one parser keeping the first duplicate key, the other
the last, would be a bypass).

### Caller identity and DENIED events

The caller is `sub` (actor) and `client_id`, falling back to `azp`, from the validated token.
They reach the tools through the MCP transport context. If they are missing, the call fails
rather than running as an unknown user. Reservations and audit events now record real
identities.

Refusals are recorded according to who can cause them (`RefusedCallRecorder`):

- **Authenticated (403 `insufficient_scope`):** a real user tried something they may not do.
  This writes a `DENIED` audit event under their `sub` and `client_id`, with the reason and the
  required and granted scopes.
- **Unauthenticated (401, and 400 for a token in the query string):** anyone can send these, so
  a database row each would let anyone flood `audit_events`. They write no row. For a
  `tools/call` they produce one INFO log line (status, reason, tool, remote address), and every
  one is counted.
- **Both** are counted in the metric `securemcp.auth.refused`, tagged `status`, `reason`
  (`missing_token`, `invalid_token`, `invalid_request` or `insufficient_scope`) and `tool`.

Neither the log line nor the audit event ever contains the token or the validator's message.
An unverified token's `sub` is never recorded, or anyone could write records in another user's
name. Client-supplied tool names never reach a log line or a metric tag: the `tool` tag is one
of our four tools, `unknown`, or `none` for requests that are not tool calls. That keeps the
tag set bounded, and keeps forged text out of the logs.

A flood of unauthenticated requests still costs log lines and CPU. Rate limiting belongs in
front of the server (ALB/WAF, infra milestone), and the metric is what will show it is needed.

### Local stack: a dev-only token issuer

> **Superseded by ADR 0008 (2026-12-09).** The dev issuer and its CI check are removed. The
> local stack runs the real auth-server, and a demo-profile guard replaces the jar check.
> This section records what was in place until then.

`dev/token-issuer/DevTokenIssuer.java` is a single JDK-only source file, run by the JDK's source
launcher in its own compose service. It creates an RSA key in memory at startup, serves
`/jwks.json`, and signs tokens on `POST /token` for any `sub`, `client_id` and `scope`. mcp-server
is configured to trust it exactly as it would trust a real authorization server. The smoke tests
fetch tokens from it and check the refusals as well as the successes.

Because it signs anything for anyone:

- it refuses to start unless `DEV_ISSUER_I_UNDERSTAND_THIS_IS_INSECURE=true` (compose sets it),
  and prints a warning banner;
- its port is published on `127.0.0.1` only;
- `iss` and `aud` come from its configuration, never the request, so a token is the same
  whether it was fetched as `127.0.0.1:9000`, with a forged `Host`, or as `dev-issuer:9000`
  (the smoke tests check all three);
- it is outside every Maven module and excluded from the Docker build context, and CI fails if
  `DevTokenIssuer`, `DEV_ISSUER`, `dev-issuer` or `token-issuer` appears in the mcp-server jar
  or image (`scripts/check-no-dev-issuer.sh`, which CI first proves against a planted file).

Tests do not use it. They sign tokens with Nimbus and serve a JWKS from a JDK `HttpServer`, so
the decoder fetches keys over HTTP as in production, and nothing in validation is mocked.

## What Part B must provide

> **Done in ADR 0008.** All of the points below are provided. mcp-server code did not change.

The authorization server must:

- issue JWT access tokens signed RS256 (or ES256), with a `kid` that is in its JWKS;
- use an `iss` equal to `securemcp.auth.issuer`, and put the resource indicator (RFC 8707
  `resource` parameter) in `aud`, exactly as configured in `securemcp.auth.resource`;
- include `sub`, `exp`, `client_id`, and `scope` as a space-separated string (or `scp`);
- know the scopes `inventory:read`, `inventory:write` and `audit:read`, and support step-up
  (a new authorization request for more scopes after a 403);
- publish authorization server metadata (RFC 8414) at the issuer, and a JWKS. Keep old keys in
  the JWKS through rotation until tokens signed with them expire. Publish a new key before
  signing with it: if the refetch budget is spent, a token signed with a key this server has
  not fetched yet can be refused for up to 30 s;
- be served over https outside the local stack (see above).

Replacing the dev issuer is then a compose change: `SECUREMCP_AUTH_ISSUER` and
`SECUREMCP_AUTH_JWKS_URI` point at the auth server, and the smoke scripts fetch tokens from it.
mcp-server code does not change.

## Consequences

- Every `/mcp` request needs a token, including discovery. The conformance suite, which sends
  none, now gets 401 everywhere (see README).
- `authorization_servers` points at `http://dev-issuer:9000`, a name that only resolves inside
  the compose network. A browser or the Inspector cannot run an OAuth flow against the local
  stack until Part B. They can still call it with a token minted on `127.0.0.1:9000`.
  *Resolved by ADR 0008:* it now points at `http://localhost:9000`, and MCP Inspector completes
  the flow by itself (`scripts/inspector-e2e.sh`).
- Restarting the dev issuer creates a new key, so earlier tokens stop working (and the server's
  refetch on an unknown `kid` is exercised). *No longer applies:* auth-server keeps its keys in
  Postgres (ADR 0008).
- `scopes_supported` lists only `inventory:read`. A client that ignores 403 step-up challenges
  can never get write or audit access. That is the spec's intended flow, but it is a deliberate
  choice to revisit if real clients struggle with it. MCP Inspector handles it once configured
  for it (ADR 0008, "Checked with a real client").
