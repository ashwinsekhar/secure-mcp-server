# 8. auth-server: an OAuth 2.1 authorization server for MCP clients

Date: 2026-12-09
Status: Accepted

## Context

ADR 0007 made mcp-server an OAuth 2.1 resource server and listed what an authorization
server must provide. Until now, tokens came from a dev issuer that signed anything for
anyone. MCP clients find the authorization server through the protected resource metadata,
then expect the following:

- authorization server metadata (RFC 8414);
- the authorization code flow with PKCE S256;
- resource indicators (RFC 8707);
- `iss` in authorization responses (RFC 9207);
- a way to become a client without being pre-registered: Client ID Metadata Documents
  preferred, Dynamic Client Registration (RFC 7591) as a deprecated fallback;
- step-up to more scopes after a 403.

Every MCP client here is public: a CLI or a desktop app that cannot keep a secret.

`auth-server` is a separate Spring Boot application, built on Spring Authorization Server
(Spring Security 7.2). Spring provides the endpoints and the protocol handling. This record
covers what is added on top of it and what is changed, with the reasons.

## Decision

### Users and sign-in

Users live in Postgres, in their own schema `auth`, migrated by auth-server's own Flyway, so
they never mix with the inventory tables. A token's `sub` is the user's UUID, not the
username, so renaming a user or reusing a name never changes who a past audit event refers
to. Each user has one role: `user`, `auditor` or `admin`. Demo users exist only in the demo
profile, with passwords from the environment of at least 12 characters.

Sign-in is throttled, never locked, because a lockout lets anyone keep a user out:

- an address with 30 failures in 15 minutes is refused until the window passes;
- a username with 5 failures, from any address, is slowed to one attempt per 10 s.

Throttled attempts get 429 with Retry-After before the password is checked. A wrong password
and an unknown user get the same answer. The session cookie, `AUTHSESSION`, is HttpOnly and
SameSite=Lax. It is Secure outside the demo profile and has a 15-minute idle timeout. It has
its own name because on localhost, cookies are per host, not per port. Pages send a strict
CSP and cannot be framed.

### The code flow, bound to one resource

- PKCE S256 for every client. Plain or missing challenges are refused.
- Every authorization and token request must name exactly one configured resource
  (RFC 8707), or gets `invalid_target`. The token request must repeat the resource bound at
  `/authorize`, and that resource becomes the token's `aud`.
- `iss` on every redirect back to the client, success and error (RFC 9207). Errors about the
  client or the redirect URI get a plain 400, never a redirect.
- Access tokens are JWTs, `typ` `at+jwt`, RS256, with `sub`, `client_id` and a
  space-separated `scope`, valid for 10 minutes. Codes live 60 s and work once. Reusing one
  revokes what it issued.
- The metadata lists only what works: the code and refresh grants, the `none` auth method,
  S256, the three scopes, `authorization_response_iss_parameter_supported`.
- `issuer` and `resources` have no defaults, so startup fails until someone chooses them.

### Password hashing is capped

Passwords are hashed with Argon2id at OWASP's minimum parameters (m=19 MiB, t=2, p=1). Every
check holds 19 MiB while it runs. The per-address sign-in throttle does not stop a burst
spread across many addresses, so a few dozen sign-ins at once could exhaust a 768 MB
container.

A semaphore caps how many hashes run at once (`securemcp.password-hashing.max-concurrent`,
default 4, which is 76 MiB). It covers every path that computes a hash: checking a password,
the dummy check Spring Security runs for unknown usernames, and re-hashing an outdated hash.
A sign-in that finds no free slot within `max-wait` (default 200 ms) gets `503` with
`Retry-After: 1`. Its password is not evaluated, and it is not counted as a failed attempt.
A known and an unknown username get the same 503, so the cap reveals nothing about which
accounts exist.

### Signing keys are persisted, encrypted and rotated

Access tokens are signed with RS256 keys kept in the `signing_keys` table. Each key moves
through four states: next, then current, then previous, then retired.

- **next** is published in the JWKS for at least `publish-ahead` (1 day) before it signs.
  Resource servers therefore already hold it when the first token it signed arrives.
- **current** signs every token. Its private half is the only one in memory.
- **previous** stays published for one more `rotation-interval` (30 days) after it stops
  signing. That is far longer than the 10-minute token lifetime. Startup fails unless
  `rotation-interval` is longer than `access-token-ttl` plus `refresh-interval`.
- **retired** is unpublished, and its private half is erased from the row.

The private halves are stored as AES-256-GCM ciphertext under a key encryption key (KEK). The
KEK comes from the environment, has no default and never goes to the database. The
authenticated data covers the kid and the exact public JWK. Every published key is decrypted
when it is loaded, so a row edited or added by someone with database access but without the
KEK is refused, never published. Each row records the KEK's fingerprint, so a wrong KEK
fails startup with a message naming the setting. KEK rotation is not built: `kek_id` leaves
room for it.

Every instance reloads the keys and checks for rotation every `refresh-interval` (5 minutes).
A Postgres advisory lock (`pg_advisory_xact_lock`) makes exactly one instance carry out a
given rotation. A unique index allows at most one next, one current and one previous key.
Until an instance reloads, it keeps signing with the old current key, which is still
published as previous, so its tokens verify everywhere.

The signer picks the one key with a private half loaded. This is our own `JwtEncoder`;
Spring's default refuses to choose when the JWK source holds more than one RSA key.

### Public clients get rotating refresh tokens

Spring Authorization Server issues no refresh tokens to public clients. OAuth 2.1 allows
them if they are sender-constrained or rotated, and every MCP client here is public. So:

- **Rotation.** Every refresh spends the token and issues a new one.
- **Reuse detection.** The SHA-256 of each spent token is kept in
  `refresh_token_history`. If a spent token is presented again, the whole authorization
  (the "family") is removed, and the user must sign in again. A legitimate client that
  retries a refresh whose answer it lost is treated the same way; that is the price of
  detecting theft. Access tokens already issued stay valid at mcp-server until they expire,
  at most 10 minutes.
- **Limits.** A token unused for 7 days expires (`refresh-token-idle-timeout`). No token
  outlives 30 days from sign-in (`refresh-token-max-lifetime`): a refresh near the end
  gets a token capped at that point. Both limits are checked again before Spring's own
  expiry check.
- **Resource.** A refresh request must repeat the RFC 8707 resource bound at sign-in, or it
  gets `invalid_target`, and nothing is spent.
- **Client identification.** On a refresh, a public client is identified by its
  `client_id` alone. The refresh token is the proof, and the grant checks it was issued to
  that client.
- **Pruning.** Spent-token hashes are pruned hourly, once older than the maximum lifetime.

Two concurrent refreshes with the same token can both succeed. One of the two new tokens is
then recorded as spent, so the family is revoked the next time it is used.

### Consent, and who may grant what

Every client must get the user's consent. The consent page names the client, shows its
`client_id` (a display name is whatever the client chose), and lists each scope in plain
words. Consent is remembered per client and user: a later request for the same scopes, or
fewer, goes straight back to the client. A request for more scopes asks only for the new
ones. The account page lists every client the user has allowed. Revoking one deletes the
consent and every authorization for that client, so its refresh tokens stop working at
once. Its access tokens run out within their 10 minutes.

A user's role decides what they may grant. Anyone may grant `inventory:read` and
`inventory:write`; only an auditor or an admin may grant `audit:read`. Scopes the user may
not grant are dropped, not refused. The consent page shows them as dropped, and the stored
consent never contains them. The rule is enforced at token time: before a code or refresh
token is exchanged, the authorization is narrowed to what the role allows today, so a
demoted user's next refresh loses the scope. If nothing is left, the answer is
`invalid_scope`. A forged consent form gains nothing.

Spring Authorization Server exempts its endpoints from CSRF protection. For the consent
POST it relies on the single-use `state`, bound to the user's pending request. A small
filter adds the usual CSRF token check to that POST as well, because consent hands out
access.

### Clients that were not pre-registered

The MCP spec prefers Client ID Metadata Documents (CIMD) and keeps Dynamic Client
Registration (DCR, RFC 7591) as a deprecated fallback. This server supports both. Every
client they produce is the same public client as a configured one: no secret, PKCE S256,
code and refresh grants, consent required. Nothing a client sends can change that.

**Metadata documents.** If the `client_id` is an https URL, the document at that URL
describes the client. It is fetched only at the authorization endpoint, and only for a
signed-in user. Anyone else is sent to sign in first, so strangers cannot make the server
fetch URLs. The token endpoint never fetches. The document must:

- name exactly the URL it was fetched from as its `client_id`;
- describe a public client, with no secret and the `none` auth method;
- list 1 to 10 redirect URIs, each https or http on localhost, without a fragment.

Anything else in the document is ignored. A document that fails these checks ends the
request with a plain 400. Nothing is redirected, because its redirect URIs are not trusted
at that point.

The fetch is the server-side request forgery (SSRF) surface, so every limit sits in one
class:

- **URL:** https on the default port (443), a host name rather than an IP literal, no user
  info, no query, no dot segments. Any other port would let the fetcher probe services on
  public hosts.
- **Addresses:** the host must resolve only to public addresses. One internal address
  refuses the whole host. Ruled out are private, loopback, link-local (including the cloud
  metadata service), carrier-grade NAT, documentation and multicast ranges, plus IPv6 forms
  that embed IPv4. The HTTP client connects to exactly the addresses that were checked, so a
  second, different DNS answer (rebinding) never gets used.
- **Request:** no redirects, proxy, cookies or retries. 2 s to connect, and 3 s in total,
  enforced by cancelling the request, so a server that trickles bytes is cut off.
- **Response:** at most 5 KiB, only `application/json`, only status 200.
- **Concurrency:** at most 8 fetches at once; more get 503 with Retry-After.

Apache HttpClient 5 is used instead of the JDK client because its DNS resolver can be
replaced, which is what makes the address pinning possible.

A fetched document is cached for its `max-age`, clamped to between 5 minutes and 24 hours.
`no-store`, or no max-age at all, gets 5 minutes. A failed fetch is not retried for 5
minutes. The client is kept as an ordinary registered client, so the token endpoint finds
it without fetching anything. It stays provisional until a user consents to it, and
provisional clients are deleted after an hour. Fetching therefore leaves nothing permanent
behind unless a person approved the client. The consent page shows the `client_id` URL
next to the name the document claims, and the URL is what identifies the client. A
pre-registered client whose `client_id` happens to be a URL keeps its configuration, and
nothing is fetched for it.

**Dynamic registration** is open, since an initial access token would defeat its purpose
for MCP clients. It is limited in other ways:

- `token_endpoint_auth_method` must be `none`. Omitting it means RFC 7591's default,
  `client_secret_basic`, so it is refused.
- Redirect URIs follow the same rules as metadata documents.
- Grant and response types other than code and refresh are refused.
- A requested `scope` may name only scopes this server knows; others get `invalid_scope`.
  Spring refuses any scope by default, but MCP clients send the one from the protected
  resource metadata (MCP Inspector does). Every client gets the standard scopes either way:
  what a user may grant is decided at consent, by role.
- Each address may register 10 clients an hour, and all addresses together 200. The limits
  are kept in memory, per instance, and bound how fast the table can grow.
- A client that nobody has authorized or consented to within 24 hours is deleted.
- DCR can be turned off (`securemcp.client-registration.dynamic.enabled`). The endpoint
  then answers 404.

Private-use URI schemes (`myapp:/callback`, RFC 8252 7.1) are deliberately refused for
every kind of client, and this is not a gap to fill later. Any app on the device can claim a
custom scheme, so a code sent to one can land in the wrong app. MCP clients redirect to
loopback or https. A request without `token_endpoint_auth_method` is also deliberately
refused, with `invalid_client_metadata` and a description that says to send `"none"`.

### Token revocation

Public clients can revoke their tokens (RFC 7009) at `/oauth2/revoke`, which is listed in the
metadata with the `none` auth method. They authenticate with their `client_id` alone,
as they do for a refresh: the token is the proof. A client may revoke only tokens issued to
it, and anyone else's gets `invalid_client`. An unknown token gets 200, as the RFC
requires. Revoking a refresh token ends its whole family, so no token rotated from the same
sign-in works afterwards. Revoking an access token marks it revoked here, but mcp-server
checks access tokens locally, so it stays usable until it expires, at most 10 minutes later.
To cut access sooner, revoke the refresh token.

### The local stack runs the real authorization server

The dev token issuer from ADR 0007 is gone. It signed a token for anyone who asked, which
was fine while there was nothing else. `docker compose up` now runs auth-server next to
mcp-server, built from the same Dockerfile (two targets). The demo profile creates the two
demo users, with passwords from `.env`. The issuer is `http://localhost:9000`, because
browsers on the machine must reach it, and tokens, metadata and mcp-server all use that
value. mcp-server fetches the signing keys inside the network at
`http://auth-server:9000/oauth2/jwks`. One client, `smoke-test`, is pre-registered for the
smoke test. Its redirect URI needs no listener, because the test reads the code from the
redirect itself.

The demo profile is guarded twice, because it means known passwords and cookies without
`Secure`:

- **At runtime**, auth-server refuses to start in the demo profile unless the issuer is
  `http://localhost` or `http://127.0.0.1`. It fails while the application starts, before
  it serves a request or writes a demo user.
- **In CI**, `scripts/check-demo-profile-guard.sh` starts both images with no configuration
  and requires Spring to report the default profile only. It then starts auth-server with
  the demo profile and an https issuer, and requires it to exit with the guard's message.
  This replaces the old check that the dev issuer was not in the jar.

### Checked with a real client

Our tests check the code against what we expect clients to do. `scripts/inspector-e2e.sh`
also checks it against a real one. An unmodified MCP Inspector (2.18.0) starts with no
token and goes through discovery, dynamic registration, PKCE, consent and step-up by
itself. The script only plays the person at the browser. Its first run found that Spring
refused the `scope` Inspector sends at registration (see above). Step-up needs two
Inspector settings, `"onInsufficientScope": "reauthorize"` and `"scopeOnRefresh": true`.
By default Inspector refreshes, which cannot widen a token, and then gives up. CI runs the
script on every push.

## Consequences

- An MCP client can sign in to the local stack with no configuration beyond the server URL,
  and mcp-server's code did not change (ADR 0007's "What Part B must provide").
- auth-server is a second service to run, with its own schema, signing keys and a key
  encryption key to keep. Losing the KEK means new keys and every user signing in again.
- Spring Authorization Server owns the protocol handling. Upgrades bring fixes, and also
  stricter defaults, as the 7.2 scope check showed. The tests and the Inspector run catch
  that before a release.
- **Token values are stored as plain text.** Spring's JDBC authorization service keeps
  authorization codes, access tokens and refresh tokens in `oauth2_authorization` as
  written. Someone who can read the database can use the live refresh tokens there, up to
  their 30-day limit. Only the spent-token history is hashed. Hashing the live values means
  replacing Spring's authorization service, which is not done here.
- Revoking an access token does not reach mcp-server, which validates tokens locally. The
  10-minute lifetime bounds this.
- The sign-in throttle, the registration limits and the fetch cap are kept in memory, per
  instance. With N instances, each allows its full limit.
- No multi-factor sign-in, password reset or user administration. Users are created by
  configuration (demo) or in the database.

## TODO before deployment behind the ALB

- **Client address for the sign-in throttle.** `LoginThrottle` keys on
  `request.getRemoteAddr()`. Behind the ALB, that is the ALB's own address for every user, so
  everyone would share one throttle bucket, and one attacker could lock everyone out of
  signing in for a window. The fix is to trust `X-Forwarded-For` only when the connection
  comes from the ALB's subnets: Tomcat's `RemoteIpValve` with `internal-proxies` set to those
  subnets (`server.tomcat.remoteip.*`), never a blanket `forward-headers-strategy`. Trusting
  the header from anyone else would let an attacker pick a new address per request and evade
  the throttle. This belongs to the infrastructure milestone, where the subnets are known.
  Test it with a forged `X-Forwarded-For` from outside the trusted range.
  The dynamic registration rate limit (`RegistrationRateLimitFilter`) keys on the same
  address and needs the same fix.
- **Egress for metadata documents.** The auth-server tasks need outbound https (a NAT
  gateway) to fetch documents. Give them an egress security group limited to port 443, as
  a second layer beneath the address checks in code.
