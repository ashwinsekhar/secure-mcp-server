# 8. auth-server: an OAuth 2.1 authorization server for MCP clients

Date: 2026-12-09
Status: Draft (completed when the auth-server milestone lands)

This record is being written alongside the code. The sections below hold decisions already
made. The full context, the decision list and the consequences come with the last phase of
the milestone.

## Decisions so far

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
